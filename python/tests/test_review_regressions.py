import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sxp import (
    AgentKernel, AppConnector, Capability, CapabilityEscalationError, Clearance, CoreEnvelope,
    DataClassification, DataPolicy, EffectClass, FileBackend, HandleStore,
    PrivacyViolationError, SQLiteBackend, TaintLevel,
)
from sxp.bridges.a2a import A2ABridge
from sxp.bridges.agui import AGUIBridge
from sxp.bridges.mcp import connect_mcp_config, handle_inbound_mcp_jsonrpc
from sxp.__main__ import build_host_config, main
from sxp.canonical import canonical_bytes, canonical_json, content_hash
from sxp.transport import encode_ndjson_frame


class TestReviewRegressions(unittest.TestCase):
    def test_persistent_pii_requires_key_before_handler_runs(self):
        policy = DataPolicy(pii_fields=("email",))
        with tempfile.TemporaryDirectory() as root:
            for backend in (FileBackend(Path(root) / "refs"), SQLiteBackend(Path(root) / "refs.db")):
                try:
                    kernel = AgentKernel(backend=backend)
                    calls = []
                    kernel.register_tool("read", lambda _: calls.append(True), output_policy=policy)
                    with self.assertRaisesRegex(ValueError, "pii_identity_key"):
                        kernel.store.put({"email": "example@example.test"}, policy=policy)
                    with self.assertRaisesRegex(ValueError, "pii_identity_key"):
                        kernel.call("read", {})
                    self.assertEqual(calls, [])
                    transient = kernel.store.put({"email": "example@example.test"}, policy=DataPolicy(ephemeral=True, pii_fields=("email",)))
                    self.assertFalse(backend.has(transient.ref_id))
                finally:
                    if isinstance(backend, SQLiteBackend):
                        backend.close()

    def test_mcp_config_allowlists_unannotated_reads_without_overriding_writes(self):
        calls = []

        def upstream(request):
            if request["method"] == "tools/list":
                return {"result": {"tools": [
                    {"name": "lookup"}, {"name": "unknown"},
                    {"name": "write", "annotations": {"readOnlyHint": False}},
                ]}}
            if request["method"] == "resources/list":
                return {"result": {"resources": []}}
            calls.append(request["params"]["name"])
            return {"result": {"content": [{"type": "text", "text": "found"}]}}

        kernel = AgentKernel()
        config = {"mcpServers": {"legacy": {"sxp": {"readOnlyTools": ["lookup", "write"]}}}}
        connect_mcp_config(kernel, config, rpc_factory=lambda *_: upstream)
        for name in ("lookup", "unknown", "write"):
            result = handle_inbound_mcp_jsonrpc(kernel, {"id": name, "method": "tools/call", "params": {"name": f"legacy.{name}"}})["result"]
            self.assertEqual(bool(result.get("isError")), name != "lookup")
        self.assertEqual(calls, ["lookup"])

    def test_pii_refs_have_distinct_ids_and_independent_purge_targets(self):
        policy = DataPolicy(pii_fields=("ssn",))
        key = bytes(range(32))
        with tempfile.TemporaryDirectory() as root:
            backend = FileBackend(Path(root) / "refs")
            store = HandleStore(backend, pii_identity_key=key)
            first = {"name": "Alice", "record": [{"ssn": "fictional-one"}]}
            second = {"name": "Alice", "record": [{"ssn": "fictional-two"}]}
            one = store.put(first, policy=policy)
            two = store.put(second, policy=policy)
            self.assertNotEqual(one.ref_id, two.ref_id)
            self.assertEqual(store.get_l2(one.ref_id), store.get_l2(two.ref_id))
            self.assertNotIn(b"fictional-one", backend.get_raw(one.ref_id))
            reopened = HandleStore(backend, pii_identity_key=key)
            self.assertEqual(reopened.put(first, policy=policy).ref_id, one.ref_id)
            self.assertEqual(HandleStore(backend).get_l2(two.ref_id), store.get_l2(two.ref_id))
            self.assertTrue(reopened.purge(one.ref_id))
            self.assertFalse(backend.has(one.ref_id))
            self.assertTrue(backend.has(two.ref_id))

    def test_native_wire_rejects_mutations_and_write_previews(self):
        secret = b"native-wire-effect-test"
        receiver = AgentKernel(capability=Capability(max_effect=EffectClass.UNVERIFIED_WRITE))
        ran = []
        receiver.register_tool("write", lambda _: ran.append("committed"), effect=EffectClass.UNVERIFIED_WRITE,
                               state_snapshot_fn=lambda _: ran.append("previewed"))
        for preview in (False, True):
            env = CoreEnvelope(causal_parent=None, capability=receiver.capability.to_dict(), budget={},
                               effect=EffectClass.UNVERIFIED_WRITE, payload={"target": "write", "preview": preview})
            with self.assertRaises(CapabilityEscalationError):
                receiver.handle_envelope(encode_ndjson_frame(env, signing_secret=secret), signing_secret=secret)
        self.assertEqual(ran, [])

    def test_standard_a2a_previews_and_replays_without_duplicate_execution(self):
        receiver = AgentKernel(capability=Capability(max_effect=EffectClass.IRREVERSIBLE))
        bridge = A2ABridge(receiver, trusted_input=True)
        public = DataPolicy(classification=DataClassification.PUBLIC)
        self.assertEqual(bridge.generate_agent_card(protocol_version="0.3")["protocolVersion"], "0.3.0")
        ran = []

        def request(message_id, text, **fields):
            return {"method": "SendMessage", "id": 1, "params": {"message": {"role": "ROLE_USER", "messageId": message_id,
                    "parts": [{"text": text}], **fields}}}

        initial = request("init", "do the work", metadata={"sxp.skill": "write"})
        self.assertIn("error", bridge.handle_jsonrpc(initial))
        receiver.register_tool("write", lambda args: ran.append(args["text"]) or {"ok": True},
                               effect=EffectClass.IRREVERSIBLE, output_policy=public)
        waiting = bridge.handle_jsonrpc(initial)["result"]["task"]
        self.assertEqual(waiting["status"]["state"], "TASK_STATE_INPUT_REQUIRED")
        tid = waiting["id"]
        self.assertEqual(bridge.handle_jsonrpc(initial)["result"]["task"]["id"], tid)
        self.assertIn("error", bridge.handle_jsonrpc(request("init", "different")))
        denied = bridge.handle_jsonrpc(request("too-early", "continue", taskId=tid))["result"]["task"]
        self.assertEqual(denied["status"]["state"], "TASK_STATE_INPUT_REQUIRED")
        self.assertEqual(ran, [])
        bridge.approve_task(tid)
        resume = request("resume", "continue", taskId=tid)
        for _ in range(2):
            self.assertEqual(bridge.handle_jsonrpc(resume)["result"]["task"]["status"]["state"], "TASK_STATE_COMPLETED")
        self.assertEqual(ran, ["do the work"])

    def test_serve_cli_passes_effect_authority_to_direct_connectors(self):
        app = AppConnector("demo")
        app.action("write", lambda _: {"ok": True}, effect=EffectClass.UNVERIFIED_WRITE)
        called = []

        def serve(kernel, **opts):
            self.assertTrue(opts["trusted_input"])
            self.assertEqual(kernel.capability.max_effect, EffectClass.UNVERIFIED_WRITE)
            preview = kernel.call("demo.write", {}, preview=True)
            kernel.call("demo.write", {}, confirm_token=preview["lease"].confirm_token)
            called.append(True)
            return 0

        with patch("sxp.__main__._load_object", return_value=app), patch("sxp.bridges.mcp.serve_mcp_stdio", side_effect=serve):
            self.assertEqual(main(["serve", "demo:app", "--trusted-input", "--max-effect", "unverified_write"]), 0)
        config = build_host_config("cursor", target="demo:app", trusted_input=True, max_effect=EffectClass.UNVERIFIED_WRITE)
        self.assertEqual(config["mcpServers"]["sxp"]["args"][-3:], ["--trusted-input", "--max-effect", "unverified_write"])
        self.assertEqual(called, [True])

    def test_stored_policy_survives_reput_mutation_and_reopen(self):
        public = Clearance(max_classification=DataClassification.PUBLIC)
        policy = DataPolicy(classification=DataClassification.RESTRICTED, pii_fields=("email",))
        with tempfile.TemporaryDirectory() as root:
            for backend in (FileBackend(Path(root) / "refs"), SQLiteBackend(Path(root) / "refs.db")):
                try:
                    store = HandleStore(backend, pii_identity_key=bytes(range(32)))
                    payload = {"records": [{"email": "private@example.test", "name": "Ada"}]}
                    restricted = store.put(payload, policy=policy, taint=TaintLevel.UNTRUSTED_DATA,
                                           sender_l0_hint="private@example.test", l1_override=payload)
                    public_copy = store.put(payload, policy=DataPolicy(classification=DataClassification.PUBLIC, pii_fields=("email",)))
                    trusted_copy = store.put(payload, policy=policy)
                    self.assertEqual(len({restricted.ref_id, public_copy.ref_id, trusted_copy.ref_id}), 3)
                    self.assertEqual(store.get_handle(restricted.short_id).taint, TaintLevel.UNTRUSTED_DATA)
                    self.assertNotIn(b"private@example.test", backend.get_raw(restricted.ref_id))
                    reopened = HandleStore(backend)
                    for view in ("l0", "fields", "raw"):
                        with self.assertRaises(PrivacyViolationError):
                            reopened.inspect(restricted.ref_id, view, clearance=public)
                    actual = reopened.get_l2(restricted.ref_id)
                    self.assertEqual(actual["records"][0]["email"], "[PII_REDACTED]")
                    actual["records"][0]["name"] = "other"
                    payload["records"][0]["name"] = "changed"
                    self.assertEqual(reopened.get_l2(restricted.ref_id)["records"][0]["name"], "Ada")

                    legacy = {"value": "old"}
                    legacy_id = content_hash(legacy)
                    backend.put_raw(legacy_id, canonical_bytes(legacy))
                    self.assertEqual(reopened.get_l2(legacy_id), legacy)
                    with self.assertRaises(PrivacyViolationError):
                        reopened.get_l2(legacy_id, clearance=public)
                finally:
                    if isinstance(backend, SQLiteBackend):
                        backend.close()

    def test_signed_wire_intersects_grants_before_handler_and_replay(self):
        secret = b"sxp-test-wire-capability"
        calls = []
        receiver = AgentKernel(capability=Capability(allowed_actions={"read"}, allowed_scopes={"eu", "us"}))
        receiver.register_tool("read", lambda args: calls.append(args) or {"result": True})

        def envelope(capability, scope=None, *, target="read", effect=EffectClass.READ):
            payload = {"target": target, "args": {}, "idempotency_key": "one"}
            if scope is not None:
                payload["scope"] = scope
            return CoreEnvelope(causal_parent=None, capability=capability, budget={}, effect=effect, payload=payload)

        cap = Capability(allowed_actions={"read"}, allowed_scopes={"eu"}).to_dict()
        valid = envelope(cap, "eu")
        reply = receiver.handle_envelope(encode_ndjson_frame(valid, signing_secret=secret), signing_secret=secret)
        self.assertEqual(reply.capability["allowed_actions"], ["read"])
        self.assertEqual(reply.capability["allowed_scopes"], ["eu"])
        self.assertEqual(reply.capability["taint"], "untrusted_data")
        for env in (
            envelope({**cap, "allowed_actions": ["other"]}, "eu"), envelope(cap), envelope(cap, "us"),
            envelope({**cap, "expires_at_ms": 1}, "eu"),
        ):
            with self.assertRaises(CapabilityEscalationError):
                receiver.handle_envelope(encode_ndjson_frame(env, signing_secret=secret), signing_secret=secret)
        with self.assertRaises(PrivacyViolationError):
            env = envelope({**cap, "clearance": Clearance(max_classification=DataClassification.PUBLIC).to_dict()}, "eu")
            receiver.handle_envelope(encode_ndjson_frame(env, signing_secret=secret), signing_secret=secret)
        with self.assertRaisesRegex(ValueError, "signed frame"):
            receiver.handle_envelope(valid, signing_secret=secret)
        malformed = envelope({**cap, "allowed_actions": "*"}, "eu")
        with self.assertRaises(ValueError):
            receiver.handle_envelope(encode_ndjson_frame(malformed, signing_secret=secret), signing_secret=secret)
        self.assertEqual(calls, [{}])
        self.assertEqual(receiver.export_audit_log()[-1]["details"]["args_hash"], content_hash({}))

    def test_mcp_write_requires_trusted_input_and_preview_after_untrusted_read(self):
        calls = []
        kernel = AgentKernel(capability=Capability(max_effect=EffectClass.UNVERIFIED_WRITE))
        kernel.register_tool("feed", lambda _: {"value": "upstream"}, untrusted=True)
        kernel.register_tool("write", lambda args: calls.append(args) or {"done": True}, effect=EffectClass.UNVERIFIED_WRITE)

        def rpc(target, *, trusted=False, **options):
            return handle_inbound_mcp_jsonrpc(kernel, {
                "id": 7, "method": "tools/call", "params": {"name": "sxp_call", "arguments": {"target": target, "args": {}, **options}},
            }, trusted_input=trusted, progressive_facade=True)["result"]

        self.assertIn("upstream", rpc("feed", trusted=True)["content"][0]["text"])
        self.assertTrue(rpc("write")["isError"])
        self.assertTrue(rpc("write", trusted=True)["isError"])
        token = rpc("write", preview=True, trusted=True)["_meta"]["confirm_token"]
        self.assertTrue(rpc("write", confirm_token=token)["isError"])
        self.assertEqual(rpc("write", confirm_token=token, trusted=True)["structuredContent"]["fields"], {"done": True})
        self.assertEqual(calls, [{}])
        self.assertEqual(kernel.capability.taint, TaintLevel.INSTRUCTION)

    def test_protocol_message_parts_and_correlated_ui_events(self):
        kernel = AgentKernel()
        kernel.register_tool("echo", lambda args: args, output_policy=DataPolicy(classification=DataClassification.PUBLIC))
        bridge = A2ABridge(kernel)
        card = bridge.generate_agent_card()
        self.assertIn("text/plain", card["defaultInputModes"])
        self.assertEqual(card["supportedInterfaces"][0]["protocolVersion"], "1.0")
        for method, role in (("SendMessage", "ROLE_USER"), ("message/send", "user")):
            response = bridge.handle_jsonrpc({"id": method, "method": method, "params": {"message": {
                "role": role, "messageId": method, "parts": [{"text": "hello"}],
            }}})["result"]
            task = response.get("task", response)
            self.assertTrue(task["contextId"])
            self.assertEqual(task["artifacts"][0]["parts"][0]["data"]["fields"]["text"], "hello")
        events = AGUIBridge(kernel).run_call_stream("run", "echo", {"text": "hello"}, thread_id="thread")
        self.assertEqual(events[0]["threadId"], "thread")
        tool_events = [event for event in events if event["type"].startswith("TOOL_CALL_")]
        self.assertEqual(len({event["toolCallId"] for event in tool_events}), 1)
        self.assertTrue(tool_events[-1]["messageId"])
        self.assertIn("hello", tool_events[-1]["content"])
        self.assertIn("RUN_FINISHED", AGUIBridge.to_sse(events))

    def test_agui_argument_policy_and_structured_confirmation(self):
        kernel = AgentKernel(capability=Capability(max_effect=EffectClass.SOFT_HOLD))
        kernel.register_tool("hold", lambda _: {"held": True}, effect=EffectClass.SOFT_HOLD)
        bridge = AGUIBridge(kernel, ui_clearance=Clearance(max_classification=DataClassification.INTERNAL))
        args = {"item": "chair", "email": "fictional@example.test"}
        hidden = bridge.run_call_stream("hidden", "hold", args, preview=True)
        self.assertEqual(next(event for event in hidden if event["type"] == "TOOL_CALL_ARGS")["delta"], "{}")
        visible = bridge.run_call_stream("visible", "hold", args, preview=True, argument_policy=DataPolicy(pii_fields=("email",)))
        fragment = next(event for event in visible if event["type"] == "TOOL_CALL_ARGS")["delta"]
        self.assertEqual(fragment, '{"email":"[PII_REDACTED]","item":"chair"}')
        interrupt = visible[-1]["outcome"]["interrupts"][0]
        self.assertEqual(interrupt["reason"], "confirmation_required")
        token = interrupt["metadata"]["a2ui"]["props"]["confirmToken"]
        done = bridge.run_call_stream("confirm", "hold", args, confirm_token=token)
        self.assertTrue(any(event["type"] == "TOOL_CALL_RESULT" for event in done))

    def test_canonical_json_rejects_lone_surrogates(self):
        with self.assertRaises(ValueError):
            canonical_json("\ud800")
        with self.assertRaises(ValueError):
            canonical_json({"\ud800": 1})
