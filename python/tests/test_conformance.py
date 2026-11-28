import json, pathlib, unittest
from sxp import (
    AgentKernel,
    AppConnector,
    Budget,
    BudgetExhaustedError,
    Capability,
    CapabilityEscalationError,
    Clearance,
    CoreEnvelope,
    DataClassification,
    DataPolicy,
    EffectClass,
    FieldRule,
    HandleStore,
    PrivacyViolationError,
    Reducer,
    SXPError,
    TaintLevel,
)
from sxp.bridges import ToolHostAdapter
from sxp.bridges.mcp import connect_mcp_config, handle_inbound_mcp_jsonrpc, map_mcp_annotations_to_effect, wrap_mcp_server
from sxp.budget import BudgetAccount
from sxp.canonical import canonical_bytes, canonical_json, content_hash
from sxp.policy import ResultProjection
from sxp.realtime import negotiate_0rtt_profile
from sxp.security import HardRail, evaluate_hard_rails
from sxp.transport import check_freshness, decode_ndjson_frame, encode_ndjson_frame, sign_envelope
from sxp.types import WireError, now_ms

VECTORS_PATH = pathlib.Path(__file__).resolve().parents[2] / "conformance" / "vectors.json"


class TestConformanceVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))

    def test_canonical_hashing(self):
        for case in self.vectors["canonical_hashing"]:
            with self.subTest(case["name"]):
                self.assertEqual(canonical_json(case["input"]), case["expected_canonical"])
                self.assertEqual(content_hash(case["input"]), case["expected_hash"])

    def test_wire_hmac_and_policy_addressing(self):
        case = self.vectors["wire_hmac"]
        envelope = CoreEnvelope.from_dict(case["envelope"])
        secret = case["secret"].encode()
        self.assertEqual(sign_envelope(envelope, secret), case["signature"])
        frame = encode_ndjson_frame(envelope, signing_secret=secret)
        self.assertEqual(decode_ndjson_frame(frame, signing_secret=secret).id, case["envelope"]["id"])
        case = self.vectors["ref_policy_addressing"]
        v2 = self.vectors["ref_policy_addressing_v2"]
        store = HandleStore(pii_identity_key=bytes.fromhex(v2["key_hex"]))
        ref = store.put(case["payload"], policy=DataPolicy.from_dict(case["policy"]), taint=TaintLevel(case["taint"]))
        self.assertEqual(ref.ref_id, v2["expected_ref_id"])
        masked = {**case["payload"], "nested": [{"mail": "[PII_REDACTED]"}]}
        legacy = {"payload": masked, "policy": case["policy"], "taint": case["taint"], "expires_at_ms": None}
        store.backend.put_raw(case["expected_ref_id"], b"SXP-REF/1\n" + canonical_bytes(legacy))
        self.assertEqual(store.get_l2(case["expected_ref_id"]), masked)

    def test_wire_freshness(self):
        window = self.vectors["wire_freshness"]
        for case in window["cases"]:
            with self.subTest(case["name"]):
                if case["expected"] == "ok":
                    check_freshness(case["payload"], window["window_ms"], current_ms=window["now_ms"])
                else:
                    with self.assertRaises(WireError) as raised:
                        check_freshness(case["payload"], window["window_ms"], current_ms=window["now_ms"])
                    self.assertEqual(raised.exception.code, case["expected"])

    def test_capability_attenuation(self):
        for case in self.vectors["capability_attenuation"]:
            with self.subTest(case["name"]):
                p, c = case["parent"], case["child"]
                parent = Capability(
                    allowed_actions=set(p["allowed_actions"]),
                    allowed_scopes=set(p["allowed_scopes"]),
                    max_effect=EffectClass(p["max_effect"]),
                    taint=TaintLevel(p["taint"]),
                    expires_at_ms=p["expires_at_ms"],
                )
                if case["should_succeed"]:
                    child = parent.attenuate(
                        allowed_actions=c["allowed_actions"], allowed_scopes=c["allowed_scopes"],
                        max_effect=EffectClass(c["max_effect"]), taint=TaintLevel(c["taint"]), expires_at_ms=c["expires_at_ms"],
                    )
                    self.assertEqual(child.max_effect, EffectClass(c["max_effect"]))
                else:
                    with self.assertRaises(CapabilityEscalationError):
                        parent.attenuate(
                            allowed_actions=c["allowed_actions"], allowed_scopes=c["allowed_scopes"],
                            max_effect=EffectClass(c["max_effect"]), taint=TaintLevel(c["taint"]), expires_at_ms=c["expires_at_ms"],
                        )

    def test_budget_reserve(self):
        for case in self.vectors["budget_reserve"]:
            with self.subTest(case["name"]):
                acct = BudgetAccount(limit=Budget(**case["limit"]))
                if case["should_succeed"]:
                    acct.check_and_consume(tokens=case["consume_tokens"], teardown=case["teardown"])
                else:
                    with self.assertRaises(BudgetExhaustedError) as ctx:
                        acct.check_and_consume(tokens=case["consume_tokens"], teardown=case["teardown"])
                    self.assertEqual(ctx.exception.teardown_available, case["teardown_available"])

    def test_l0_anti_spoofing(self):
        store = HandleStore()
        for case in self.vectors["l0_anti_spoofing"]:
            with self.subTest(case["name"]):
                h = store.put(case["payload"], taint=TaintLevel(case["taint"]), sender_l0_hint=case["sender_l0_hint"])
                if case["expect_sender_hint_ignored"]:
                    self.assertNotEqual(h.l0_summary, case["sender_l0_hint"])
                self.assertGreaterEqual(len(h.unprojected_fields), case["expect_min_unprojected_fields"])
                self.assertTrue(any("unprojected field" in a for a in h.anomalies))

    def test_profile_negotiation(self):
        for case in self.vectors["profile_negotiation"]:
            with self.subTest(case["name"]):
                self.assertEqual(negotiate_0rtt_profile(case["local"], case["remote"]).active, case["expected_active"])

    def test_credential_binding_vectors(self):
        for case in self.vectors["credential_binding"]:
            with self.subTest(case["name"]):
                p, c = case["parent"], case["child"]
                parent = Capability(
                    allowed_actions=set(p["allowed_actions"]),
                    allowed_scopes=set(p["allowed_scopes"]),
                    max_effect=EffectClass(p["max_effect"]),
                    taint=TaintLevel(p["taint"]),
                    expires_at_ms=p["expires_at_ms"],
                    credential_ref=p.get("credential_ref"),
                    credential_scopes=set(p.get("credential_scopes", [])),
                )
                if case["should_succeed"]:
                    child = parent.attenuate(
                        allowed_actions=c["allowed_actions"],
                        allowed_scopes=c["allowed_scopes"],
                        max_effect=EffectClass(c["max_effect"]),
                        taint=TaintLevel(c["taint"]),
                        expires_at_ms=c["expires_at_ms"],
                        credential_ref=c.get("credential_ref"),
                        credential_scopes=c.get("credential_scopes"),
                    )
                    self.assertEqual(child.credential_ref, case["expected_credential_ref"])
                else:
                    with self.assertRaises(CapabilityEscalationError):
                        parent.attenuate(
                            allowed_actions=c["allowed_actions"],
                            allowed_scopes=c["allowed_scopes"],
                            max_effect=EffectClass(c["max_effect"]),
                            taint=TaintLevel(c["taint"]),
                            expires_at_ms=c["expires_at_ms"],
                            credential_ref=c.get("credential_ref"),
                            credential_scopes=c.get("credential_scopes"),
                        )

    def test_privacy_clearance_vectors(self):
        for case in self.vectors["privacy_clearance"]:
            with self.subTest(case["name"]):
                p = Clearance.from_dict(case["parent"])
                c = case["child"]
                if case["should_succeed"]:
                    out = p.attenuate(
                        max_classification=DataClassification(c["max_classification"]),
                        allowed_residencies=c["allowed_residencies"],
                        allowed_purposes=c["allowed_purposes"],
                    )
                    self.assertEqual(out.max_classification, DataClassification(c["max_classification"]))
                else:
                    with self.assertRaises(PrivacyViolationError):
                        p.attenuate(
                            max_classification=DataClassification(c["max_classification"]),
                            allowed_residencies=c["allowed_residencies"],
                            allowed_purposes=c["allowed_purposes"],
                        )

    def test_extractive_span_grounding_vectors(self):
        for case in self.vectors["extractive_span_grounding"]:
            with self.subTest(case["name"]):
                schema = {k: FieldRule(**v) for k, v in case["schema"].items()}
                reducer = Reducer(schema)
                if case["should_succeed"]:
                    data, spans = reducer.extract_spans(case["source_text"], lambda _: case["spans"])
                    self.assertEqual(data, case["expected"])
                    self.assertEqual(len(spans), len(schema))
                else:
                    with self.assertRaises(SXPError):
                        reducer.extract_spans(case["source_text"], lambda _: case["spans"])

    def test_hardrail_anti_evasion_vectors(self):
        for case in self.vectors["hardrail_anti_evasion"]:
            with self.subTest(case["name"]):
                if case["kind"] == "deny_domains":
                    rail = HardRail.deny_domains(case["domains"])
                else:
                    rail = HardRail.max_spend(case["max"], case["field"], min_effect=EffectClass.READ)
                if case["should_block"]:
                    with self.assertRaises(SXPError):
                        evaluate_hard_rails([rail], action="op", args=case["args"], effect=EffectClass.READ, branch_tainted=False, is_preview=False, has_confirm_token=False)
                else:
                    evaluate_hard_rails([rail], action="op", args=case["args"], effect=EffectClass.READ, branch_tainted=False, is_preview=False, has_confirm_token=False)

    def test_mcp_annotation_mapping_vectors(self):
        for case in self.vectors["mcp_annotation_mapping"]:
            with self.subTest(case["name"]):
                eff = map_mcp_annotations_to_effect(case["annotations"], default_mutating=case["default_mutating"])
                self.assertEqual(eff.value, case["expected_effect"])


class TestResultProjection(unittest.TestCase):
    def setUp(self):
        root = VECTORS_PATH.parents[1]
        self.config = json.loads((root / "examples/ticket-projection.json").read_text(encoding="utf-8"))
        self.cases = json.loads(VECTORS_PATH.with_name("result-projection.json").read_text(encoding="utf-8"))
        self.projection = ResultProjection(self.config)

    def test_portable_projection(self):
        for index, case in enumerate(self.cases, start=1):
            with self.subTest(case=index):
                if case["expect"] is None:
                    self.assertFalse(self.projection.explain(case["result"])["allowed"])
                    with self.assertRaisesRegex(SXPError, "Read result"):
                        self.projection.project(case["result"])
                else:
                    projected = self.projection.project(case["result"])
                    self.assertEqual(canonical_bytes(projected), canonical_bytes(case["expect"]))
                    self.assertEqual(self.projection.explain(case["result"]), {"allowed": True, "fields": sorted(projected)})

        with self.assertRaises(ValueError):
            ResultProjection({**self.config, "version": True})
        with self.assertRaises(ValueError):
            ResultProjection({**self.config, "fields": {"x": {"kind": "string"}}})

    def test_projection_keeps_data_policy_and_existing_branch_taint(self):
        kernel = AgentKernel(capability=Capability(max_effect=EffectClass.UNVERIFIED_WRITE))
        output_policy = DataPolicy(classification=DataClassification.INTERNAL)
        kernel.register_tool("read", lambda _: self.cases[0]["result"], untrusted=True,
                             result_projection=ResultProjection(self.config, declassify=True), output_policy=output_policy)
        kernel.register_tool("raw", lambda _: self.cases[0]["result"], untrusted=True)
        kernel.register_tool("invalid", lambda _: self.cases[3]["result"], untrusted=True,
                             result_projection=self.projection)
        snapshots = []
        writes = []
        kernel.register_tool("update", lambda args: writes.append(args) or {"ok": True}, effect=EffectClass.UNVERIFIED_WRITE,
                             requires_human_approval=True, preview_requires_effect=True,
                             state_snapshot_fn=lambda args: snapshots.append(args) or args)
        allowed = kernel.call("read", {}, sender_l0_hint="untrusted summary")["handle"]
        self.assertEqual(kernel.store.get_l2(allowed.ref_id), self.cases[0]["expect"])
        self.assertEqual(allowed.policy, output_policy)
        self.assertNotIn("untrusted summary", allowed.l0_summary)
        self.assertFalse(kernel.dag.branch_taint["main"])
        args = {"id": "T-42"}
        preview = kernel.call("update", args, preview=True)
        self.assertTrue(preview["paused_for_human"])
        self.assertEqual(writes, [])
        token = preview["lease"].confirm_token
        kernel.approve_preview(token)
        kernel.call("update", args, confirm_token=token)
        self.assertEqual(writes, [args])

        with self.assertRaises(SXPError):
            kernel.call("invalid", {})
        self.assertEqual(kernel.export_audit_log()[-1]["status"], "RESULT_PROJECTION_REJECTED")

        kernel.call("raw", {})
        after_raw = kernel.call("read", {})["handle"]
        self.assertEqual(after_raw.taint, TaintLevel.UNTRUSTED_DATA)
        with self.assertRaises(CapabilityEscalationError):
            kernel.call("update", {"id": "T-42"}, preview=True)
        self.assertEqual(len(snapshots), 2)
        with self.assertRaises(ValueError):
            kernel.register_tool("write", lambda _: None, effect=EffectClass.UNVERIFIED_WRITE,
                                 result_projection=self.projection)

    def test_host_handoff_preserves_policy_source_and_authority(self):
        cap = Capability(max_effect=EffectClass.UNVERIFIED_WRITE)
        source, receiver = AgentKernel(capability=cap), AgentKernel(capability=cap)
        source_host, receiver_host = ToolHostAdapter(source), ToolHostAdapter(receiver)
        policy = DataPolicy(classification=DataClassification.CONFIDENTIAL, ephemeral=True, ttl_ms=60_000)
        raw = source_host.ingest_result("Ticket T-42. Private text.", policy=policy)
        self.assertEqual(raw.taint, TaintLevel.UNTRUSTED_DATA)
        self.assertEqual(source.inspect(raw.ref_id, view="raw")["data"], "Ticket T-42. Private text.")

        projection = ResultProjection({"version": 1, "fields": {"id": {"kind": "identifier"}}})

        def extract(text):
            return {"id": text.split()[1].rstrip(".")}

        with self.assertRaises(PrivacyViolationError):
            source.project_handoff(raw.ref_id, AgentKernel(), projection=projection, extract=extract)

        def bad_extract(text):
            raise ValueError(text)

        with self.assertRaises(SXPError) as rejected:
            source.project_handoff(raw.ref_id, receiver, projection=projection, extract=bad_extract)
        self.assertEqual(rejected.exception.code, "RESULT_PROJECTION_REJECTED")
        self.assertNotIn("Private text", rejected.exception.to_diagnostic())

        derived = source.project_handoff(raw.short_id, receiver, projection=projection, extract=extract)
        self.assertEqual(derived.expires_at_ms, raw.expires_at_ms)
        self.assertEqual(derived.policy, raw.policy)
        self.assertIsNone(receiver.store.get_handle(raw.ref_id))
        selected = receiver.inspect(derived.ref_id, view="raw")["data"]
        self.assertEqual(selected, {"source_ref": raw.ref_id, "fields": {"id": "T-42"}})
        self.assertTrue(source.dag.branch_taint["main"])
        self.assertFalse(receiver.dag.branch_taint["main"])

        writes = []
        app = AppConnector("local")
        app.action("update", lambda args: writes.append(args) or {"ok": True}, effect=EffectClass.UNVERIFIED_WRITE)
        receiver_host.attach(app)
        preview = receiver_host.invoke("local.update", selected["fields"])
        self.assertEqual(preview["kind"], "approval_required")
        self.assertEqual(writes, [])
        token = preview["preview"]["lease"].confirm_token
        receiver.approve_preview(token)
        receiver.call("local.update", selected["fields"], confirm_token=token)
        self.assertEqual(writes, [{"id": "T-42"}])

        other = source_host.ingest_result("Ticket T-42. Different source.", policy=policy)
        self.assertNotEqual(source.project_handoff(other.ref_id, receiver, projection=projection, extract=extract).ref_id,
                            derived.ref_id)
        expired = source.store.put("Ticket T-42.", policy=policy, expires_at_ms=now_ms() - 1)
        with self.assertRaisesRegex(KeyError, "expired"):
            source.project_handoff(expired.ref_id, receiver, projection=projection, extract=extract)

        source_log = source.export_audit_log()
        receiver_log = receiver.export_audit_log()
        self.assertTrue(AgentKernel.verify_audit_chain(source_log))
        self.assertTrue(AgentKernel.verify_audit_chain(receiver_log))
        self.assertNotIn("Private text", json.dumps(source_log))
        blocked = [entry for entry in source_log if entry["event"] == "handoff.blocked"]
        self.assertEqual([entry["status"] for entry in blocked], ["PRIVACY_VIOLATION", "RESULT_PROJECTION_REJECTED"])
        projected_events = [entry for entry in source_log if entry["event"] == "handoff.project"]
        received_events = [entry for entry in receiver_log if entry["event"] == "handoff.receive"]
        self.assertTrue(projected_events and received_events)
        self.assertEqual(projected_events[0]["ref_id"], derived.ref_id)
        self.assertEqual(received_events[0]["details"]["source_ref"], raw.ref_id)

        raw_cfg = {"version": 1, "fields": {"id": {"kind": "identifier"}}}
        with self.assertRaises(TypeError):
            source.register_tool("bad", lambda _: {}, result_projection=raw_cfg)
        with self.assertRaises(TypeError):
            AppConnector("bad").action("read", lambda _: {}, result_projection=raw_cfg)
        with self.assertRaises(TypeError):
            wrap_mcp_server("bad", server_origin="fixture", rpc_fn=lambda _: {"result": {"tools": []}}, result_projections={"x": raw_cfg})
        with self.assertRaises(TypeError):
            source.project_handoff(raw.ref_id, receiver, projection=raw_cfg, extract=extract)

    def test_projected_mcp_results_and_references(self):
        def rpc(request):
            method = request["method"]
            if method == "tools/list":
                return {"result": {"tools": [{"name": "lookup", "annotations": {"readOnlyHint": True}}]}}
            if method == "tools/call":
                return {"result": self.cases[0]["result"]}
            return {"result": {"resources": []}}

        kernel = AgentKernel()
        config = {"mcpServers": {"tickets": {"sxp": {"readOnlyTools": ["lookup"], "resultProjections": {"lookup": self.config}}}}}
        connect_mcp_config(kernel, config, rpc_factory=lambda server, entry: rpc)
        result = handle_inbound_mcp_jsonrpc(kernel, {
            "id": 1, "method": "tools/call", "params": {"name": "tickets.lookup"},
        })["result"]
        self.assertEqual(result["structuredContent"], self.cases[0]["expect"])
        self.assertNotIn("private", json.dumps(result))
        ref = result["_meta"]["sxp_ref_id"]
        resource = handle_inbound_mcp_jsonrpc(kernel, {
            "id": 2, "method": "resources/read", "params": {"uri": f"sxp://ref/{ref}"},
        })["result"]
        self.assertNotIn("private", json.dumps(resource))
        self.assertIn("T-42", json.dumps(resource))

        with self.assertRaisesRegex(ValueError, "advertised"):
            connect_mcp_config(AgentKernel(), {"mcpServers": {
                "tickets": {"sxp": {"resultProjections": {"typo": self.config}}},
            }}, rpc_factory=lambda server, entry: rpc)


if __name__ == "__main__":
    unittest.main()
