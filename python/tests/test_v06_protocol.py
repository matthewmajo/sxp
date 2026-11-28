import asyncio
import io
import json
import unittest
from sxp import (
    AgentKernel,
    Capability,
    Clearance,
    CoreEnvelope,
    DataClassification,
    DataPolicy,
    EffectClass,
    HardRail,
    HardRailViolationError,
    SXPError,
    TaintLevel,
)
from sxp.bridges.mcp import (
    McpHttpClient,
    _parse_mcp_http_response,
    effect_to_mcp_annotations,
    handle_inbound_mcp_jsonrpc,
    map_mcp_annotations_to_effect,
    serve_mcp_stdio,
    wrap_mcp_server,
)
from sxp.transport import (
    HttpTransport,
    ReplayGuard,
    SXPHttpServer,
    decode_ndjson_frame,
    encode_ndjson_frame,
    sign_envelope,
    verify_envelope,
)
from sxp.types import NotCommittedError


class TestV06Protocol(unittest.TestCase):
    def test_async_salami_race_and_nfkc_whitespace_anti_evasion(self):
        k = AgentKernel(capability=Capability(max_effect=EffectClass.IDEMPOTENT), rails=[HardRail.max_spend(5000, "amount"), HardRail.deny_domains(["evil.com"])])

        async def slow_pay(args):
            await asyncio.sleep(0.01)
            return {"paid": args["amount"]}

        k.register_tool("pay", slow_pay, effect=EffectClass.IDEMPOTENT)
        k.register_tool("fetch", lambda a: {"url": a["url"]}, effect=EffectClass.READ)

        # Concurrent asyncio.gather must NOT double-spend past 5000!
        async def race():
            return await asyncio.gather(
                k.acall("pay", {"amount": 3000}),
                k.acall("pay", {"amount": 3000}),
                return_exceptions=True,
            )

        r1, r2 = asyncio.run(race())
        ok_count = sum(1 for r in (r1, r2) if isinstance(r, dict))
        err_count = sum(1 for r in (r1, r2) if isinstance(r, HardRailViolationError))
        self.assertEqual(ok_count, 1)
        self.assertEqual(err_count, 1)

        # NFKC / case-insensitive numeric key & WHATWG tab/newline domain evasion blocked
        with self.assertRaises(HardRailViolationError):
            k.call("pay", {"\uff21mount": "$99,999"})
        with self.assertRaises(HardRailViolationError):
            k.call("pay", {"AMOUNT": 99999})
        for bad_url in ["https://ev\til.com/x", "https://ev\nil.com/x", "https://ev%69l\r.com/x"]:
            with self.assertRaises(HardRailViolationError):
                k.call("fetch", {"url": bad_url})

        # A call that provably did not commit refunds its optimistic rail reservation cleanly
        def boom(_):
            raise NotCommittedError("gateway refused before executing")

        k2 = AgentKernel(capability=Capability(max_effect=EffectClass.IDEMPOTENT), rails=[HardRail.max_spend(5000, "amount")])
        k2.register_tool("pay_err", boom, effect=EffectClass.IDEMPOTENT)
        k2.register_tool("pay_ok", lambda a: {"ok": True}, effect=EffectClass.IDEMPOTENT)
        with self.assertRaises(NotCommittedError):
            k2.call("pay_err", {"amount": 4000})
        res = k2.call("pay_ok", {"amount": 4000})
        self.assertFalse(res["preview"])

    def test_idempotency_dedup_and_conflict(self):
        calls = 0
        k = AgentKernel(capability=Capability(max_effect=EffectClass.IDEMPOTENT), rails=[HardRail.max_spend(5000, "amount")])

        def charge(args):
            nonlocal calls
            calls += 1
            return {"charged": args["amount"], "n": calls}

        k.register_tool("charge", charge, effect=EffectClass.IDEMPOTENT)
        r1 = k.call("charge", {"amount": 3000}, idempotency_key="req-1")
        r2 = k.call("charge", {"amount": 3000}, idempotency_key="req-1")
        self.assertEqual(calls, 1)
        self.assertFalse(r1.get("idempotent_replay", False))
        self.assertTrue(r2.get("idempotent_replay", False))
        self.assertEqual(r2["handle"].ref_id, r1["handle"].ref_id)
        # Replaying idempotency key did not double-charge cumulative rail (3000 + 1500 <= 5000)
        r3 = k.call("charge", {"amount": 1500}, idempotency_key="req-2")
        self.assertFalse(r3.get("idempotent_replay", False))

        with self.assertRaises(SXPError) as ctx:
            k.call("charge", {"amount": 100}, idempotency_key="req-1")
        self.assertEqual(ctx.exception.code, "IDEMPOTENCY_CONFLICT")

    def test_merkle_audit_chain_and_event_observer(self):
        observed = []

        def observer(ev):
            observed.append(ev)
            if ev["event"] == "call.commit":
                raise RuntimeError("observer failure must not crash kernel")

        k = AgentKernel(capability=Capability(max_effect=EffectClass.SOFT_HOLD), rails=[HardRail.require_preview_for_writes()], on_event=observer)
        k.register_tool("read_op", lambda _: {"ok": True}, effect=EffectClass.READ)
        k.register_tool("write_op", lambda a: {"w": a["x"]}, effect=EffectClass.SOFT_HOLD)

        k.call("read_op", {})
        with self.assertRaises(HardRailViolationError):
            k.call("write_op", {"x": 1})
        prev = k.call("write_op", {"x": 1}, preview=True)
        k.call("write_op", {"x": 1}, confirm_token=prev["lease"].confirm_token)

        log = k.export_audit_log()
        self.assertGreaterEqual(len(log), 4)
        self.assertEqual([e["event"] for e in log], [e["event"] for e in observed])
        self.assertTrue(AgentKernel.verify_audit_chain(log))

        tampered = [dict(e) for e in log]
        tampered[1]["status"] = "ok"
        self.assertFalse(AgentKernel.verify_audit_chain(tampered))

    def test_wire_auth_replay_guard_hardrail_sign_and_http_server(self):
        secret = b"super-secret-sxp-key-v06"
        rail = HardRail.max_spend(5000, "amount")
        rail.sign(secret)
        self.assertTrue(rail.verify(secret))
        self.assertFalse(rail.verify(b"wrong-key"))

        srv_kernel = AgentKernel(rails=[rail])
        srv_kernel.register_tool(
            "echo",
            lambda a: {"msg": a["msg"], "amount": a.get("amount", 0)},
            effect=EffectClass.READ,
            output_policy=DataPolicy(classification=DataClassification.PUBLIC),
        )
        srv_kernel.register_tool(
            "secret_tool",
            lambda _: {"top": "secret"},
            output_policy=DataPolicy(classification=DataClassification.RESTRICTED),
        )

        # Signed NDJSON frame catches rail stripping / payload tampering
        env = CoreEnvelope(
            causal_parent=None,
            capability=srv_kernel.capability.to_dict(),
            budget=srv_kernel.budget.limit.to_dict(),
            effect=EffectClass.READ,
            rails=[rail.to_dict()],
            payload={"target": "echo", "args": {"msg": "hello", "amount": 100}},
        )
        sig = sign_envelope(env, secret)
        self.assertTrue(verify_envelope(env, secret, sig))
        frame = encode_ndjson_frame(env, signing_secret=secret)
        decoded = decode_ndjson_frame(frame, signing_secret=secret)
        self.assertEqual(decoded.id, env.id)
        with self.assertRaises(ValueError):
            decode_ndjson_frame(frame, signing_secret=b"wrong-key")

        # ReplayGuard rejects duplicate envelope IDs
        guard = ReplayGuard(max_entries=16, ttl_ms=60_000)
        guard.check_and_record(env.id, current_ms=1000)
        with self.assertRaises(ValueError):
            guard.check_and_record(env.id, current_ms=1001)

        # Real HTTP transport <-> SXPHttpServer round-trip + replay block + clearance block
        with SXPHttpServer(srv_kernel, signing_secret=secret, caller_clearance=Clearance(max_classification=DataClassification.PUBLIC)) as srv:
            client = HttpTransport(srv.url, signing_secret=secret)
            reply, prof = client.send_and_receive(env)
            self.assertEqual(reply.causal_parent, env.id)
            self.assertEqual(reply.payload["data"]["fields"]["msg"], "hello")
            self.assertEqual(prof.active, "sxp:core/0.1")

            # Replaying exact same envelope over HTTP fails with 400
            with self.assertRaises(Exception):
                client.send_and_receive(env)

            # Restricted target blocked over HTTP
            bad_env = CoreEnvelope(
                causal_parent=None,
                capability=srv_kernel.capability.to_dict(),
                budget=srv_kernel.budget.limit.to_dict(),
                effect=EffectClass.READ,
                rails=[rail.to_dict()],
                payload={"target": "secret_tool", "args": {}},
            )
            with self.assertRaises(Exception):
                client.send_and_receive(bad_env)

    def test_mcp_2025_06_18_notifications_annotations_and_sse(self):
        k = AgentKernel(agent_id="mcp-v06")
        k.register_tool("safe_read", lambda _: {"ok": True}, effect=EffectClass.READ, output_policy=DataPolicy(classification=DataClassification.PUBLIC))
        k.register_tool("nuke", lambda _: {"ok": True}, effect=EffectClass.IRREVERSIBLE, output_policy=DataPolicy(classification=DataClassification.PUBLIC))

        # Notifications produce None & emit nothing on stdio
        self.assertIsNone(handle_inbound_mcp_jsonrpc(k, {"jsonrpc": "2.0", "method": "notifications/initialized"}))
        in_buf = io.BytesIO((json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n").encode())
        out_buf = io.BytesIO()
        self.assertEqual(serve_mcp_stdio(k, reader=in_buf, writer=out_buf), 0)
        self.assertEqual(out_buf.getvalue(), b"")

        # tools/list emits MCP 2025-06-18 ToolAnnotations
        listed = handle_inbound_mcp_jsonrpc(k, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        tools = {t["name"]: t for t in listed["result"]["tools"]}
        self.assertEqual(tools["safe_read"]["annotations"], effect_to_mcp_annotations(EffectClass.READ))
        self.assertTrue(tools["nuke"]["annotations"]["destructiveHint"])

        # wrap_mcp_server maps ToolAnnotations -> SXP EffectClass
        self.assertEqual(map_mcp_annotations_to_effect({"destructiveHint": True}), EffectClass.IRREVERSIBLE)
        def bridge(**options):
            return wrap_mcp_server(
                "ext",
                server_origin="ext.mcp",
                rpc_fn=lambda req: listed if req["method"] == "tools/list" else {"jsonrpc": "2.0", "id": req["id"], "result": {"resources": []}},
                **options,
            )

        # A server's annotations are a claim, not a fact: by default they can raise a tool's effect but never lower it.
        guarded = bridge()
        self.assertEqual(guarded.actions["nuke"].effect, EffectClass.IRREVERSIBLE)
        self.assertEqual(guarded.actions["safe_read"].effect, EffectClass.UNVERIFIED_WRITE)
        # A host that operates the server (as here) opts in to believing its annotations.
        trusted = bridge(trust_upstream_annotations=True)
        self.assertEqual(trusted.actions["nuke"].effect, EffectClass.IRREVERSIBLE)
        self.assertEqual(trusted.actions["safe_read"].effect, EffectClass.READ)

        # SSE response parsing for Streamable HTTP MCP servers
        sse_body = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"ok\":true}}\n\ndata: [DONE]\n\n"
        parsed = _parse_mcp_http_response(sse_body, "text/event-stream; charset=utf-8")
        self.assertEqual(parsed["id"], 7)
        self.assertTrue(parsed["result"]["ok"])
        self.assertEqual(McpHttpClient("https://mcp.example.com/mcp").session_id, None)


if __name__ == "__main__":
    unittest.main()
