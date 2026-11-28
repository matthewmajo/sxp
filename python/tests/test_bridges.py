import io
import json
import os
import pathlib
import subprocess
import sys
import unittest
from sxp import AgentKernel, AppConnector, Capability, Clearance, DataClassification, DataPolicy, EffectClass, ElicitationNeeded, FieldRule, HardRail
from sxp.bridges import (
    A2ABridge,
    AGUIBridge,
    connect_mcp_config,
    export_tools_anthropic,
    export_tools_gemini,
    export_tools_openai,
    handle_inbound_mcp_jsonrpc,
    serve_mcp_stdio,
    wrap_a2a_peer,
    wrap_http_endpoint,
    wrap_mcp_server,
    wrap_openapi_spec,
)


class TestBidirectionalBridges(unittest.TestCase):
    def test_bidirectional_mcp_10_saas_config_progressive_facade_and_stdio(self):
        srv = AgentKernel(agent_id="srv")
        app = AppConnector("docs", summary="Workspace docs", untrusted=False)
        app.action("search", lambda a: {"hits": [a["q"]]}, description="Search docs")
        app.resource("app://docs/guide", lambda: {"text": "Hello SXP"}, description="Guide")
        srv.connect_app(app)
        srv.register_tool("secret_admin", lambda _: {"s": 1}, output_policy=DataPolicy(classification=DataClassification.RESTRICTED))
        srv.register_prompt("sum", "Summarize {topic}", description="Summary")

        pub = Clearance(max_classification=DataClassification.INTERNAL)
        # Self-describing 2-tool progressive facade hides RESTRICTED tools & shows L0 app catalog!
        facade = handle_inbound_mcp_jsonrpc(srv, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, caller_clearance=pub, progressive_facade=True)
        self.assertEqual([t["name"] for t in facade["result"]["tools"]], ["sxp_inspect", "sxp_call"])
        self.assertIn("app:docs", facade["result"]["tools"][0]["description"])
        self.assertNotIn("secret_admin", facade["result"]["tools"][0]["description"])

        # Resource read & subscribe & prompts
        rread = handle_inbound_mcp_jsonrpc(srv, {"jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": {"uri": "app://docs/guide"}}, caller_clearance=pub)
        self.assertIn("Hello SXP", rread["result"]["contents"][0]["text"])
        self.assertTrue(handle_inbound_mcp_jsonrpc(srv, {"jsonrpc": "2.0", "id": 3, "method": "resources/subscribe", "params": {"uri": "app://docs/guide"}})["result"]["subscribed"])
        self.assertEqual(handle_inbound_mcp_jsonrpc(srv, {"jsonrpc": "2.0", "id": 4, "method": "prompts/get", "params": {"name": "sum", "arguments": {"topic": "SXP"}}})["result"]["messages"][0]["content"]["text"], "Summarize SXP")

        # Outbound wrap_mcp_server
        client = AgentKernel(agent_id="cli")
        # The host operates this server, so it opts in to believing its annotations (an unknown server's would not lower a tool).
        client.connect_app(wrap_mcp_server(
            "remote", server_origin="mcp.local", rpc_fn=lambda req: handle_inbound_mcp_jsonrpc(srv, req, caller_clearance=pub),
            trust_upstream_annotations=True,
        ))
        res = client.call("remote.docs.search", {"q": "sxp"})
        self.assertIn("sxp", str(client.store.get_l2(res["handle"].short_id)))

        # 1-line connect_mcp_config for 10 SaaS MCP servers
        saas = ["github", "slack", "linear", "notion", "stripe", "postgres", "jira", "figma", "sentry", "datadog"]
        cfg = {"mcpServers": {s: {"command": "npx", "args": ["-y", f"@ex/{s}"]} for s in saas}}
        k10 = AgentKernel(mode="compact")
        out = connect_mcp_config(
            k10,
            cfg,
            rpc_factory=lambda sid, _: (
                lambda req: {"jsonrpc": "2.0", "id": req["id"], "result": {"tools": [{"name": f"op_{i}", "description": f"{sid} {i}"} for i in range(15)]}}
                if req["method"] == "tools/list"
                else {"jsonrpc": "2.0", "id": req["id"], "result": {"resources": []} if req["method"] == "resources/list" else {"sid": sid}}
            ),
        )
        self.assertEqual(len(out["connected"]), 10)
        self.assertEqual(len(k10.targets), 150)
        self.assertNotIn("inputSchema", k10.project_immutable_prefix())

        # Stdio server loop + CLI host-config
        stdin_buf, stdout_buf = io.BytesIO((json.dumps({"jsonrpc": "2.0", "id": 9, "method": "prompts/list"}) + "\n").encode()), io.BytesIO()
        self.assertEqual(serve_mcp_stdio(srv, reader=stdin_buf, writer=stdout_buf), 1)
        self.assertEqual(json.loads(stdout_buf.getvalue())["result"]["prompts"][0]["name"], "sum")

        env = {**os.environ, "PYTHONPATH": str(pathlib.Path(__file__).resolve().parents[1])}
        proc = subprocess.run([sys.executable, "-m", "sxp", "host-config", "--host", "cursor", "--config", ".mcp.json"], env=env, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("mcpServers", json.loads(proc.stdout))

    def test_bidirectional_a2a_agui_openapi_and_providers(self):
        ledger = {"held": 0}
        k = AgentKernel(agent_id="booker", capability=Capability(max_effect=EffectClass.SOFT_HOLD), rails=[])

        def reserve(args):
            if "cabin" not in args:
                raise ElicitationNeeded("Cabin?", kind="disambiguate", field_rules={"cabin": FieldRule("enum", allowed=["economy", "business"])})
            ledger["held"] += 1
            return {"ok": True, "cabin": args["cabin"]}

        k.register_tool("reserve", reserve, effect=EffectClass.SOFT_HOLD, output_policy=DataPolicy(classification=DataClassification.PUBLIC), undo_factory=lambda a, _: (lambda: ledger.__setitem__("held", ledger["held"] - 1)))
        k.register_tool("secret", lambda _: {}, output_policy=DataPolicy(classification=DataClassification.RESTRICTED))

        bridge = A2ABridge(k, trusted_input=True, caller_clearance=Clearance(max_classification=DataClassification.PUBLIC))
        card = bridge.generate_agent_card()
        self.assertIn("reserve", [s["id"] for s in card["skills"]])
        self.assertNotIn("secret", [s["id"] for s in card["skills"]])

        r1 = bridge.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "message/send", "params": {"id": "t1", "skill": "reserve", "args": {}}})
        self.assertEqual(r1["result"]["status"]["state"], "input-required")
        r2 = bridge.handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "message/send", "params": {"id": "t1", "input": {"cabin": "economy"}}})
        self.assertEqual(r2["result"]["status"]["state"], "completed")
        self.assertEqual(ledger["held"], 1)
        r3 = bridge.handle_jsonrpc({"jsonrpc": "2.0", "id": 3, "method": "tasks/cancel", "params": {"id": "t1"}})
        self.assertEqual(r3["result"]["status"]["state"], "canceled")
        self.assertEqual(ledger["held"], 0)
        self.assertTrue(any("event: task.artifact" in c for c in bridge.stream_sse({"id": "t2", "skill": "reserve", "args": {"cabin": "business"}})))

        # Outbound A2A input-required -> ElicitationNeeded
        caller = AgentKernel()
        caller.register_tool(wrap_a2a_peer("peer", lambda _: {"status": {"state": "input-required", "message": {"text": "Need ID"}}}, peer_origin="partner.test"))
        self.assertTrue(caller.call("peer", {})["paused_for_elicitation"])

        # AG-UI / A2UI + OpenAPI + HTTP + Providers
        k2 = AgentKernel(rails=[HardRail.require_preview_for_writes(), HardRail.require_human_approval_for_irreversible()])
        k2.register_tool("delete_repo", lambda a: {"deleted": a["repo"]}, effect=EffectClass.IRREVERSIBLE, requires_human_approval=True)
        k2.register_tool(wrap_http_endpoint("status", lambda _: {"ok": True}, origin_url="https://status.test"))
        k2.connect_app(wrap_openapi_spec("billing", {"info": {"title": "Billing"}, "paths": {"/inv/{id}": {"get": {"operationId": "get_inv"}}}}, lambda m, p, a: {"m": m}))
        evs = AGUIBridge(k2).run_call_stream("r1", "delete_repo", {"repo": "x"}, preview=True)
        self.assertEqual(evs[-1]["outcome"]["interrupts"][0]["metadata"]["a2ui"]["component"], "ConfirmCard")
        self.assertEqual(len(export_tools_openai(k2)), 3)
        self.assertEqual(len(export_tools_anthropic(k2)), 3)
        self.assertEqual(len(export_tools_gemini(k2)), 3)


if __name__ == "__main__":
    unittest.main()
