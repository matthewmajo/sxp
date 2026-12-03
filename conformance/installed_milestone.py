"""Run from an independent consumer directory after installing the Python wheel."""

import json
from pathlib import Path
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory

from sxp import AgentKernel, Capability, Clearance, DataClassification
from sxp.bridges.mcp import McpServer, serve_mcp_http
from sxp.bridges.mcp_proxy import McpGuardProxy
from sxp.bridges.pins import contract_hashes
from sxp.grants import attenuate, mint, verify
from sxp.harness import load_skill
from sxp.state import SQLiteStateStore
from sxp.types import SXPError


def annotations(tools):
    assert tools
    for tool in tools:
        hints = tool["annotations"]
        assert set(hints) == {
            "readOnlyHint",
            "destructiveHint",
            "idempotentHint",
            "openWorldHint",
        }
        assert all(type(value) is bool for value in hints.values())


def smoke(root):
    metadata = {"id": 1, "method": "tools/list"}
    store = SQLiteStateStore(root / "state.sqlite")
    clearance = Clearance(max_classification=DataClassification.CONFIDENTIAL)
    kernel = AgentKernel(state_store=store, capability=Capability(clearance=clearance))
    server = McpServer(kernel)

    @server.tool(effect="read")
    def lookup(id: str):
        """Look up a ticket by ID."""
        return {"id": id}

    @server.tool(effect="read", policy="confidential", redact_fields=["secret"])
    def source():
        return {"secret": "hidden"}

    @server.tool(effect="read", accepts_ref=True, sink_clearance=clearance)
    def count(value: dict):
        return len(value["secret"])

    tools = server.dispatch(metadata, principal="local")["result"]["tools"]
    annotations(tools)
    proxy = McpGuardProxy(kernel)
    annotations(proxy.handle(metadata)["result"]["tools"])
    key = secrets.token_bytes(32)
    grant = attenuate(
        mint(key, grant_id="g", mission_id="m", aud="provider"),
        {"tools": ["source", "count"]},
    )
    kernel.grant_verifier = lambda g: verify(g, key, aud="provider", mission_id="m")

    def invoke(name, args):
        return server.dispatch(
            {
                "id": 2,
                "method": "tools/call",
                "params": {"name": name, "arguments": args, "grant": grant},
            },
            principal="local",
        )["result"]

    result = invoke("source", {})
    assert "hidden" not in str(result)
    count_ref = invoke("count", {"value": result["content"][0]["text"]})[
        "structuredContent"
    ]["ref"]
    assert kernel.store.get_l2(count_ref, clearance=clearance) == 6
    limited = attenuate(grant, {"max_spend_usd": 1})
    assert store.reserve_grant_spend("g", 1_000_000, 1_000_000)[0]
    try:
        kernel.call("source", {}, grant=limited, quoted_cost_usd=0.01)
    except SXPError as exc:
        assert exc.code == "HARD_RAIL:mission_grant"
    else:
        raise AssertionError("Kernel exceeded the external grant reservation")
    skill = root / "notes"
    skill.mkdir()
    (skill / "SKILL.md").write_text(
        'Task\n```sxp-policy\n{"max_effect":"read"}\n```\n', encoding="utf-8"
    )
    (root / "AGENTS.md").write_text(
        '```sxp-policy\n{"allowed_tools":["Read"]}\n```\n', encoding="utf-8"
    )
    reviewed = {
        t["name"]: {
            **contract_hashes(t),
            "effect": "read" if t["name"] == "lookup" else "unverified_write",
        }
        for t in tools
    }
    pins = {
        "version": 1,
        "servers": {"notes": reviewed},
        "skills": {"notes": {"hash_alg": "sha256", "bundle_sha256": load_skill(skill)["bundle_sha256"]}},
    }
    (root / "sxp.pins.json").write_text(json.dumps(pins))
    token = secrets.token_urlsafe(24)
    http = serve_mcp_http(server, bearer_token=token)
    try:
        config = root / "mcp.json"
        config.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "notes": {
                            "url": http.url,
                            "headers": {"Authorization": "Bearer " + token},
                            "sxp": {"protocolVersion": "2026-07-28"},
                        }
                    }
                }
            )
        )
        caller = AgentKernel.from_mcp_config(config)
        assert caller.call("notes.lookup", {"id": "T-42"})[
            "handle"
        ].short_id.startswith("REF#")
        caller.teardown()
    finally:
        http.close()
    parent = AgentKernel.from_workspace(root)
    parent.register_tool("Read", lambda args: "ok")
    child = parent.activate_skill(skill).fork()
    checkpoint = child.snapshot()
    assert child.branch_from(checkpoint).call("Read", {})["handle"]
    (skill / "new").write_text("added")
    try:
        parent.activate_skill(skill)
    except SXPError as exc:
        assert exc.code == "SKILL_PIN_MISMATCH"
    else:
        raise AssertionError("Changed skill ran")
    for tool, expected in [("Read", "allow"), ("Edit", "deny")]:
        event = {
            "session_id": "installed",
            "tool_name": tool,
            "tool_input": {"path": "notes"},
        }
        proc = subprocess.run(
            [sys.executable, "-m", "sxp", "hook", "pre-tool", "--workspace", str(root)],
            input=json.dumps(event),
            text=True,
            capture_output=True,
        )
        assert proc.returncode == (2 if expected == "deny" else 0), proc.stderr
        assert json.loads(proc.stdout)["decision"] == expected
    store.close()


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        smoke(Path(tmp))
    print("Installed Python milestone checks passed.")
