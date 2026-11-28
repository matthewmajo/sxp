"""Run with PYTHONPATH=python python conformance/tool_host_adapter.py."""

import asyncio
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from sxp import AgentKernel, AppConnector, Capability, EffectClass, SXPError
from sxp.bridges import ToolHostAdapter
from sxp.bridges.mcp import McpStdioClient, wrap_mcp_server
from sxp.policy import ResultProjection


PRIVATE_NOTE = "Private customer history"
DOCUMENT_TEXT = "Ticket T-42 covers delivery hours on weekdays."


def serve_fixture():
    ticket = {"id": "T-42", "status": "open", "note": PRIVATE_NOTE}
    for line in sys.stdin:
        request = json.loads(line)
        if "id" not in request:
            continue
        method = request["method"]
        if method == "initialize":
            result = {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "ticket-fixture", "version": "1.0.0"},
            }
        elif method == "tools/list":
            result = {"tools": [{
                "name": "lookup",
                "inputSchema": {"type": "object"},
                "annotations": {"readOnlyHint": True},
            }]}
        elif method == "resources/list":
            result = {"resources": []}
        elif method == "tools/call":
            args = request["params"].get("arguments", {})
            record = {**ticket, "status": PRIVATE_NOTE} if args.get("invalid") else ticket
            result = {"content": [{"type": "text", "text": PRIVATE_NOTE}], "structuredContent": record}
        else:
            raise AssertionError(f"Unexpected fixture method {method}")
        print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}), flush=True)


def expect_error(code, operation):
    try:
        operation()
    except SXPError as error:
        assert error.code == code, error.to_diagnostic()
        assert PRIVATE_NOTE not in error.to_diagnostic()
    else:
        raise AssertionError(f"Expected {code}")


def make_adapter(rpc, document, writes, snapshots):
    local = AppConnector("local")

    @local.tool(effect=EffectClass.READ)
    async def stock(sku: str):
        return {"sku": sku, "quantity": 3, "location": "private warehouse"}

    @local.tool(effect=EffectClass.READ)
    def document_read():
        return document.read_text(encoding="utf-8")

    def snapshot(args):
        snapshots.append(args.copy())
        return {"id": args["id"], "state": "open"}

    def update(args):
        writes.append(args.copy())
        return args

    local.action("update", update, effect=EffectClass.UNVERIFIED_WRITE, state_snapshot_fn=snapshot,
                 untrusted=False)
    upstream = wrap_mcp_server("tickets", server_origin="fixture", rpc_fn=rpc, read_only_tools=["lookup"])  # the host declares the read
    projections = {
        "tickets.lookup": ResultProjection({"version": 1, "source": "structuredContent", "fields": {
            "id": {"kind": "identifier"}, "status": {"kind": "enum", "allowed": ["open", "closed"]},
        }}, declassify=True),
        "local.stock": ResultProjection({"version": 1, "fields": {
            "sku": {"kind": "identifier"}, "quantity": {"kind": "int", "minimum": 0},
        }}, declassify=True),
    }
    kernel = AgentKernel(capability=Capability(max_effect=EffectClass.UNVERIFIED_WRITE))
    adapter = ToolHostAdapter(kernel)
    adapter.attach(upstream, local, result_projections=projections)
    return adapter


def run_experiment():
    path = str(Path(__file__).resolve())
    with TemporaryDirectory() as folder, McpStdioClient(sys.executable, [path, "--upstream"]) as upstream:
        document = Path(folder) / "guide.txt"
        document.write_text(DOCUMENT_TEXT, encoding="utf-8")
        writes, snapshots = [], []

        plain = AgentKernel()
        plain.connect_app(wrap_mcp_server("tickets", server_origin="fixture", rpc_fn=upstream.rpc, read_only_tools=["lookup"]))
        raw = plain.call("tickets.lookup", {})["handle"]
        assert PRIVATE_NOTE in json.dumps(plain.inspect(raw.ref_id, view="raw")["data"])

        adapter = make_adapter(upstream.rpc, document, writes, snapshots)
        ticket = adapter.invoke("tickets.lookup", {})
        assert ticket["kind"] == "result" and ticket["data"] == {"id": "T-42", "status": "open"}
        assert adapter.kernel.store.get_handle(ticket["ref_id"]) is not None
        stock = asyncio.run(adapter.ainvoke("local.stock", {"sku": "S-1"}))
        assert stock["kind"] == "result" and stock["data"] == {"sku": "S-1", "quantity": 3}
        expect_error("RESULT_PROJECTION_REJECTED", lambda: adapter.invoke("tickets.lookup", {"invalid": True}))

        args = {"id": ticket["data"]["id"], "status": "closed"}
        approval = adapter.invoke("local.update", args)
        assert approval["kind"] == "approval_required"
        lease = approval["preview"]["lease"]
        assert lease.requires_human_approval and writes == []
        kernel = adapter.kernel
        expect_error("HUMAN_APPROVAL_REQUIRED",
                     lambda: kernel.call("local.update", args, confirm_token=lease.confirm_token))
        kernel.approve_preview(lease.confirm_token)
        expect_error("STATE_DRIFT",
                     lambda: kernel.call("local.update", {**args, "id": "T-43"}, confirm_token=lease.confirm_token))
        kernel.call("local.update", args, confirm_token=lease.confirm_token)
        assert writes == [args]
        expect_error("STATE_DRIFT",
                     lambda: kernel.call("local.update", args, confirm_token=lease.confirm_token))
        assert writes == [args]

        reader = make_adapter(upstream.rpc, document, writes, snapshots)
        doc = reader.invoke("local.document_read", {})
        assert doc["kind"] == "result" and doc["data"] == DOCUMENT_TEXT
        assert reader.kernel.store.get_handle(doc["ref_id"]) is not None
        assert asyncio.run(reader.ainvoke("local.stock", {"sku": "S-1"}))["data"]["quantity"] == 3
        before = len(snapshots)
        expect_error("CAPABILITY_ESCALATION", lambda: reader.invoke("local.update", args))
        assert len(snapshots) == before and writes == [args]

        projection = ResultProjection({"version": 1, "fields": {"id": {"kind": "identifier"}}})
        handoff = reader.kernel.project_handoff(
            doc["ref_id"], adapter.kernel, projection=projection, extract=lambda text: {"id": text.split()[1]},
        )
        candidate = adapter.kernel.inspect(handoff.ref_id, view="raw")["data"]
        assert candidate == {"source_ref": doc["ref_id"], "fields": {"id": "T-42"}}
        assert adapter.invoke("local.update", {**candidate["fields"], "status": "closed"})["kind"] == "approval_required"
        external = reader.ingest_result({"id": "T-42", "note": PRIVATE_NOTE})
        assert external.policy.ephemeral
        assert reader.kernel.inspect(external.ref_id, view="raw")["taint"] == "untrusted_data"

        covered = adapter.coverage(["tickets.lookup", "local.stock", "local.document_read",
                                    "local.update", "provider.managed"])
        assert covered == {
            "tickets.lookup": True, "local.stock": True, "local.document_read": True,
            "local.update": True, "provider.managed": False,
        }
        expect_error("UNKNOWN_TOOL", lambda: adapter.invoke("provider.managed", {}))
        kernel.register_tool("tickets.lookup", lambda args: args)
        assert adapter.coverage(["tickets.lookup"]) == {"tickets.lookup": False}
        expect_error("UNKNOWN_TOOL", lambda: adapter.invoke("tickets.lookup", {}))

        async def switch_branch(_):
            reader.kernel.branch("fork", "next")
            return {"result": "from the old branch"}

        late = AppConnector("late")
        late.action("read", switch_branch)
        reader.attach(late)
        expect_error("STATE_DRIFT", lambda: asyncio.run(reader.ainvoke("late.read", {})))
        print(json.dumps({
            "adapter": "sxp.bridges.ToolHostAdapter",
            "mcp": "projected over stdio; malformed output rejected",
            "local_function": "projected through the same hook",
            "document": "full text allowed; later write preview denied before snapshot",
            "approval": "exact approved write executed once",
            "handoff": "a source-linked field from a read-only context reached approval",
            "provider_result": "untrusted and ephemeral by default",
            "registered": covered,
        }, indent=2))


if __name__ == "__main__":
    if sys.argv[1:] == ["--upstream"]:
        serve_fixture()
    else:
        run_experiment()
