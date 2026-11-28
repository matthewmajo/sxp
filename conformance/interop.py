"""Run from the installed-package fixture, under the Node interop server."""
import json
from pathlib import Path
import subprocess
import sys
from urllib.error import HTTPError

from sxp import AgentKernel, CoreEnvelope, DataClassification, DataPolicy, EffectClass, TaintLevel
from sxp.bridges.mcp import McpStdioClient, wrap_mcp_server
from sxp.policy import ResultProjection
from sxp.transport import HttpTransport, SXPHttpServer

secret = b"interop-fixture-key"
public = DataPolicy(classification=DataClassification.PUBLIC)
kernel = AgentKernel()
kernel.register_tool("echo", lambda args: args, output_policy=public)
projection = ResultProjection(json.loads(Path("ticket-projection.json").read_text(encoding="utf-8")))
read_case = json.loads(Path("result-projection.json").read_text(encoding="utf-8"))[0]
kernel.register_tool("lookup", lambda _: read_case["result"], untrusted=True,
                     output_policy=public, result_projection=projection)
for sequence in (1, 2):
    args = {"text": "跨 language", "sequence": sequence}
    envelope = CoreEnvelope(
        causal_parent=None, capability=kernel.capability.to_dict(), budget={}, effect=EffectClass.READ,
        rails=[rail.to_dict() for rail in kernel.rails], payload={"target": "echo", "args": args},
    )
    client = HttpTransport(sys.argv[1], signing_secret=secret)
    reply, _ = client.send_and_receive(envelope)
    assert reply.causal_parent == envelope.id
    assert reply.payload["data"]["fields"] == args
    expected = kernel.store.put(args, policy=public, taint=TaintLevel.UNTRUSTED_DATA)
    assert reply.payload["ref_id"] == expected.ref_id
    try:
        client.send_and_receive(envelope)
    except HTTPError as exc:
        with exc:
            assert json.load(exc)["error"]["code"] == "REPLAY_DETECTED"
    else:
        raise AssertionError("Duplicate envelope was accepted")

lookup = CoreEnvelope(
    causal_parent=None, capability=kernel.capability.to_dict(), budget={}, effect=EffectClass.READ,
    rails=[rail.to_dict() for rail in kernel.rails], payload={"target": "lookup"},
)
reply, _ = client.send_and_receive(lookup)
expected = kernel.store.put(read_case["expect"], policy=public, taint=TaintLevel.UNTRUSTED_DATA)
assert reply.payload["data"]["fields"] == read_case["expect"]
assert reply.payload["ref_id"] == expected.ref_id

with SXPHttpServer(kernel, signing_secret=secret) as server:
    subprocess.run(["node", "interop.mjs", "client", server.url], timeout=20, check=True)

server_bin = Path("node_modules/@modelcontextprotocol/server-everything/dist/index.js")
with McpStdioClient("node", [str(server_bin), "stdio"]) as upstream:
    host = AgentKernel()
    app = wrap_mcp_server("external", server_origin="everything", rpc_fn=upstream.rpc, read_only_tools=["echo"])
    host.connect_app(app)
    out = host.call("external.echo", {"message": "installed-package smoke"})
    result = host.store.get_l2(out["handle"].ref_id)
    assert "installed-package smoke" in result["content"][0]["text"]
print("Installed SDKs passed signed HTTP and projected REF exchange in both directions, plus the external MCP echo call.")
