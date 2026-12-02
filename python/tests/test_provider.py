import json
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from sxp import AgentKernel, Capability, Clearance, DataClassification, EffectClass, SQLiteStateStore
from sxp.bridges.mcp import McpServer
from sxp.bridges.descriptors import PREVIEW, digest, sign, verify_signed
from sxp.types import SXPError


class ProviderTests(unittest.TestCase):
    def test_signed_vectors(self):
        vectors = json.loads((Path(__file__).parents[2] / "conformance/vectors.json").read_text())
        for v in vectors["signed_descriptors"]:
            key, domain, now = bytes.fromhex(v["key_hex"]), v["domain"], v["now"]
            token = sign(key, domain, v["fields"], now=now)
            self.assertEqual(token, v["expected"])
            self.assertEqual(verify_signed(key, domain, token, now=now), v["fields"])
            with self.assertRaises(SXPError):
                verify_signed(key, domain, token, now=1100)
            if domain == PREVIEW:
                self.assertEqual(digest("sxp-args-v1", args=v["args"]), token["args_sha256"])
            else:
                self.assertEqual(digest("sxp-content-v1", content=v["content"]), token["content_sha256"])

    def test_nested_provider_types(self):
        server = McpServer()
        @server.tool(effect="read")
        def total(rows: dict[str, list[int]], label: str | None = None):
            return sum(sum(values) for values in rows.values())
        request = {"id": 1, "method": "tools/call", "params": {"name": "total", "arguments": {"rows": {"a": [1, 2]}}}}
        server.dispatch(request, principal="u")
        request["params"]["arguments"]["rows"]["a"] = [True]
        from sxp.types import NotCommittedError
        with self.assertRaises(NotCommittedError):
            server.dispatch(request, principal="u")

    def test_two_instances(self):
        with TemporaryDirectory() as tmp:
            stores = [SQLiteStateStore(Path(tmp)/"db") for _ in range(2)]
            self.addCleanup(lambda: [s.close() for s in stores])
            calls, servers = [], []
            for store in stores:
                kernel = AgentKernel(state_store=store, capability=Capability(max_effect=EffectClass.IRREVERSIBLE))
                server = McpServer(kernel, signing_key=b"fixture", max_spend_usd=2)
                @server.tool(effect="write", quote=lambda _: 2)
                def send(count: int):
                    calls.append(count)
                    return count
                servers.append(server)
            a, b = servers
            req = {"method": "tools/call", "id": 1, "params": {"name": "send", "arguments": {"count": 1}}}
            paused = a.dispatch(req, principal="u")["result"]
            self.assertEqual(paused["resultType"], "input_required")
            req["params"].update(requestState=paused["requestState"], inputResponses={"approval": {"action":"accept"}})
            for key in ("mac", "arguments", "principal"):
                changed = deepcopy(req)
                if key == "mac":
                    changed["params"]["requestState"]["mac"] = "0"*64
                if key == "arguments":
                    changed["params"]["arguments"]["count"] = 2
                with self.assertRaises(SXPError):
                    b.dispatch(changed, principal="other" if key == "principal" else "u")
            b.dispatch(req, principal="u")
            with self.assertRaises(SXPError):
                a.dispatch(req, principal="u")
            self.assertEqual(calls, [1])

    def test_stateless_http(self):
        import urllib.request
        from sxp.bridges.mcp import serve_mcp_http
        state = __import__("sxp").MemoryStateStore()
        def make():
            server = McpServer(AgentKernel(state_store=state, capability=Capability(max_effect=EffectClass.IRREVERSIBLE)),
                               signing_key=b"shared")
            @server.tool(effect="irreversible")
            def commit(message: str):
                return message
            http = serve_mcp_http(server, bearer_token="test")
            self.addCleanup(http.close)
            return http
        a, b = make(), make()
        params = {"name": "commit", "arguments": {"message": "ok"}}
        def post(http):
            data = json.dumps({"method": "tools/call", "id": 7, "params":params}).encode()
            req = urllib.request.Request(http.url, data=data, headers={"Authorization":"Bearer test","Content-Type":"application/json"})
            with urllib.request.urlopen(req) as response:
                self.assertEqual(response.status, 200)
                return json.load(response)
        paused = post(a)["result"]
        self.assertEqual(paused["inputRequests"]["approval"]["method"], "elicitation/create")
        params.update(requestState=paused["requestState"], inputResponses={"approval":{"action":"accept","content":{}}})
        self.assertIn("structuredContent", post(b)["result"])
        self.assertIn("error", post(a))

    def test_ref_pipe(self):
        clear = Clearance(max_classification=DataClassification.CONFIDENTIAL)
        kernel = AgentKernel(capability=Capability(clearance=clear))
        server = McpServer(kernel)
        @server.tool(effect="read", policy="confidential", redact_fields=["secret"])
        def fetch():
            return {"secret": "private data"}
        @server.tool(effect="read", accepts_ref=True, sink_clearance=clear)
        def count(value: dict):
            return len(value["secret"])
        @server.tool(effect="read", accepts_ref=True)
        def uncleared(value: dict):
            self.fail("uncleared sink ran")
        def call(name, args):
            return server.dispatch({"id":1, "method":"tools/call", "params":{"name":name, "arguments":args}}, principal="u")
        out = call("fetch", {})
        self.assertNotIn("private data", str(out))
        args = {"value":out["result"]["content"][0]["text"]}
        ref = call("count", args)["result"]["structuredContent"]["ref"]
        self.assertEqual(kernel.store.get_l2(ref, clearance=clear), 12)
        with self.assertRaises(SXPError):
            call("uncleared", args)
        for tool in server.dispatch({"id":1,"method":"tools/list"}, principal="u")["result"]["tools"]:
            self.assertEqual(len(tool["annotations"]), 4)
            self.assertTrue(all(type(v) is bool for v in tool["annotations"].values()))
