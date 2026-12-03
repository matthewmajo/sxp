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
        crypto = vectors["crypto_agility"]
        key = bytes.fromhex(crypto["key_hex"])
        alg, kid = crypto["alg"], crypto["kid"]
        ring = {"default": key, kid: key}
        for v in vectors["signed_descriptors"]:
            domain, now = v["domain"], v["now"]
            token = sign(key, domain, v["fields"], now=now, alg=alg, kid=kid)
            fields = {**v["fields"], "alg": alg, "kid": kid}
            self.assertEqual(token, {**fields, "mac": crypto["descriptor_macs"][domain]})
            self.assertEqual(verify_signed(None, domain, token, now=now, key_ring=ring), fields)
            with self.assertRaises(SXPError):
                verify_signed(key, domain, v["expected"], now=now)
            with self.assertRaises(SXPError):
                sign(bytes.fromhex(v["key_hex"]), domain, v["fields"], now=now)
            with self.assertRaises(SXPError):
                verify_signed(None, domain, token, now=1100, key_ring=ring)
            for case in crypto["reject"]:
                with self.subTest(domain=domain, case=case["name"]):
                    changed = {**token, **case.get("fields", {})}
                    changed.pop(case.get("omit"), None)
                    keys = {**ring, kid: key[:case.get("key_bytes", len(key))]}
                    with self.assertRaises(SXPError):
                        verify_signed(None, domain, changed, now=now, key_ring=keys,
                                      allowed_algs=case.get("allowed_algs", [alg]))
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
                keys = {"default": b"a" * 32, "rotation-2": b"b" * 32}
                server = McpServer(kernel, key_ring=keys, kid="rotation-2" if servers else "default", max_spend_usd=2)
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
                               signing_key=b"s" * 32)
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

    def test_http_passes_large_signatures_to_grant_verifier(self):
        import urllib.error
        import urllib.request
        from sxp.bridges.mcp import serve_mcp_http
        from sxp.grants import GrantBounds

        sample = {"alg": "host-signature", "kid": "test", "sig": "ab" * 50_000,
                  "grant_id": "large", "mission_id": "m", "aud": "provider", "caveats": []}

        def verifier(token):
            self.assertEqual(token, sample)
            return GrantBounds("large", 0, 0, EffectClass.READ, [])

        server = McpServer(AgentKernel(grant_verifier=verifier))

        @server.tool(effect="read")
        def lookup():
            return "ok"

        request = {"id": 1, "method": "tools/call", "params": {"name": "lookup", "grant": sample}}
        for limit, expected in ((128 * 1024, 200), (64 * 1024, 413)):
            http = serve_mcp_http(server, bearer_token="test", max_frame_bytes=limit)
            try:
                post = urllib.request.Request(http.url, data=json.dumps(request).encode(),
                                              headers={"Authorization": "Bearer test", "Content-Type": "application/json"})
                if expected == 200:
                    with urllib.request.urlopen(post) as response:
                        self.assertIn("structuredContent", json.load(response)["result"])
                else:
                    with self.assertRaises(urllib.error.HTTPError) as err:
                        urllib.request.urlopen(post)
                    with err.exception as response:
                        self.assertEqual(response.code, expected)
            finally:
                http.close()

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
