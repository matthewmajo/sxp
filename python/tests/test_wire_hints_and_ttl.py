import http.client
import json
import unittest
from urllib.error import HTTPError

from sxp import AgentKernel, CoreEnvelope, DataClassification, DataPolicy, EffectClass
from sxp.bridges.mcp import MCP_PROTOCOL_VERSION, handle_inbound_mcp_jsonrpc
from sxp.transport import (
    HttpTransport,
    SXPHttpServer,
    decode_wire_hint,
    encode_ndjson_frame,
    encode_wire_hint,
)
from sxp.types import WireError

SECRET = b"wire-hint-test-key"
PUBLIC = DataPolicy(classification=DataClassification.PUBLIC)
MODERN_META = {"io.modelcontextprotocol/protocolVersion": MCP_PROTOCOL_VERSION}


def _kernel(**options):
    calls = []
    kernel = AgentKernel(**options)
    kernel.register_tool("echo", lambda args: (calls.append(args), args)[1], output_policy=PUBLIC)
    return kernel, calls


def _request(kernel, target="echo", effect=EffectClass.READ):
    return CoreEnvelope(
        causal_parent=None, capability=kernel.capability.to_dict(), budget={}, effect=effect,
        rails=[rail.to_dict() for rail in kernel.rails], payload={"target": target, "args": {"text": "hi"}},
    )


def _post(server, envelope, headers=(), *, secret=SECRET):
    """POST a frame with exactly the given header lines (the real client always sends honest hints)."""
    host, port = server._httpd.server_address[:2]
    body = encode_ndjson_frame(envelope, signing_secret=secret)
    conn = http.client.HTTPConnection(host, port, timeout=5)
    try:
        conn.putrequest("POST", "/")
        conn.putheader("Content-Type", "application/x-sxp-ndjson+json")
        conn.putheader("Content-Length", str(len(body)))
        for name, value in headers:
            conn.putheader(name, value)
        conn.endheaders(body)
        response = conn.getresponse()
        return response.status, json.loads(response.read())
    finally:
        conn.close()


def _code(payload):
    return payload["error"]["code"]


class WireHintCodecTests(unittest.TestCase):
    def test_visible_ascii_passes_through_and_everything_else_is_wrapped(self):
        self.assertEqual(encode_wire_hint("tickets.lookup"), "tickets.lookup")
        for hostile in ("with space", "a\r\nX-Evil: 1", "caf\u00e9", "\x00", "=?base64?AAAA?=", " padded"):
            with self.subTest(hostile):
                encoded = encode_wire_hint(hostile)
                self.assertTrue(encoded.startswith("=?base64?") and encoded.endswith("?="))
                self.assertRegex(encoded, r"^[\x21-\x7e]+$")  # nothing that could end a header line
                self.assertEqual(decode_wire_hint(encoded), hostile)

    def test_oversized_and_unencodable_hints_are_dropped_not_truncated(self):
        self.assertIsNone(encode_wire_hint("t" * 513))
        self.assertIsNone(encode_wire_hint("lone surrogate \ud800"))

    def test_malformed_wrapped_hints_are_invalid_frames(self):
        bad_values = ("=?base64?not base64!?=", "=?base64?//79?=", "=?base64?YQ?=", "x" * 2049, "echo, echo", "", "has space")
        for bad in bad_values:  # bad alphabet, bad UTF-8, too long, merged duplicates, empty, never emitted by an encoder
            with self.subTest(bad[:12]):
                with self.assertRaises(WireError) as raised:
                    decode_wire_hint(bad)
                self.assertEqual(raised.exception.code, "INVALID_FRAME")


class WireHintOverHttpTests(unittest.TestCase):
    def test_client_sends_honest_hints_and_the_server_accepts_them(self):
        kernel, calls = _kernel()
        seen = []
        original = kernel.handle_envelope
        kernel.handle_envelope = lambda *a, **kw: (seen.append(kw.get("wire_hints")), original(*a, **kw))[1]
        with SXPHttpServer(kernel, signing_secret=SECRET) as server:
            reply, _ = HttpTransport(server.url, signing_secret=SECRET).send_and_receive(_request(kernel))
        self.assertEqual(reply.payload["data"]["fields"], {"text": "hi"})
        self.assertEqual(seen, [{"SXP-Target": "echo", "SXP-Effect": "read"}])
        self.assertEqual(len(calls), 1)

    def test_requests_without_hints_still_work(self):
        kernel, calls = _kernel()
        with SXPHttpServer(kernel, signing_secret=SECRET) as server:
            status, _ = _post(server, _request(kernel))
        self.assertEqual(status, 200)
        self.assertEqual(len(calls), 1)

    def test_hint_that_disagrees_with_the_signed_body_is_refused_before_any_work(self):
        kernel, calls = _kernel()
        for header in (("SXP-Target", "other.tool"), ("SXP-Effect", "irreversible")):
            with self.subTest(header[0]):
                with SXPHttpServer(kernel, signing_secret=SECRET) as server:
                    status, payload = _post(server, _request(kernel), [header])
                    self.assertEqual((status, _code(payload)), (400, "WIRE_HINT_MISMATCH"))
                    self.assertEqual(calls, [])
                    self.assertEqual(len(server.replay_guard._seen), 0)  # an on-path header edit cannot burn the envelope id

    def test_a_tampered_header_does_not_poison_the_genuine_request(self):
        kernel, calls = _kernel()
        envelope = _request(kernel)
        with SXPHttpServer(kernel, signing_secret=SECRET) as server:
            self.assertEqual(_post(server, envelope, [("SXP-Target", "other.tool")])[0], 400)
            honest = [("SXP-Target", "echo"), ("SXP-Effect", "read")]
            self.assertEqual(_post(server, envelope, honest)[0], 200)
            self.assertEqual(_code(_post(server, envelope, honest)[1]), "REPLAY_DETECTED")
        self.assertEqual(len(calls), 1)

    def test_hints_are_only_checked_after_the_signature_verifies(self):
        kernel, calls = _kernel()
        with SXPHttpServer(kernel, signing_secret=SECRET) as server:
            status, payload = _post(server, _request(kernel), [("SXP-Target", "other.tool")], secret=b"wrong-key")
        self.assertEqual((status, _code(payload)), (400, "INVALID_ENVELOPE_SIGNATURE"))
        self.assertEqual(calls, [])

    def test_duplicate_or_malformed_hint_headers_are_ambiguous_and_refused(self):
        kernel, calls = _kernel()
        cases = {
            "duplicate": [("SXP-Target", "echo"), ("SXP-Target", "echo")],
            "malformed": [("SXP-Target", "=?base64?not base64!?=")],
        }
        with SXPHttpServer(kernel, signing_secret=SECRET) as server:
            for label, headers in cases.items():
                with self.subTest(label):
                    status, payload = _post(server, _request(kernel), headers)
                    self.assertEqual((status, _code(payload)), (400, "INVALID_FRAME"))
        self.assertEqual(calls, [])

    def test_hostile_target_name_cannot_inject_a_header_or_crash_the_client(self):
        kernel, _ = _kernel()
        hostile = "x\r\nX-Evil: 1\u00e9"
        seen = []
        original = kernel.handle_envelope
        kernel.handle_envelope = lambda *a, **kw: (seen.append(kw.get("wire_hints")), original(*a, **kw))[1]
        with SXPHttpServer(kernel, signing_secret=SECRET) as server:
            with self.assertRaises(HTTPError) as refused:
                HttpTransport(server.url, signing_secret=SECRET).send_and_receive(_request(kernel, target=hostile))
        with refused.exception:
            self.assertEqual(_code(json.load(refused.exception)), "UNKNOWN_TARGET")  # reached the kernel intact
        self.assertEqual(seen[0]["SXP-Target"], hostile)


class CatalogTtlTests(unittest.TestCase):
    def _unified(self, **options):
        kernel = AgentKernel(mode="unified", rails=[], **options)
        kernel.register_tool("echo", lambda args: args, description="Echo", output_policy=PUBLIC)
        return kernel

    def test_catalog_has_no_ttl_unless_the_host_opts_in(self):
        view = self._unified().dispatch_tool_call("inspect", {"ref": "catalog"})
        self.assertNotIn("ttl_ms", view)
        view = self._unified(catalog_ttl_ms=30_000).dispatch_tool_call("inspect", {"ref": "catalog"})
        self.assertEqual(view["ttl_ms"], 30_000)
        searched = self._unified(catalog_ttl_ms=0).dispatch_tool_call("inspect", {"query": "echo"})
        self.assertEqual(searched["ttl_ms"], 0)

    def test_ttl_is_bounded_and_must_be_an_integer(self):
        self._unified(catalog_ttl_ms=86_400_000)
        for invalid in (-1, 86_400_001, 1.5, True, "5", float("inf")):
            with self.subTest(invalid):
                with self.assertRaises(ValueError):
                    AgentKernel(catalog_ttl_ms=invalid)

    def test_ttl_never_reaches_the_immutable_prefix(self):
        self.assertEqual(
            self._unified().project_immutable_prefix(),
            self._unified(catalog_ttl_ms=30_000).project_immutable_prefix(),
        )

    def test_modern_mcp_catalog_methods_carry_the_hint_but_stay_private(self):
        kernel = self._unified(catalog_ttl_ms=45_000)
        for method in ("tools/list", "prompts/list", "resources/list", "server/discover"):
            with self.subTest(method):
                result = handle_inbound_mcp_jsonrpc(kernel, {"jsonrpc": "2.0", "id": 1, "method": method, "params": {"_meta": MODERN_META}})["result"]
                self.assertEqual((result["ttlMs"], result["cacheScope"]), (45_000, "private"))

    def test_default_mcp_hint_stays_zero_and_legacy_clients_see_no_cache_fields(self):
        kernel = self._unified()
        modern = handle_inbound_mcp_jsonrpc(kernel, {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": MODERN_META}})["result"]
        self.assertEqual((modern["ttlMs"], modern["cacheScope"]), (0, "private"))
        opted_in = self._unified(catalog_ttl_ms=45_000)
        legacy = handle_inbound_mcp_jsonrpc(opted_in, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]
        self.assertNotIn("ttlMs", legacy)

    def test_resource_contents_are_never_cacheable(self):
        kernel = self._unified(catalog_ttl_ms=45_000)
        ref = kernel.call("echo", {"text": "hi"})["handle"].ref_id
        read = handle_inbound_mcp_jsonrpc(kernel, {
            "jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": f"sxp://ref/{ref}", "_meta": MODERN_META},
        })["result"]
        self.assertEqual((read["ttlMs"], read["cacheScope"]), (0, "private"))


if __name__ == "__main__":
    unittest.main()
