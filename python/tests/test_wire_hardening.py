import json
import tempfile
import unittest
from pathlib import Path
from urllib.error import HTTPError

from sxp import AgentKernel, CoreEnvelope, DataClassification, DataPolicy, EffectClass, SXPError
from sxp.state import MemoryStateStore, SQLiteStateStore
from sxp.transport import (
    HttpTransport,
    ReplayGuard,
    SXPHttpServer,
    check_freshness,
    decode_ndjson_frame,
    encode_ndjson_frame,
)
from sxp.types import WireError, now_ms

SECRET = b"wire-hardening-test-key"


def _echo_request(iat_ms=None, text="hi") -> tuple[AgentKernel, CoreEnvelope]:
    kernel = AgentKernel()
    kernel.register_tool("echo", lambda args: args, output_policy=DataPolicy(classification=DataClassification.PUBLIC))
    payload = {"target": "echo", "args": {"text": text}}
    if iat_ms is not None:
        payload["iat_ms"] = iat_ms
    envelope = CoreEnvelope(
        causal_parent=None, capability=kernel.capability.to_dict(), budget={}, effect=EffectClass.READ,
        rails=[rail.to_dict() for rail in kernel.rails], payload=payload,
    )
    return kernel, envelope


def _error_code(exc: HTTPError) -> str:
    with exc:
        return json.load(exc)["error"]["code"]


class WireErrorTests(unittest.TestCase):
    def test_every_wire_failure_is_a_coded_error_that_stays_a_value_error(self):
        _, envelope = _echo_request()
        good = encode_ndjson_frame(envelope, signing_secret=SECRET)
        cases = {
            "INVALID_FRAME": lambda: decode_ndjson_frame("[]"),
            "FRAME_TOO_LARGE": lambda: decode_ndjson_frame(good, max_frame_bytes=16),
            "INVALID_ENVELOPE_SIGNATURE": lambda: decode_ndjson_frame(good, signing_secret=b"another-key"),
            "REPLAY_DETECTED": lambda: (lambda g: (g.check_and_record("e1"), g.check_and_record("e1")))(ReplayGuard()),
            "STALE_ENVELOPE": lambda: check_freshness({}, 1_000),
        }
        for code, trigger in cases.items():
            with self.subTest(code):
                with self.assertRaises(WireError) as raised:
                    trigger()
                self.assertEqual(raised.exception.code, code)
                self.assertIsInstance(raised.exception, SXPError)
                self.assertIsInstance(raised.exception, ValueError)

    def test_tampered_body_reports_invalid_frame(self):
        _, envelope = _echo_request()
        tampered = json.loads(encode_ndjson_frame(envelope, signing_secret=SECRET))
        tampered["payload"]["args"]["text"] = "changed after hashing"
        with self.assertRaises(WireError) as raised:
            decode_ndjson_frame(json.dumps(tampered), signing_secret=SECRET)
        self.assertEqual(raised.exception.code, "INVALID_FRAME")


class DurableReplayGuardTests(unittest.TestCase):
    def test_workers_sharing_a_store_share_one_replay_window(self):
        store = MemoryStateStore()
        first, second = ReplayGuard(state_store=store), ReplayGuard(state_store=store)
        first.check_and_record("env-1", current_ms=1_000)
        with self.assertRaises(WireError) as raised:
            second.check_and_record("env-1", current_ms=1_001)
        self.assertEqual(raised.exception.code, "REPLAY_DETECTED")
        second.check_and_record("env-2", current_ms=1_001)

    def test_replay_window_survives_a_restart_and_then_expires(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "guard.sqlite"
            before = SQLiteStateStore(db)
            ReplayGuard(ttl_ms=60_000, state_store=before).check_and_record("env-1", current_ms=1_000)
            before.close()

            after = SQLiteStateStore(db)
            try:
                guard = ReplayGuard(ttl_ms=60_000, state_store=after)
                with self.assertRaises(WireError):
                    guard.check_and_record("env-1", current_ms=30_000)
                guard.check_and_record("env-1", current_ms=61_001)  # remembered for ttl_ms, then forgotten
            finally:
                after.close()


class FreshnessOverHttpTests(unittest.TestCase):
    WINDOW = 60_000

    def serve(self, kernel):
        return SXPHttpServer(kernel, signing_secret=SECRET, freshness_window_ms=self.WINDOW)

    def test_fresh_request_is_served_once_and_an_identical_replay_is_refused(self):
        kernel, envelope = _echo_request(iat_ms=now_ms())
        with self.serve(kernel) as server:
            client = HttpTransport(server.url, signing_secret=SECRET)
            reply, _ = client.send_and_receive(envelope)
            self.assertEqual(reply.payload["data"]["fields"], {"text": "hi"})
            with self.assertRaises(HTTPError) as replayed:
                client.send_and_receive(envelope)
            self.assertEqual(_error_code(replayed.exception), "REPLAY_DETECTED")
            _, retry = _echo_request(iat_ms=now_ms() + 1)  # a legitimate retry is a new envelope with a new iat_ms
            client.send_and_receive(retry)

    def test_missing_and_stale_timestamps_are_refused_before_any_work_or_replay_bookkeeping(self):
        for label, iat in (("missing", None), ("stale", now_ms() - 10 * self.WINDOW), ("future", now_ms() + 10 * self.WINDOW)):
            with self.subTest(label):
                kernel, envelope = _echo_request(iat_ms=iat)
                with self.serve(kernel) as server:
                    client = HttpTransport(server.url, signing_secret=SECRET)
                    with self.assertRaises(HTTPError) as refused:
                        client.send_and_receive(envelope)
                    self.assertEqual(refused.exception.code, 400)
                    self.assertEqual(_error_code(refused.exception), "STALE_ENVELOPE")
                    self.assertEqual(len(server.replay_guard._seen), 0)

    def test_server_without_a_window_keeps_accepting_requests_that_carry_no_timestamp(self):
        kernel, envelope = _echo_request()
        with SXPHttpServer(kernel, signing_secret=SECRET) as server:
            reply, _ = HttpTransport(server.url, signing_secret=SECRET).send_and_receive(envelope)
            self.assertEqual(reply.payload["data"]["fields"], {"text": "hi"})

    def test_replay_memory_must_cover_the_whole_symmetric_window(self):
        kernel, _ = _echo_request()
        with self.assertRaises(ValueError):
            SXPHttpServer(kernel, signing_secret=SECRET, freshness_window_ms=60_000, replay_guard=ReplayGuard(ttl_ms=100_000))
        for invalid in (0, -5, 1.5, True):
            with self.subTest(invalid):
                with self.assertRaises(ValueError):
                    SXPHttpServer(kernel, signing_secret=SECRET, freshness_window_ms=invalid)
        with SXPHttpServer(kernel, signing_secret=SECRET, freshness_window_ms=60_000, replay_guard=ReplayGuard(ttl_ms=120_000)):
            pass


if __name__ == "__main__":
    unittest.main()
