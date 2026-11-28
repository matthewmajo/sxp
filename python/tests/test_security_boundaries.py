"""Fail-closed boundaries: replay capacity, uncertain spend on background calls, audit checkpoints and catalog taint.

Every test here has a guard behind it that, if removed, makes the test fail. Spend holding on `call` / `acall` and the
MCP effect classification are covered next to the code they pin, in `test_call_parity.py` and `test_mcp_guard_proxy.py`.
"""
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from urllib.error import HTTPError

from sxp import AgentKernel, AppConnector, Capability, CoreEnvelope, DataClassification, DataPolicy, EffectClass, HardRail
from sxp.bridges.mcp import connect_mcp_config, wrap_mcp_server
from sxp.canonical import content_hash
from sxp.state import MemoryStateStore, SQLiteStateStore
from sxp.transport import HttpTransport, ReplayGuard, SXPHttpServer
from sxp.types import HardRailViolationError, SXPError, TaintLevel, WireError, now_ms

SECRET = b"security-boundaries-test-key"


def _guards(capacity):
    """Every replay-guard backing that can enforce a capacity, so they cannot drift apart."""
    return {
        "in-memory guard": ReplayGuard(max_entries=capacity, ttl_ms=1_000),
        "memory state store": ReplayGuard(ttl_ms=1_000, state_store=MemoryStateStore(max_nonces=capacity)),
    }


class ReplayCapacityTests(unittest.TestCase):
    def test_a_full_window_prunes_expired_ids_first_then_refuses_instead_of_evicting(self):
        for name, guard in _guards(2).items():
            with self.subTest(name):
                guard.check_and_record("a", current_ms=0)
                guard.check_and_record("b", current_ms=0)
                with self.assertRaises(WireError) as full:
                    guard.check_and_record("c", current_ms=500)  # both IDs are still live: there is nothing to prune
                self.assertEqual(full.exception.code, "REPLAY_CAPACITY_EXCEEDED")
                self.assertIsInstance(full.exception, SXPError)
                # Nothing was evicted to make room: the captured envelope is still a replay, not a fresh request.
                with self.assertRaises(WireError) as replay:
                    guard.check_and_record("a", current_ms=500)
                self.assertEqual(replay.exception.code, "REPLAY_DETECTED")
                # A refused ID was not recorded either, so its retry meets the same capacity error, not a replay error.
                with self.assertRaises(WireError) as again:
                    guard.check_and_record("c", current_ms=501)
                self.assertEqual(again.exception.code, "REPLAY_CAPACITY_EXCEEDED")
                guard.check_and_record("c", current_ms=1_500)  # a and b expired, so pruning made room honestly
                guard.check_and_record("a", current_ms=1_501)  # a is outside its window now; the freshness check covers that case
                with self.assertRaises(WireError) as refilled:
                    guard.check_and_record("d", current_ms=1_502)  # c and a are live, so the window is full again
                self.assertEqual(refilled.exception.code, "REPLAY_CAPACITY_EXCEEDED")

    def test_a_duplicate_is_reported_as_a_replay_even_when_the_window_is_full(self):
        for name, guard in _guards(1).items():
            with self.subTest(name):
                guard.check_and_record("only", current_ms=0)
                with self.assertRaises(WireError) as replay:
                    guard.check_and_record("only", current_ms=1)
                self.assertEqual(replay.exception.code, "REPLAY_DETECTED")

    def test_capacity_must_be_a_positive_integer(self):
        for invalid in (0, -1, 1.5, True, "8"):
            with self.subTest(invalid):
                with self.assertRaises(ValueError):
                    ReplayGuard(max_entries=invalid)
                with self.assertRaises(ValueError):
                    MemoryStateStore(max_nonces=invalid)

    def test_the_default_window_is_sized_so_that_failing_closed_is_not_an_everyday_outage(self):
        # 300 s of live IDs at the default capacity is ~218 requests per second per process.
        self.assertGreaterEqual(ReplayGuard().max_entries / 300, 200)
        self.assertGreaterEqual(MemoryStateStore().max_nonces / 300, 200)

    def test_the_sqlite_store_has_no_capacity_to_exceed_and_remembers_across_a_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SQLiteStateStore(Path(tmp) / "guard.sqlite")
            try:
                guard = ReplayGuard(ttl_ms=1_000, state_store=store)
                for n in range(200):
                    guard.check_and_record(f"id-{n}", current_ms=0)
                with self.assertRaises(WireError) as replay:
                    guard.check_and_record("id-0", current_ms=10)
                self.assertEqual(replay.exception.code, "REPLAY_DETECTED")
            finally:
                store.close()


def _echo_request(iat_ms):
    kernel = AgentKernel()
    kernel.register_tool("echo", lambda args: args, output_policy=DataPolicy(classification=DataClassification.PUBLIC))
    envelope = CoreEnvelope(
        causal_parent=None, capability=kernel.capability.to_dict(), budget={}, effect=EffectClass.READ,
        rails=[rail.to_dict() for rail in kernel.rails], payload={"target": "echo", "args": {"text": "hi"}, "iat_ms": iat_ms},
    )
    return kernel, envelope


def _status_and_code(exc):
    with exc:
        return exc.code, json.load(exc)["error"]["code"]


class ReplayCapacityOverHttpTests(unittest.TestCase):
    def test_a_full_window_is_a_503_and_a_captured_envelope_still_cannot_replay(self):
        kernel, first = _echo_request(now_ms())
        guard = ReplayGuard(max_entries=1, ttl_ms=300_000)
        with SXPHttpServer(kernel, signing_secret=SECRET, replay_guard=guard, freshness_window_ms=60_000) as server:
            client = HttpTransport(server.url, signing_secret=SECRET)
            client.send_and_receive(first)
            _, second = _echo_request(now_ms() + 1)
            with self.assertRaises(HTTPError) as full:
                client.send_and_receive(second)
            self.assertEqual(_status_and_code(full.exception), (503, "REPLAY_CAPACITY_EXCEEDED"))  # retryable, not a 400
            with self.assertRaises(HTTPError) as replayed:
                client.send_and_receive(first)
            self.assertEqual(_status_and_code(replayed.exception), (400, "REPLAY_DETECTED"))
            self.assertEqual(len(guard._seen), 1)  # the refused request was never recorded

    def test_an_unsigned_flood_cannot_fill_the_window(self):
        kernel, envelope = _echo_request(now_ms())
        guard = ReplayGuard(max_entries=1, ttl_ms=300_000)
        with SXPHttpServer(kernel, signing_secret=SECRET, replay_guard=guard, freshness_window_ms=60_000) as server:
            forger = HttpTransport(server.url, signing_secret=b"not-the-servers-key")
            for n in range(5):
                _, forged = _echo_request(now_ms() + n)
                with self.assertRaises(HTTPError) as refused:
                    forger.send_and_receive(forged)
                self.assertEqual(refused.exception.code, 400)
            self.assertEqual(len(guard._seen), 0)  # nothing is recorded before the signature is verified
            HttpTransport(server.url, signing_secret=SECRET).send_and_receive(envelope)  # the real caller is unaffected


def _until(condition, timeout=5.0):
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > deadline:
            raise AssertionError("timed out waiting for a background call")
        time.sleep(0.002)


class BackgroundCallHoldTests(unittest.TestCase):
    def kernel(self, tool):
        kernel = AgentKernel(rails=[HardRail.max_spend(10, "amount")], capability=Capability(max_effect=EffectClass.IDEMPOTENT))
        kernel.register_tool("paid.report", tool, effect=EffectClass.IDEMPOTENT, long_running=True)
        return kernel

    def test_a_background_failure_that_proves_nothing_holds_its_spend_until_reconciled(self):
        gate = threading.Event()
        self.addCleanup(gate.set)

        def tool(args):
            gate.wait(5)
            raise TimeoutError("upstream timed out")  # the request may well have been served

        kernel = self.kernel(tool)
        first = kernel.call("paid.report", {"amount": 6})["handle"].short_id
        gate.set()
        _until(lambda: kernel._pending[first].outcome is not None)
        status = kernel.inspect(first)
        self.assertEqual((status["status"], status["error_code"]), ("failed", "OUTCOME_UNCERTAIN"))
        with self.assertRaises(HardRailViolationError):
            kernel.call("paid.report", {"amount": 6})  # the 6 is still counted: a retry cannot buy headroom
        (held,) = kernel.uncertain_spend()
        self.assertEqual(held["held"], {"max_amount_10": 6})
        kernel.reconcile_spend(held["receipt"], committed=False)
        self.assertTrue(kernel.call("paid.report", {"amount": 6})["handle"].short_id)

    def test_a_background_failure_that_proves_a_non_commit_refunds(self):
        from sxp.types import NotCommittedError

        gate = threading.Event()
        self.addCleanup(gate.set)

        def tool(args):
            gate.wait(5)
            raise NotCommittedError("refused before executing")

        kernel = self.kernel(tool)
        first = kernel.call("paid.report", {"amount": 6})["handle"].short_id
        gate.set()
        _until(lambda: kernel._pending[first].outcome is not None)
        self.assertEqual(kernel.inspect(first)["status"], "failed")
        self.assertEqual(kernel.uncertain_spend(), [])
        gate.clear()
        self.assertTrue(kernel.call("paid.report", {"amount": 6})["handle"].short_id)  # refunded: room again
        gate.set()


class ReceiptDurabilityTests(unittest.TestCase):
    def test_a_receipt_survives_a_restart_with_a_durable_store_and_still_releases_exactly_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.sqlite"

            def build(store):
                kernel = AgentKernel(
                    capability=Capability(max_effect=EffectClass.IDEMPOTENT), rails=[HardRail.max_spend(100, "amount")], state_store=store,
                )

                def pay(args):
                    raise ConnectionResetError("closed after sending")

                kernel.register_tool("pay", pay, effect=EffectClass.IDEMPOTENT)
                return kernel

            before = SQLiteStateStore(path)
            try:
                first = build(before)
                with self.assertRaises(SXPError) as caught:
                    first.call("pay", {"amount": 80})
                receipt = caught.exception.receipt
            finally:
                before.close()

            after = SQLiteStateStore(path)
            try:
                second = build(after)
                with self.assertRaises(HardRailViolationError):
                    second.call("pay", {"amount": 80})  # the restart did not forget the 80
                self.assertEqual(second.reconcile_spend(receipt, committed=False)["outcome"], "released")
                with self.assertRaises(SXPError) as twice:
                    second.reconcile_spend(receipt, committed=False)
                self.assertEqual(twice.exception.code, "UNKNOWN_RECEIPT")
            finally:
                after.close()


def _forge(entries, index):
    """What an attacker who can write the whole log does: change one entry and recompute every hash after it."""
    forged = [dict(entry) for entry in entries]
    forged[index]["status"] = "forged"
    for i in range(index, len(forged)):
        if i > index:
            forged[i]["prev_hash"] = forged[i - 1]["entry_hash"]
        forged[i]["entry_hash"] = content_hash({k: v for k, v in forged[i].items() if k != "entry_hash"})
    return forged


class AuditCheckpointTests(unittest.TestCase):
    def kernel(self, **options):
        kernel = AgentKernel(capability=Capability(max_effect=EffectClass.READ), **options)
        kernel.register_tool("ping", lambda args: {"ok": True})
        return kernel

    def test_the_hook_fires_on_schedule_with_a_pair_that_matches_the_log(self):
        shipped = []
        kernel = self.kernel(on_checkpoint=lambda root, seq: shipped.append((root, seq)), checkpoint_every=3)
        for n in range(6):
            kernel.call("ping", {"n": n})
        log = kernel.export_audit_log()
        self.assertGreaterEqual(len(shipped), 2)
        self.assertTrue(all(seq % 3 == 0 for _, seq in shipped))
        by_seq = {entry["seq"]: entry["entry_hash"] for entry in log}
        for root, seq in shipped:
            self.assertEqual(root, by_seq[seq])  # the root hash is the chain head at that sequence number
        self.assertTrue(AgentKernel.verify_audit_chain(log, shipped))

    def test_an_anchored_check_catches_a_log_that_was_rewritten_and_fully_rehashed(self):
        shipped = []
        kernel = self.kernel(on_checkpoint=lambda root, seq: shipped.append((root, seq)), checkpoint_every=3)
        for n in range(6):
            kernel.call("ping", {"n": n})
        log = kernel.export_audit_log()
        forged = _forge(log, 0)
        self.assertTrue(AgentKernel.verify_audit_chain(forged))  # a chain alone proves consistency, not authenticity
        self.assertFalse(AgentKernel.verify_audit_chain(forged, shipped))  # but the shipped pair no longer appears in it

    def test_an_anchored_check_catches_a_truncated_tail(self):
        shipped = []
        kernel = self.kernel(on_checkpoint=lambda root, seq: shipped.append((root, seq)), checkpoint_every=3)
        for n in range(6):
            kernel.call("ping", {"n": n})
        log = kernel.export_audit_log()
        last_seq = max(seq for _, seq in shipped)
        cut = [entry for entry in log if entry["seq"] < last_seq]
        self.assertTrue(AgentKernel.verify_audit_chain(cut))
        self.assertFalse(AgentKernel.verify_audit_chain(cut, shipped))
        self.assertFalse(AgentKernel.verify_audit_chain([], shipped))

    def test_a_malformed_or_mismatched_anchor_is_a_failure_not_a_crash(self):
        kernel = self.kernel()
        kernel.call("ping", {})
        log = kernel.export_audit_log()
        head = (log[-1]["entry_hash"], log[-1]["seq"])
        self.assertTrue(AgentKernel.verify_audit_chain(log, [head]))
        for bad in ([("sha256:wrong", head[1])], [(head[0], head[1] + 1)], [("only-one",)], [(1, 2)], [(head[0], "7")]):
            self.assertFalse(AgentKernel.verify_audit_chain(log, bad), bad)

    def test_without_a_hook_nothing_changes_and_a_forced_checkpoint_returns_the_head(self):
        kernel = self.kernel()
        self.assertIsNone(kernel.checkpoint())
        for n in range(4):
            kernel.call("ping", {"n": n})
        log = kernel.export_audit_log()
        self.assertTrue(AgentKernel.verify_audit_chain(log))
        self.assertEqual(kernel.checkpoint(), (log[-1]["entry_hash"], log[-1]["seq"]))
        self.assertEqual(kernel.audit_checkpoint_failures, 0)

    def test_a_failing_sink_never_breaks_a_call_but_is_counted_and_a_forced_checkpoint_raises(self):
        def sink(root, seq):
            raise OSError("the checkpoint store is down")

        kernel = self.kernel(on_checkpoint=sink, checkpoint_every=1)
        self.assertTrue(kernel.call("ping", {})["handle"])  # the audit sink is not on the critical path
        self.assertGreaterEqual(kernel.audit_checkpoint_failures, 1)
        self.assertTrue(AgentKernel.verify_audit_chain(kernel.export_audit_log()))
        with self.assertRaises(OSError):
            kernel.checkpoint()  # a host that asks for one now needs to know it was not stored

    def test_the_interval_must_be_a_positive_integer(self):
        for invalid in (0, -1, 1.5, True, "100"):
            with self.subTest(invalid):
                with self.assertRaises(ValueError):
                    AgentKernel(on_checkpoint=lambda root, seq: None, checkpoint_every=invalid)


class CatalogTaintTests(unittest.TestCase):
    def build(self, flag, **kernel_options):
        kernel = AgentKernel(
            capability=Capability(max_effect=EffectClass.IDEMPOTENT), rails=[HardRail.block_tainted_egress()], **kernel_options,
        )
        kernel.register_tool("send", lambda args: {"sent": True}, effect=EffectClass.IDEMPOTENT, external_egress=True)
        handle = kernel.connect_app(AppConnector("docs", summary="Docs", taint_on_catalog_read=flag))
        return kernel, handle

    def test_reading_a_catalog_is_untainted_by_default_so_ordinary_ergonomics_are_unchanged(self):
        kernel, handle = self.build(False)
        self.assertEqual(handle.taint, TaintLevel.TRUSTED_DATA)
        kernel.inspect(handle.short_id)
        self.assertFalse(kernel.dag.branch_taint["main"])
        self.assertTrue(kernel.call("send", {})["handle"])

    def test_opting_in_makes_the_catalog_read_taint_the_branch_and_block_egress(self):
        kernel, handle = self.build(True)
        self.assertEqual(handle.taint, TaintLevel.UNTRUSTED_DATA)
        self.assertFalse(kernel.dag.branch_taint["main"])  # connecting is not reading
        kernel.inspect(handle.short_id)
        self.assertTrue(kernel.dag.branch_taint["main"])
        with self.assertRaises(SXPError) as refused:
            kernel.call("send", {})
        self.assertEqual(refused.exception.code, "CAPABILITY_ESCALATION")

    def test_the_mcp_bridge_exposes_the_same_switch_and_defaults_it_off(self):
        def bridge(**options):
            return wrap_mcp_server("srv", server_origin="srv.mcp", rpc_fn=lambda req: {"result": {"tools": [], "resources": []}}, **options)

        self.assertFalse(bridge().taint_on_catalog_read)
        self.assertTrue(bridge(taint_on_catalog_read=True).taint_on_catalog_read)
        kernel = AgentKernel()
        handle = kernel.connect_app(bridge(taint_on_catalog_read=True))
        self.assertEqual(handle.taint, TaintLevel.UNTRUSTED_DATA)

    def test_connect_mcp_config_passes_the_switch_to_every_server(self):
        config = {"mcpServers": {"a": {"command": "unused"}, "b": {"command": "unused"}}}
        rpc = lambda server, entry: (lambda req: {"result": {"tools": [], "resources": []}})
        for flag in (False, True):
            kernel = AgentKernel()
            connect_mcp_config(kernel, config, rpc_factory=rpc, taint_on_catalog_read=flag)
            self.assertEqual({app.taint_on_catalog_read for app in kernel.apps.values()}, {flag})


if __name__ == "__main__":
    unittest.main()
