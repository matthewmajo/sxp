"""Fail-closed boundaries: replay capacity, uncertain spend on background calls, audit checkpoints and catalog taint.

Every test here has a guard behind it that, if removed, makes the test fail. Spend holding on `call` / `acall` and the
MCP effect classification are covered next to the code they pin, in `test_call_parity.py` and `test_mcp_guard_proxy.py`.
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock
from urllib.error import HTTPError

from sxp import AgentKernel, AppConnector, Capability, CoreEnvelope, DataClassification, DataPolicy, EffectClass, HardRail
from sxp.__main__ import host_config_notes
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


class HeldSpendRecoveryTests(unittest.TestCase):
    """A host that lost every receipt id can still find and settle its holds.

    A crash takes the in-memory audit log, and with it the `call.uncertain` event that carried the receipt id, so the
    only thing left is the durable store. These tests deliberately never keep the id the failing call raised.
    """

    def build(self, store):
        kernel = AgentKernel(capability=Capability(max_effect=EffectClass.IDEMPOTENT), rails=[HardRail.max_spend(100, "amount")], state_store=store)

        def pay(args):
            raise ConnectionResetError("closed after sending")

        kernel.register_tool("pay", pay, effect=EffectClass.IDEMPOTENT)
        return kernel

    def crash_after_holds(self, path, amounts):
        store = SQLiteStateStore(path)
        try:
            kernel = self.build(store)
            for amount in amounts:
                with self.assertRaises(SXPError) as caught:
                    kernel.call("pay", {"amount": amount})
                self.assertEqual(caught.exception.code, "OUTCOME_UNCERTAIN")  # the receipt on the exception is dropped here
        finally:
            store.close()

    def test_holds_issued_in_the_same_millisecond_list_in_one_fixed_order(self):
        # Receipt ids are random, so a tie on `created_ms` must not fall back on whatever order a store happened to return. A store that
        # lists its keys returns them sorted, and one that cannot list keeps receipts in the order they were issued, so only the kernel's own
        # tie-break makes the two agree.
        class Opaque:
            def __init__(self, inner):
                self._inner = inner

            def __getattr__(self, name):
                if name == "scan_prefix":
                    raise AttributeError(name)
                return getattr(self._inner, name)

        for label, store in (("a store that lists", MemoryStateStore()), ("a store that cannot list", Opaque(MemoryStateStore()))):
            with self.subTest(label):
                kernel = self.build(store)
                with mock.patch("sxp.kernel.now_ms", return_value=1_700_000_000_000):  # a frozen clock puts every hold in one millisecond
                    for _ in range(8):
                        with self.assertRaises(SXPError):
                            kernel.call("pay", {"amount": 5})  # 8 x 5 fits under the cap of 100
                listed = kernel.uncertain_spend()
                self.assertEqual(len(listed), 8)
                self.assertEqual(len({record["created_ms"] for record in listed}), 1, "the clock really was frozen")
                receipts = [record["receipt"] for record in listed]
                self.assertEqual(receipts, sorted(receipts))
                self.assertEqual(receipts, [record["receipt"] for record in kernel.uncertain_spend()])

    def test_a_fresh_kernel_discovers_open_receipts_and_settles_each_exactly_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.sqlite"
            self.crash_after_holds(path, [30, 50])
            store_a, store_b = SQLiteStateStore(path), SQLiteStateStore(path)  # two workers restart on the same store
            try:
                a, b = self.build(store_a), self.build(store_b)
                self.assertEqual(a.export_audit_log(), [])  # nothing survived in memory
                found = a.uncertain_spend()
                # Oldest first, but two holds issued in the same millisecond have no defined order between them, so identify them by amount.
                self.assertEqual(sorted(record["held"]["max_amount_100"] for record in found), [30, 50])
                self.assertEqual([record["created_ms"] for record in found], sorted(record["created_ms"] for record in found))
                self.assertEqual([record["receipt"] for record in found], [record["receipt"] for record in a.uncertain_spend()])  # and the order is stable
                self.assertEqual({record["target"] for record in found}, {"pay"})
                self.assertTrue(all(record["receipt"].startswith("spd_") and record["args_hash"] for record in found))
                with self.assertRaises(HardRailViolationError):
                    a.call("pay", {"amount": 30})  # 80 is still held, so 30 more does not fit

                by_amount = {record["held"]["max_amount_100"]: record["receipt"] for record in found}
                first, second = by_amount[30], by_amount[50]
                self.assertEqual(a.reconcile_spend(first, committed=False)["outcome"], "released")
                with self.assertRaises(SXPError) as raced:
                    b.reconcile_spend(first, committed=False)  # the other worker already settled it, so it cannot settle twice
                self.assertEqual(raced.exception.code, "UNKNOWN_RECEIPT")
                self.assertEqual([record["receipt"] for record in b.uncertain_spend()], [second])  # b sees a's settlement, not a stale copy
                self.assertEqual(b.reconcile_spend(second, committed=True)["outcome"], "committed")
                self.assertEqual((a.uncertain_spend(), b.uncertain_spend()), ([], []))

                # 30 was released and 50 stays counted for good: 50 + 60 does not fit, 50 + 40 does.
                with self.assertRaises(HardRailViolationError):
                    a.call("pay", {"amount": 60})
                with self.assertRaises(SXPError) as admitted:
                    a.call("pay", {"amount": 40})  # admitted, so the budget really came back; the tool then fails as it always does
                self.assertEqual(admitted.exception.code, "OUTCOME_UNCERTAIN")
            finally:
                store_a.close()
                store_b.close()

    def test_listing_is_read_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.sqlite"
            self.crash_after_holds(path, [40])
            store = SQLiteStateStore(path)
            try:
                kernel = self.build(store)
                for _ in range(3):
                    self.assertEqual(len(kernel.uncertain_spend()), 1)
                with self.assertRaises(HardRailViolationError):
                    kernel.call("pay", {"amount": 70})  # listing did not release anything
            finally:
                store.close()

    def test_the_capacity_ceiling_counts_holds_that_survived_the_restart(self):
        with mock.patch("sxp.kernel._MAX_UNCERTAIN", 2):
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "state.sqlite"
                self.crash_after_holds(path, [10, 10])
                store = SQLiteStateStore(path)
                try:
                    kernel = self.build(store)
                    with self.assertRaises(SXPError) as full:
                        kernel.call("pay", {"amount": 5})  # a fresh process must not start at zero holds and drift past the ceiling
                    self.assertEqual(full.exception.code, "UNCERTAIN_CAPACITY")
                    kernel.reconcile_spend(kernel.uncertain_spend()[0]["receipt"], committed=False)
                    with self.assertRaises(SXPError) as admitted:
                        kernel.call("pay", {"amount": 5})
                    self.assertEqual(admitted.exception.code, "OUTCOME_UNCERTAIN")  # room again once one is settled
                finally:
                    store.close()

    def test_a_store_that_cannot_list_keeps_per_process_receipts_and_still_settles_a_known_id(self):
        class Opaque:
            """A custom store with only the required StateStore methods, as a third-party store written before `scan_prefix` would be."""

            def __init__(self, inner):
                self._inner = inner

            def __getattr__(self, name):
                if name == "scan_prefix":
                    raise AttributeError(name)
                return getattr(self._inner, name)

        shared = MemoryStateStore()
        first, second = self.build(Opaque(shared)), self.build(Opaque(shared))
        with self.assertRaises(SXPError) as caught:
            first.call("pay", {"amount": 20})
        receipt = caught.exception.receipt
        self.assertEqual(len(first.uncertain_spend()), 1)  # this process issued it, so it lists it
        self.assertEqual(second.uncertain_spend(), [])  # without scan_prefix another kernel cannot discover it: the documented limit
        self.assertEqual(second.reconcile_spend(receipt, committed=False)["outcome"], "released")  # but a kept id still settles, once
        with self.assertRaises(SXPError):
            first.reconcile_spend(receipt, committed=False)


class StateScanTests(unittest.TestCase):
    def stores(self, tmp):
        return {"memory": MemoryStateStore(), "sqlite": SQLiteStateStore(Path(tmp) / "scan.sqlite")}

    def test_scan_prefix_is_exact_sorted_and_read_only_on_both_built_in_stores(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, store in self.stores(tmp).items():
                with self.subTest(name):
                    for key, value in (("uncertain:b", {"n": 2}), ("uncertain:a", {"n": 1}), ("other:uncertain:x", 9), ("nonce:q", 1)):
                        store.set(key, value)
                    self.assertEqual(store.scan_prefix("uncertain:"), [("uncertain:a", {"n": 1}), ("uncertain:b", {"n": 2})])
                    self.assertEqual(store.scan_prefix("nothing:"), [])
                    self.assertEqual(store.scan_prefix("uncertain:"), [("uncertain:a", {"n": 1}), ("uncertain:b", {"n": 2})])  # scanning removes nothing
                    if hasattr(store, "close"):
                        store.close()

    def test_a_prefix_is_text_not_a_pattern(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, store in self.stores(tmp).items():
                with self.subTest(name):
                    for key in ("a_b:1", "axb:2", "100%:1", "1005:2", "a%b:3"):
                        store.set(key, key)
                    self.assertEqual([key for key, _ in store.scan_prefix("a_b:")], ["a_b:1"])  # `_` is not a wildcard
                    self.assertEqual([key for key, _ in store.scan_prefix("100%:")], ["100%:1"])  # nor is `%`
                    if hasattr(store, "close"):
                        store.close()

    def test_an_expired_key_is_not_listed(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, store in self.stores(tmp).items():
                with self.subTest(name):
                    store.set("lease:old", 1, ttl_ms=1)
                    store.set("lease:live", 2)
                    time.sleep(0.02)
                    self.assertEqual(store.scan_prefix("lease:"), [("lease:live", 2)])
                    if hasattr(store, "close"):
                        store.close()


class HostConfigGuidanceTests(unittest.TestCase):
    def run_cli(self, *args):
        env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1])}
        return subprocess.run([sys.executable, "-m", "sxp", "host-config", *args], env=env, capture_output=True, text=True)

    def test_the_pinning_note_goes_to_stderr_and_never_into_the_json_on_stdout(self):
        proc = self.run_cli("--host", "cursor", "--config", ".mcp.json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        config = json.loads(proc.stdout)  # a piped config must still parse
        self.assertEqual(config["mcpServers"]["sxp"]["args"][:3], ["-m", "sxp", "proxy"])
        self.assertNotIn("note:", proc.stdout)
        for needle in ("readOnlyTools", "toolEffects", "--trust-upstream-annotations", "unverified_write"):
            self.assertIn(needle, proc.stderr)

    def test_the_note_appears_for_every_host_that_gets_a_proxy_entry(self):
        for host in ("cursor", "vscode", "vscode-legacy", "claude-desktop", "claude-code"):
            with self.subTest(host):
                proc = self.run_cli("--host", host)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                json.loads(proc.stdout)
                self.assertIn("readOnlyTools", proc.stderr)

    def test_serving_your_own_app_has_nothing_to_pin_so_it_prints_no_note(self):
        proc = self.run_cli("--host", "cursor", "--target", "pkg.mod:app")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        json.loads(proc.stdout)
        self.assertEqual(proc.stderr, "")

    def test_trusted_input_adds_an_honest_note_about_taint(self):
        proc = self.run_cli("--host", "cursor", "--config", ".mcp.json", "--trusted-input")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("--trusted-input", json.loads(proc.stdout)["mcpServers"]["sxp"]["args"])
        flowing = " ".join(proc.stderr.split())  # the note wraps lines, so compare the words
        self.assertIn("taint from one call's result is not carried into the next", flowing)
        self.assertIn("Embed AgentKernel directly", flowing)
        self.assertEqual(host_config_notes(proxy=False, trusted_input=False), [])
        self.assertEqual(len(host_config_notes(proxy=True, trusted_input=True)), 2)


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

    def anchored(self, calls=8, every=2, **options):
        shipped = []
        kernel = self.kernel(on_checkpoint=lambda root, seq: shipped.append((root, seq)), checkpoint_every=every, **options)
        for n in range(calls):
            kernel.call("ping", {"n": n})
        return kernel.export_audit_log(), shipped

    def test_deleting_the_head_of_a_log_cannot_hide_behind_anchors_that_predate_it(self):
        log, shipped = self.anchored()
        cut = log[len(log) // 2:]  # whoever can write the exported log deletes its early entries; what is left is still a chain
        first = cut[0]["seq"]
        older = sorted(seq for _, seq in shipped if seq < first)
        self.assertTrue(older)  # the deleted entries were anchored, and those anchors are exactly what the attacker wants unchecked
        self.assertTrue(AgentKernel.verify_audit_chain(cut))  # consistency alone cannot see the cut
        self.assertFalse(AgentKernel.verify_audit_chain(cut, shipped))  # it used to pass: an anchor older than the log was skipped
        report = AgentKernel.verify_audit_chain_report(cut, shipped)
        self.assertEqual((report["ok"], report["reason"]), (False, "anchor_before_window"))
        self.assertEqual(report["anchors_unverifiable"], older)
        self.assertTrue(report["head_dropped"])
        self.assertGreater(report["anchors_checked"], 0)  # the anchors inside the log were still checked
        self.assertIn("allow_truncated", report["message"])

    def test_a_ring_buffer_rollover_is_accepted_only_when_the_operator_says_so_and_is_reported_as_such(self):
        log, shipped = self.anchored(calls=10, every=2, max_audit_entries=6)
        self.assertGreater(log[0]["seq"], 1)  # the head really rolled off
        older = sorted(seq for _, seq in shipped if seq < log[0]["seq"])
        self.assertTrue(older)
        self.assertTrue(AgentKernel.verify_audit_chain(log))  # unanchored verification is unchanged
        self.assertFalse(AgentKernel.verify_audit_chain(log, shipped))
        self.assertTrue(AgentKernel.verify_audit_chain(log, shipped, allow_truncated=True))
        report = AgentKernel.verify_audit_chain_report(log, shipped, allow_truncated=True)
        self.assertEqual((report["ok"], report["reason"]), (True, "ok_truncated"))
        self.assertEqual(report["anchors_unverifiable"], older)
        self.assertEqual(report["anchors_checked"], len(shipped) - len(older))
        self.assertTrue(report["head_dropped"])

    def test_allow_truncated_never_weakens_a_check_inside_the_window(self):
        log, shipped = self.anchored(calls=10, every=2, max_audit_entries=6)
        forged = _forge(log, 0)  # rewritten and fully re-hashed from the first retained entry
        self.assertFalse(AgentKernel.verify_audit_chain(forged, shipped, allow_truncated=True))
        self.assertEqual(AgentKernel.verify_audit_chain_report(forged, shipped, allow_truncated=True)["reason"], "anchor_mismatch")
        last = max(seq for _, seq in shipped)
        cut = [entry for entry in log if entry["seq"] < last]
        report = AgentKernel.verify_audit_chain_report(cut, shipped, allow_truncated=True)
        self.assertEqual((report["ok"], report["reason"]), (False, "tail_truncated"))  # a cut tail is never a rollover

    def test_when_every_anchor_predates_the_log_the_report_says_nothing_authenticated_it(self):
        log, shipped = self.anchored(calls=10, every=2, max_audit_entries=6)
        first = log[0]["seq"]
        old_only = [pair for pair in shipped if pair[1] < first]
        report = AgentKernel.verify_audit_chain_report(log, old_only, allow_truncated=True)
        self.assertEqual((report["ok"], report["reason"], report["anchors_checked"]), (True, "ok_truncated", 0))
        self.assertIn("No anchor authenticated this log", report["message"])

    def test_every_failure_has_its_own_reason_and_the_boolean_agrees_with_the_report(self):
        log, shipped = self.anchored(calls=6, every=1)
        head = shipped[-1]

        def drop_and_rehash(index):
            attacked = [dict(entry) for entry in log]
            del attacked[index]
            for i in range(index, len(attacked)):
                if i > 0:
                    attacked[i]["prev_hash"] = attacked[i - 1]["entry_hash"]
                attacked[i]["entry_hash"] = content_hash({k: v for k, v in attacked[i].items() if k != "entry_hash"})
            return attacked

        edited = [dict(entry) for entry in log]
        edited[2]["status"] = "edited"  # changed without recomputing its hash
        unlinked = [entry for i, entry in enumerate(log) if i != 2]  # removed without re-linking the chain
        no_hash = [dict(entry) for entry in log]
        del no_hash[1]["entry_hash"]
        bad_genesis = [dict(entry) for entry in log]
        bad_genesis[0]["prev_hash"] = "sha256:not-genesis"
        bad_genesis[0]["entry_hash"] = content_hash({k: v for k, v in bad_genesis[0].items() if k != "entry_hash"})
        cases = {
            "ok": (log, shipped),
            "anchor_mismatch": (_forge(log, 1), shipped),
            "tail_truncated": ([e for e in log if e["seq"] < head[1]], shipped),
            "entry_missing": (drop_and_rehash(2), shipped),  # an attacker removed an entry and re-linked the chain around it
            "hash_mismatch": (edited, None),
            "chain_broken": (unlinked, None),
            "malformed_entry": (no_hash, None),
            "genesis_mismatch": (bad_genesis, None),
            "malformed_anchor": (log, [("only-one",)]),
        }
        for reason, (entries, anchors) in cases.items():
            with self.subTest(reason):
                report = AgentKernel.verify_audit_chain_report(entries, anchors)
                self.assertEqual(report["reason"], reason, report["message"])
                self.assertEqual(report["ok"], reason == "ok")
                self.assertEqual(AgentKernel.verify_audit_chain(entries, anchors), report["ok"])
        self.assertEqual(AgentKernel.verify_audit_chain_report([], shipped)["reason"], "tail_truncated")
        self.assertEqual(AgentKernel.verify_audit_chain_report([])["reason"], "ok")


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
