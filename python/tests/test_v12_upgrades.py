import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from sxp import AgentKernel, Capability, Clearance, DataClassification, DataPolicy, EffectClass, HardRail, HardRailViolationError, PrivacyViolationError, SQLiteStateStore, SXPError, StateDriftError


class TestV12Upgrades(unittest.TestCase):
    def test_auto_preview_cannot_expand_read_only_capability(self):
        kernel = AgentKernel(auto_preview_on_gate=True)
        kernel.register_tool("write", lambda _: None, effect=EffectClass.SOFT_HOLD,
                             state_snapshot_fn=lambda _: self.fail("Write preview should never run"))
        with self.assertRaises(SXPError) as denied:
            kernel.dispatch_tool_call("call", {"target": "write", "args": {}})
        self.assertEqual(denied.exception.code, "CAPABILITY_ESCALATION")

    def test_host_continues_exact_ephemeral_preview_once(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "state.sqlite"
            with closing(SQLiteStateStore(path)) as state_store:
                sent = []
                kernel = AgentKernel(mode="unified", capability=Capability(max_effect=EffectClass.SOFT_HOLD),
                                     state_store=state_store, auto_preview_on_gate=True,
                                     rails=[HardRail.block_tainted_egress(allow_human_approved=True)])
                kernel.register_tool("read", lambda _: {"case": "C1"}, untrusted=True,
                                     output_policy=DataPolicy(ephemeral=True))
                kernel.register_tool("send", lambda args: sent.append(args["body"]) or {"sent": True},
                                     effect=EffectClass.SOFT_HOLD, requires_human_approval=True)
                kernel.call("read", {})
                args = {"body": "ephemeral fixture body"}
                preview = kernel.dispatch_tool_call("call", {"target": "send", "args": args})
                token = preview["lease"].confirm_token
                self.assertTrue(preview["paused_for_human"])
                with closing(sqlite3.connect(path)) as reader:
                    self.assertEqual(reader.execute("SELECT COUNT(*) FROM kv WHERE k LIKE 'lease:%'").fetchone()[0], 0)
                args["body"] = "edited"
                with self.assertRaises(SXPError):
                    kernel.commit_approved_preview(token)
                kernel.approve_preview(token)
                self.assertNotIn("pause_for_human", kernel.project_turn())
                asyncio.run(kernel.acommit_approved_preview(token))
                self.assertEqual(sent, ["ephemeral fixture body"])
                with self.assertRaises(StateDriftError):
                    kernel.commit_approved_preview(token)

    def test_local_preview_checks_expiry_binding_and_drift(self):
        price = [5]
        kernel = AgentKernel(capability=Capability(max_effect=EffectClass.SOFT_HOLD),
                             rails=[HardRail.require_preview_for_writes()])
        kernel.register_tool("hold", lambda _: {"price": price[0]}, effect=EffectClass.SOFT_HOLD,
                             state_snapshot_fn=lambda _: price[0])
        lease = kernel.call("hold", {}, preview=True)["lease"]
        kernel.branch("fork", "other")
        with self.assertRaises(StateDriftError):
            kernel.commit_approved_preview(lease.confirm_token)
        kernel.branch("switch", "main")
        price[0] = 7
        with self.assertRaises(StateDriftError):
            kernel.commit_approved_preview(lease.confirm_token)
        with patch("sxp.effects.now_ms", return_value=lease.expires_at_ms + 1):
            with self.assertRaises(StateDriftError):
                kernel.approve_preview(lease.confirm_token)

    def test_continuous_catalog_and_model_frames(self):
        kernel = AgentKernel(mode="unified", rails=[], catalog_budget_chars=128, preview_budget_chars=30,
                             enable_branching=False, capability=Capability(max_effect=EffectClass.SOFT_HOLD))
        for i in range(500):
            kernel.register_tool(f"record_{i:03d}", lambda _: {"short": "yes", "long": "x" * 10000},
                                 description=f"Run lookup key{i}")
        kernel.register_tool("send", lambda _: {}, effect=EffectClass.SOFT_HOLD, requires_human_approval=True)
        prefix = kernel.project_immutable_prefix()
        self.assertLessEqual(len(prefix.split("\n", 1)[1]), 128)
        self.assertEqual([x["name"] for x in kernel.export_active_tools()], ["call", "inspect"])
        search = kernel.dispatch_tool_call("inspect", {"ref": "catalog", "query": "key499"})["targets"]
        self.assertEqual(search[0], "record_499() [read]")
        self.assertIn("[confirmation_required]", kernel.dispatch_tool_call("inspect", {"ref": "catalog", "query": "send"})["targets"][0])
        result = kernel.dispatch_tool_call("call", {"target": "record_499", "args": "{}"})
        frame = kernel.project_reference(result["handle"].short_id)
        self.assertEqual(frame["value"], {"short": "yes"})
        self.assertTrue(frame["truncated"])
        self.assertEqual(kernel.project_immutable_prefix(), prefix)
        with self.assertRaises(SXPError):
            kernel.dispatch_tool_call("call", {"target": "record_499", "args": "[]"})

    def test_blind_route_checks_clearance_and_resolved_rails(self):
        eu = Clearance(max_classification=DataClassification.CONFIDENTIAL, allowed_residencies=("eu",))
        us = Clearance(allowed_residencies=("us",))
        seen = []
        kernel = AgentKernel(capability=Capability(max_effect=EffectClass.IDEMPOTENT, clearance=eu), substrate_clearance=us,
                             rails=[HardRail.max_spend(5), HardRail.deny_domains(["blocked.invalid"])])
        kernel.register_tool("sink", lambda args: seen.append(args["payload"]) or {"ok": True}, effect=EffectClass.IDEMPOTENT, sink_clearance=eu)
        kernel.register_tool("us_sink", lambda _: self.fail("denied execution"), sink_clearance=us)
        policy = DataPolicy(classification=DataClassification.CONFIDENTIAL, residency="eu")
        def pointer(data):
            handle = kernel.store.put(data, policy=policy)
            self.assertTrue(kernel.project_reference(handle.short_id)["redacted"])
            return "$" + handle.short_id
        with self.assertRaises(PrivacyViolationError):
            kernel.route_reference("us_sink", "payload", pointer({"amount": 2}))
        with self.assertRaises(HardRailViolationError):
            kernel.route_reference("sink", "payload", pointer({"amount": 11}))
        with self.assertRaises(HardRailViolationError):
            kernel.route_reference("sink", "payload", pointer({"url": "https://blocked.invalid"}))
        kernel.route_reference("sink", "payload", pointer({"amount": 2}))
        self.assertEqual(seen, [{"amount": 2}])
        with self.assertRaises(PrivacyViolationError):
            kernel.swap_substrate("us", substrate_clearance=us)

    def test_shared_store_graph_and_state_with_50_workers(self):
        with TemporaryDirectory() as directory:
            state = SQLiteStateStore(Path(directory) / "state.sqlite")
            try:
                kernel = AgentKernel(state_store=state)
                def worker(i):
                    ref = kernel.store.put({"worker": i})
                    event = kernel.dag.append(branch=f"worker-{i}", kind="read", summary="worker result", ref_ids=[ref.ref_id])
                    self.assertEqual(kernel.store.get_l2(ref.short_id), {"worker": i})
                    return ref.short_id, event.node_id, state.reserve_if_under("worker-spend", 1, 25)[0]
                with ThreadPoolExecutor(max_workers=50) as pool:
                    results = list(pool.map(worker, range(50)))
                self.assertEqual(len({r[0] for r in results}), 50)
                self.assertEqual(len({r[1] for r in results}), 50)
                self.assertEqual(sum(r[2] for r in results), 25)
            finally:
                state.close()

    def test_scoped_teardown_leaves_sibling_holds(self):
        held = set()
        kernel = AgentKernel(rails=[HardRail.max_spend(7)], capability=Capability(max_effect=EffectClass.SOFT_HOLD))
        kernel.register_tool("hold", lambda args: held.add(args["name"]) or {"ok": True}, effect=EffectClass.SOFT_HOLD,
                             undo_factory=lambda args, _: lambda: held.remove(args["name"]))
        kernel.call("hold", {"name": "main", "amount": 3})
        kernel.branch("fork", "sibling")
        kernel.call("hold", {"name": "sibling", "amount": 3})
        kernel.teardown()
        self.assertEqual(held, {"main"})
        kernel.call("hold", {"name": "replacement", "amount": 4})
        self.assertEqual(held, {"main", "replacement"})


if __name__ == "__main__":
    unittest.main()
