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
                             enable_branching=False, schema_budget_bytes=0, capability=Capability(max_effect=EffectClass.SOFT_HOLD))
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

    def test_native_mount_budget_and_separate_metadata_clearance(self):
        from sxp import AppConnector
        from sxp.bridges.providers import export_tools_openai
        from sxp.canonical import canonical_bytes
        eu = DataPolicy(classification=DataClassification.CONFIDENTIAL, residency="eu")
        us = Clearance(allowed_residencies=("us",))
        kernel = AgentKernel(mode="unified", substrate_clearance=us, schema_budget_bytes=360,
                             enable_branching=False, capability=Capability(), rails=[])
        connector = AppConnector("records", cross_boundary=False)
        connector.action("visible", lambda _: {"private_field": "fixture value"}, description="EU report source",
                         input_schema={"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]},
                         output_policy=eu, metadata_policy=DataPolicy(classification=DataClassification.PUBLIC))
        connector.action("hidden", lambda _: self.fail("Hidden action invoked"), output_policy=eu)
        manifest = kernel.connect_app(connector)
        kernel.register_tool("overflow", lambda _: {"ok": True}, description="lookup " + "\u00e9" * 150)
        tools = export_tools_openai(kernel, query="overflow")
        names = [entry["function"]["name"] for entry in tools]
        self.assertEqual(names, ["records__visible", "call", "inspect"])
        self.assertEqual(set(tools[-1]["function"]["parameters"]["properties"]), {"ref", "query"})
        self.assertLessEqual(len(canonical_bytes(tools[:1])), 360)
        self.assertEqual(tools[0]["function"]["parameters"]["required"], ["id"])
        self.assertIn("Output withheld", tools[0]["function"]["description"])
        self.assertNotIn("hidden", str(tools))
        search = kernel.dispatch_tool_call("inspect", {"query": "overflow"})
        self.assertTrue(search["targets"][0].startswith("overflow("))
        self.assertNotIn("hidden", str(search))
        self.assertEqual(tools, export_tools_openai(kernel, query="overflow"))
        public_ref = kernel.dispatch_tool_call("call", {"target": "overflow", "args": {}})["handle"].short_id
        self.assertEqual(kernel.dispatch_tool_call("inspect", {"ref": public_ref, "view": "raw"})["data"], {"ok": True})
        result_ref = kernel.dispatch_tool_call("records__visible", {"id": "test"})["handle"].short_id
        frame = kernel.project_reference(result_ref)
        self.assertTrue(frame["redacted"])
        self.assertIsNone(frame["value"])
        with self.assertRaises(PrivacyViolationError) as withheld:
            kernel.dispatch_tool_call("inspect", {"ref": result_ref, "view": "raw"})
        self.assertEqual(
            withheld.exception.to_diagnostic(),
            "Blocked (PRIVACY_VIOLATION): Reference withheld. Skip inspection. "
            "Pass the reference only to a cleared tool that accepts it.",
        )
        self.assertEqual(kernel.inspect(result_ref, view="raw", for_model=False)["data"],
                         {"private_field": "fixture value"})
        for name, args in (("records__hidden", {}), ("call", {"target": "records.hidden", "args": {}}),
                           ("inspect", {"ref": manifest.short_id})):
            with self.subTest(name=name), self.assertRaises(SXPError):
                kernel.dispatch_tool_call(name, args)
        restricted = AgentKernel(mode="unified", capability=Capability(clearance=us), rails=[])
        restricted.connect_app(connector)
        self.assertNotIn("records__visible", str(restricted.export_active_tools()))
        sibling = AgentKernel(mode="unified")
        sibling.store = kernel.store
        with self.assertRaises(SXPError):
            sibling.project_reference(manifest.short_id)

    def test_native_gated_dispatch_default_and_scoped_compensation(self):
        reservations = set()
        kernel = AgentKernel(mode="unified", capability=Capability(max_effect=EffectClass.SOFT_HOLD),
                             rails=[HardRail.require_preview_for_writes(), HardRail.max_spend(5)])
        kernel.register_tool("cart.hold", lambda args: reservations.add(args["item"]) or {},
                             effect=EffectClass.SOFT_HOLD, requires_human_approval=True,
                             undo_factory=lambda args, _: lambda: reservations.remove(args["item"]))
        args = {"item": "fixture", "amount": 5}
        denied = AgentKernel(mode="unified")
        denied.register_tool("cart.hold", lambda _: self.fail("Unauthorized write"), effect=EffectClass.SOFT_HOLD,
                             state_snapshot_fn=lambda _: self.fail("Unauthorized preview"))
        with self.assertRaises(SXPError):
            denied.dispatch_tool_call("cart__hold", args)
        pending = kernel.dispatch_tool_call("cart__hold", args)
        self.assertTrue(pending["paused_for_human"])
        self.assertFalse(reservations)
        token = pending["lease"].confirm_token
        with self.assertRaises(SXPError):
            kernel.commit_approved_preview(token)
        kernel.approve_preview(token)
        hold = kernel.commit_approved_preview(token)["compensate_handle"]
        kernel.branch("fork", "other")
        self.assertEqual(kernel.rollback_compensation(hold)["status"], "ROLLBACK_REQUIRED")
        kernel.branch("switch", "main")
        self.assertEqual(kernel.rollback_compensation(hold), {"status": "ROLLBACK_COMPLETE", "rolled_back": [hold]})
        self.assertFalse(reservations)
        pending = kernel.dispatch_tool_call("cart__hold", args)
        kernel.approve_preview(pending["lease"].confirm_token)
        kernel.commit_approved_preview(pending["lease"].confirm_token)
        self.assertEqual(reservations, {"fixture"})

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
