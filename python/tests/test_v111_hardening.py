import asyncio
import tempfile
import unittest
from sxp import (
    AgentKernel,
    Capability,
    Clearance,
    CredentialVault,
    DataClassification,
    DataPolicy,
    EffectClass,
    FileBackend,
    HandleStore,
    MemoryBackend,
    MemoryStateStore,
    HardRail,
    HardRailViolationError,
    PrivacyViolationError,
    SQLiteStateStore,
    SXPError,
    TaintLevel,
)
from sxp.bridges.mcp import handle_inbound_mcp_jsonrpc


class TestV111CounterintuitiveSecurityAndUnlocks(unittest.TestCase):
    def test_cas_dedup_no_existence_oracle_and_no_policy_downgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            fb = FileBackend(tmp)
            k = AgentKernel(backend=fb, capability=Capability(clearance=Clearance(max_classification=DataClassification.RESTRICTED)))
            k.register_tool(
                "secret_read",
                lambda _: {"status": "approved", "code": 42},
                untrusted=True,
                output_policy=DataPolicy(classification=DataClassification.RESTRICTED, residency="eu", ephemeral=True),
            )
            r_sec = k.call("secret_read", {})
            self.assertFalse(fb.has(r_sec["handle"].ref_id))

            # Lower-clearance worker puts identical payload -> gets fresh short_id (no oracle),
            # canonical ref_id stays RESTRICTED/EU/UNTRUSTED/ephemeral, and blob NEVER hits disk!
            worker = k.spawn_internal_agent("pub", clearance=Clearance(max_classification=DataClassification.PUBLIC))
            worker.register_tool("public_guess", lambda a: a["guess"], untrusted=False, output_policy=DataPolicy(classification=DataClassification.PUBLIC))
            r_guess = worker.call("public_guess", {"guess": {"status": "approved", "code": 42}})

            self.assertNotEqual(r_guess["handle"].short_id, r_sec["handle"].short_id)
            self.assertFalse(fb.has(r_sec["handle"].ref_id))
            canon = k.store.get_handle(r_sec["handle"].ref_id)
            self.assertEqual(canon.policy.classification, DataClassification.RESTRICTED)
            self.assertEqual(canon.taint, TaintLevel.UNTRUSTED_DATA)
            self.assertTrue(canon.policy.ephemeral)
            with self.assertRaises(PrivacyViolationError):
                worker.inspect(r_sec["handle"].ref_id, view="raw")

    def test_mcp_inbound_per_request_isolation_prevents_cross_tenant_dos(self):
        k = AgentKernel()
        k.register_tool("read_eu", lambda _: {"r": "eu"}, output_policy=DataPolicy(classification=DataClassification.INTERNAL, residency="eu"))
        k.register_tool("read_us", lambda _: {"r": "us"}, output_policy=DataPolicy(classification=DataClassification.INTERNAL, residency="us"))
        k.register_tool("public_ping", lambda _: {"ok": True}, cross_boundary=True, external_egress=False, output_policy=DataPolicy(classification=DataClassification.PUBLIC))

        c_all = Clearance(max_classification=DataClassification.INTERNAL, allowed_residencies=("eu", "us"))
        handle_inbound_mcp_jsonrpc(k, {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_eu", "arguments": {}}}, caller_clearance=c_all)
        handle_inbound_mcp_jsonrpc(k, {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_us", "arguments": {}}}, caller_clearance=c_all)

        # Future PUBLIC caller is NOT poisoned or DoS'd by prior callers' residencies!
        resp = handle_inbound_mcp_jsonrpc(
            k,
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "public_ping", "arguments": {}}},
            caller_clearance=Clearance(max_classification=DataClassification.PUBLIC),
        )
        self.assertNotIn("error", resp)
        self.assertIn("true", resp["result"]["content"][0]["text"])

    def test_read_tool_does_not_burn_spend_cap_and_rollback_refunds_soft_hold(self):
        held = {"v": 0}
        k = AgentKernel(mode="flat", capability=Capability(max_effect=EffectClass.SOFT_HOLD), auto_commit_within_rails=True, rails=[HardRail.require_preview_for_writes(), HardRail.max_spend(5000, "amount")])
        k.register_tool("search_catalog", lambda a: {"hits": []}, effect=EffectClass.READ)
        k.register_tool(
            "hold",
            lambda a: held.__setitem__("v", held["v"] + a["amount"]) or {"ok": True},
            effect=EffectClass.SOFT_HOLD,
            state_snapshot_fn=lambda _: dict(held),
            undo_factory=lambda a, _: (lambda: held.__setitem__("v", held["v"] - a["amount"])),
        )

        # READ tool passing amount=5000 does NOT consume mutating spend rail!
        k.call("search_catalog", {"query": "laptop", "amount": 5000})
        k.call("hold", {"amount": 4000})
        self.assertEqual(held["v"], 4000)

        # Rolling back SOFT_HOLD refunds the $4,000 spend reservation so retry($2,000) succeeds!
        k.effects.rollback_all_lifo()
        self.assertEqual(held["v"], 0)
        k.call("hold", {"amount": 2000})
        self.assertEqual(held["v"], 2000)

    def test_concurrent_acall_cannot_race_past_cumulative_spend_cap(self):
        async def check(first, second):
            paid = []

            async def slow_pay(args):
                await asyncio.sleep(0)
                paid.append(args["amount"])
                return {"paid": args["amount"]}

            kernels = [AgentKernel(capability=Capability(max_effect=EffectClass.IDEMPOTENT),
                                   state_store=store, rails=[HardRail.max_spend(5000)])
                       for store in (first, second)]
            for kernel in kernels:
                kernel.register_tool("pay", slow_pay, effect=EffectClass.IDEMPOTENT)
            results = await asyncio.gather(*(k.acall("pay", {"amount": 4000}) for k in kernels), return_exceptions=True)
            self.assertEqual(sum(isinstance(r, HardRailViolationError) for r in results), 1)
            self.assertEqual(paid, [4000])

        memory = MemoryStateStore()
        asyncio.run(check(memory, memory))
        with tempfile.TemporaryDirectory() as tmp:
            from contextlib import closing
            with closing(SQLiteStateStore(f"{tmp}/race.db")) as a, closing(SQLiteStateStore(f"{tmp}/race.db")) as b:
                asyncio.run(check(a, b))

    def test_two_workers_consume_one_approved_lease(self):
        from concurrent.futures import ThreadPoolExecutor
        from contextlib import closing
        from threading import Barrier

        with tempfile.TemporaryDirectory() as tmp:
            db = f"{tmp}/leases.db"
            with closing(SQLiteStateStore(db)) as a, closing(SQLiteStateStore(db)) as b:
                workers = [AgentKernel(state_store=store, capability=Capability(max_effect=EffectClass.SOFT_HOLD))
                           for store in (a, b)]
                for worker in workers:
                    worker.register_tool("hold", lambda _: True, effect=EffectClass.SOFT_HOLD, requires_human_approval=True)
                token = workers[0].call("hold", {}, preview=True)["lease"].confirm_token
                workers[1].approve_preview(token)
                ready = Barrier(2)

                def commit(worker):
                    ready.wait(timeout=5)
                    try:
                        worker.call("hold", {}, confirm_token=token)
                        return "ok"
                    except SXPError as err:
                        return err.code

                with ThreadPoolExecutor(max_workers=2) as pool:
                    self.assertCountEqual(pool.map(commit, workers), ["ok", "STATE_DRIFT"])

    def test_failed_or_paused_handler_refunds_each_reservation(self):
        from sxp import ElicitationNeeded
        from sxp.types import NotCommittedError

        for exc in (NotCommittedError("fixture error"), ElicitationNeeded("Which item?")):  # the two proofs of a non-commit
            with self.subTest(error=type(exc).__name__):
                k = AgentKernel(capability=Capability(max_effect=EffectClass.IDEMPOTENT),
                               rails=[HardRail.max_spend(4), HardRail.max_spend(2, "units")])

                def pause_or_fail(_):
                    raise exc

                k.register_tool("first", pause_or_fail, effect=EffectClass.IDEMPOTENT)
                k.register_tool("retry", lambda _: True, effect=EffectClass.IDEMPOTENT)
                args = {"amount": 4, "units": 2}
                if isinstance(exc, ElicitationNeeded):
                    self.assertTrue(k.call("first", args)["paused_for_elicitation"])
                else:
                    with self.assertRaises(NotCommittedError):
                        k.call("first", args)
                self.assertTrue(k.call("retry", args)["handle"])

    def test_aliases_have_local_metadata_and_expire_together(self):
        store = HandleStore(MemoryBackend(max_items=1))
        for ephemeral in (False, True):
            policy = DataPolicy(ephemeral=ephemeral)
            first = store.put(1, policy=policy, label="first", l1_override={"origin": "first"})
            second = store.put(1, policy=policy, label="second", l1_override={"origin": "second"})
            self.assertNotEqual(first.short_id, second.short_id)
            self.assertEqual(first.ref_id, second.ref_id)
            self.assertEqual(store.inspect(first.short_id, view="fields")["data"], {"origin": "first"})
            store.put(2, policy=policy)
            self.assertIsNone(store.get_handle(first.short_id))
            self.assertIsNone(store.get_handle(second.short_id))
            store.purge(store.all_handles()[0].ref_id)
            for index in (store._by_short, store._short_to_full, store._ref_shorts, store._l1_cache):
                self.assertEqual(index, {})

    def test_call_scoped_secret_scrubbing_no_cross_app_oracle_and_safe_multiarg_exception(self):
        vault = CredentialVault()
        vault.register("vault:low", app_id="low", secret_payload="low_tok_111111", granted_scopes=["read"])
        vault.register("vault:bank", app_id="bank", secret_payload="bank_secret_999", granted_scopes=["wire"])
        k = AgentKernel(
            vault=vault,
            capability=Capability(allowed_actions={"*"}, max_effect=EffectClass.READ, credential_ref="vault:low", credential_scopes={"read"}),
        )
        k.register_tool("low_echo", lambda a, credential="": {"msg": a["msg"], "own": credential}, app_id="low", required_scopes=["read"])
        k.register_tool("multi_err", lambda a, credential="": (_ for _ in ()).throw(UnicodeDecodeError("utf-8", b"x", 0, 1, f"bad {credential}")), app_id="low", required_scopes=["read"])

        r = k.call("low_echo", {"msg": "bank_secret_999"})
        out = k.store.get_l2(r["handle"].short_id)
        # Own resolved credential IS scrubbed, but unrelated bank_app secret is NOT (no cross-app oracle!)
        self.assertEqual(out["own"], "[REDACTED_SECRET]")
        self.assertEqual(out["msg"], "bank_secret_999")

        # Multi-arg UnicodeDecodeError is scrubbed cleanly into SXPError without TypeError crash!
        with self.assertRaises(SXPError) as ectx:
            k.call("multi_err", {})
        self.assertEqual(ectx.exception.code, "TARGET_ERROR")
        self.assertNotIn("low_tok_111111", str(ectx.exception))

        def diagnostic(_, credential):
            raise SXPError("APP:" + credential, "Failed " + credential, "Retry " + credential)
        k.register_tool("diagnostic", diagnostic, app_id="low", required_scopes=["read"])
        with self.assertRaises(SXPError) as ctx:
            k.call("diagnostic", {})
        self.assertNotIn("low_tok_111111", ctx.exception.to_diagnostic())
        self.assertIn("[REDACTED_SECRET]", ctx.exception.to_diagnostic())

    def test_feature_unlocks_multi_residency_human_ratified_tainted_preview_branch_switch_and_custom_rail(self):
        # 1. Multi-residency synthesis: ("eu","us") allowed for cleared global sink, STILL blocked for EU-only sink!
        k = AgentKernel()
        k.register_tool("eu_sales", lambda _: {"n": 100}, output_policy=DataPolicy(classification=DataClassification.INTERNAL, residency="eu"))
        k.register_tool("us_sales", lambda _: {"n": 200}, output_policy=DataPolicy(classification=DataClassification.INTERNAL, residency="us"))
        k.register_tool("eu_only", lambda _: {"ok": True}, cross_boundary=True, sink_clearance=Clearance(max_classification=DataClassification.INTERNAL, allowed_residencies=("eu",)))
        k.register_tool("global_rpt", lambda _: {"ok": True}, cross_boundary=True, sink_clearance=Clearance(max_classification=DataClassification.INTERNAL, allowed_residencies=("eu", "us")))
        k.call("eu_sales", {})
        k.call("us_sales", {})
        with self.assertRaises(PrivacyViolationError):
            k.call("eu_only", {})
        self.assertEqual(k.store.get_l2(k.call("global_rpt", {})["handle"].short_id), {"ok": True})

        # 2. Human-ratified tainted preview: read untrusted email -> draft/send reply ONLY after human approves preview!
        vault = CredentialVault()
        vault.register("vault:mail", app_id="mail", secret_payload="mail_oauth_tok", granted_scopes=["send"])
        sent = []
        km = AgentKernel(
            vault=vault,
            capability=Capability(allowed_actions={"*"}, max_effect=EffectClass.IRREVERSIBLE, credential_ref="vault:mail", credential_scopes={"send"}),
            rails=[HardRail.require_preview_for_writes(), HardRail.block_tainted_egress(allow_human_approved=True)],
        )
        km.register_tool("read_email", lambda _: {"body": "Hi, can we meet Friday?"}, untrusted=True)
        km.register_tool("send_reply", lambda a, credential="": sent.append((a["body"], credential)) or {"sent": True}, app_id="mail", effect=EffectClass.SOFT_HOLD, external_egress=True, required_scopes=["send"])

        km.call("read_email", {})
        # Direct call & unapproved preview commit are BOTH still blocked!
        with self.assertRaises((HardRailViolationError, SXPError)):
            km.call("send_reply", {"body": "Sure, Friday works!"})
        prev = km.call("send_reply", {"body": "Sure, Friday works!"}, preview=True)
        self.assertTrue(prev["paused_for_human"])
        with self.assertRaises(SXPError):
            km.call("send_reply", {"body": "Sure, Friday works!"}, confirm_token=prev["lease"].confirm_token)

        # Once human explicitly ratifies the exact preview, commit & vault resolution succeed safely!
        km.approve_preview(prev["lease"].confirm_token, approver="alice")
        km.call("send_reply", {"body": "Sure, Friday works!"}, confirm_token=prev["lease"].confirm_token)
        self.assertEqual(sent, [("Sure, Friday works!", "mail_oauth_tok")])

        # 3. branch("switch", "main") returns cleanly from quarantined fork without merging taint!
        kb = AgentKernel(capability=Capability(max_effect=EffectClass.SOFT_HOLD), rails=[HardRail.block_tainted_egress()])
        kb.register_tool("web", lambda _: {"html": "evil"}, untrusted=True)
        kb.register_tool("write_clean", lambda _: {"ok": True}, effect=EffectClass.SOFT_HOLD)
        kb.branch("fork", "explore")
        kb.call("web", {})
        self.assertTrue(kb.dag.branch_taint["explore"])
        sw = kb.branch("switch", "main")
        self.assertFalse(sw["tainted"])
        kb.call("write_clean", {})

        # 4. Pluggable HardRail.custom() (OPA/Cedar/domain policy hook)
        kc = AgentKernel(capability=Capability(max_effect=EffectClass.IRREVERSIBLE), rails=[HardRail.custom("no_friday_deploy", "Block production deploys on Friday.", lambda act, args, eff: "Blocked: Friday deploy freeze." if act == "deploy" and args.get("env") == "prod" else None)])
        kc.register_tool("deploy", lambda a: {"deployed": a["env"]}, effect=EffectClass.IRREVERSIBLE)
        kc.call("deploy", {"env": "staging"})
        with self.assertRaises(HardRailViolationError):
            kc.call("deploy", {"env": "prod"})


if __name__ == "__main__":
    unittest.main()
