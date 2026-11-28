"""`call` and `acall` share every stage except handler invocation; these cases pin that for failure paths."""
import asyncio
import json
import unittest
from unittest import mock

from sxp import AgentKernel, Capability, ElicitationNeeded, EffectClass, HardRail, HardRailViolationError
from sxp.types import NotCommittedError, OutcomeUncertainError, SXPError


def _run(kernel, mode, *args, **kwargs):
    if mode == "sync":
        return kernel.call(*args, **kwargs)
    return asyncio.run(kernel.acall(*args, **kwargs))


class CallParityTests(unittest.TestCase):
    modes = ("sync", "async")

    def test_a_proven_non_commit_refunds_cumulative_spend(self):
        for mode in self.modes:
            with self.subTest(mode):
                kernel = AgentKernel(capability=Capability(max_effect=EffectClass.IDEMPOTENT), rails=[HardRail.max_spend(100, "amount")])
                outcomes = iter([NotCommittedError("refused before executing"), {"ok": True}, {"ok": True}])

                def pay(args):
                    outcome = next(outcomes)
                    if isinstance(outcome, Exception):
                        raise outcome
                    return outcome

                kernel.register_tool("pay", pay, effect=EffectClass.IDEMPOTENT)
                with self.assertRaises(NotCommittedError):
                    _run(kernel, mode, "pay", {"amount": 80})
                _run(kernel, mode, "pay", {"amount": 80})  # fails with HARD_RAIL if the 80 was not refunded
                with self.assertRaises(HardRailViolationError):
                    _run(kernel, mode, "pay", {"amount": 80})
                self.assertEqual(kernel.uncertain_spend(), [])  # a proven non-commit leaves nothing held

    def test_an_unproven_failure_holds_spend_against_the_cap_until_the_host_reconciles(self):
        for mode in self.modes:
            with self.subTest(mode):
                kernel = AgentKernel(capability=Capability(max_effect=EffectClass.IDEMPOTENT), rails=[HardRail.max_spend(100, "amount")])
                outcomes = iter([TimeoutError("gateway timed out"), {"ok": True}, {"ok": True}])

                def pay(args):
                    outcome = next(outcomes)
                    if isinstance(outcome, Exception):
                        raise outcome
                    return outcome

                kernel.register_tool("pay", pay, effect=EffectClass.IDEMPOTENT)
                with self.assertRaises(OutcomeUncertainError) as caught:
                    _run(kernel, mode, "pay", {"amount": 80})  # a timeout does not prove the charge did not happen
                self.assertEqual(caught.exception.code, "OUTCOME_UNCERTAIN")
                receipt = caught.exception.receipt
                with self.assertRaises(HardRailViolationError):
                    _run(kernel, mode, "pay", {"amount": 80})  # the held 80 still counts, so a retry cannot double-spend
                (held,) = kernel.uncertain_spend()
                self.assertEqual((held["receipt"], held["held"]), (receipt, {"max_amount_100": 80}))
                kernel.reconcile_spend(receipt, committed=False)  # the host checked: it never happened
                _run(kernel, mode, "pay", {"amount": 80})
                with self.assertRaises(SXPError) as again:
                    kernel.reconcile_spend(receipt, committed=False)  # a receipt resolves once
                self.assertEqual(again.exception.code, "UNKNOWN_RECEIPT")
                self.assertEqual(kernel.uncertain_spend(), [])

    def test_a_confirmed_commit_keeps_the_held_spend_counted(self):
        for mode in self.modes:
            with self.subTest(mode):
                kernel = AgentKernel(capability=Capability(max_effect=EffectClass.IDEMPOTENT), rails=[HardRail.max_spend(100, "amount")])

                def pay(args):
                    raise ConnectionResetError("socket closed after sending")

                kernel.register_tool("pay", pay, effect=EffectClass.IDEMPOTENT)
                with self.assertRaises(OutcomeUncertainError) as caught:
                    _run(kernel, mode, "pay", {"amount": 80})
                kernel.reconcile_spend(caught.exception.receipt, committed=True)  # the host found the charge
                with self.assertRaises(HardRailViolationError):
                    _run(kernel, mode, "pay", {"amount": 80})  # it really was spent: the cap still counts it
                self.assertEqual(kernel.uncertain_spend(), [])

    def test_unreconciled_outcomes_are_bounded_so_forgotten_receipts_cannot_pile_up_forever(self):
        for mode in self.modes:
            with self.subTest(mode):
                kernel = AgentKernel(capability=Capability(max_effect=EffectClass.IDEMPOTENT), rails=[HardRail.max_spend(1000, "amount")])
                dispatched = []

                def pay(args):
                    dispatched.append(args)
                    raise TimeoutError("timed out")

                kernel.register_tool("pay", pay, effect=EffectClass.IDEMPOTENT)
                with mock.patch("sxp.kernel._MAX_UNCERTAIN", 2):
                    for _ in range(2):
                        with self.assertRaises(OutcomeUncertainError):
                            _run(kernel, mode, "pay", {"amount": 1})
                    with self.assertRaises(SXPError) as full:
                        _run(kernel, mode, "pay", {"amount": 1})
                    self.assertEqual(full.exception.code, "UNCERTAIN_CAPACITY")
                    self.assertEqual(len(dispatched), 2)  # refused before it was dispatched
                    kernel.reconcile_spend(kernel.uncertain_spend()[0]["receipt"], committed=False)
                    with self.assertRaises(OutcomeUncertainError):
                        _run(kernel, mode, "pay", {"amount": 1})  # room again once a receipt is resolved

    def test_a_held_failure_carries_nothing_from_the_tool_when_a_credential_was_in_play(self):
        secret = "s3cr3t-token-value"
        for mode in self.modes:
            with self.subTest(mode):
                kernel = AgentKernel(
                    capability=Capability(max_effect=EffectClass.IDEMPOTENT, credential_ref="cred", credential_scopes={"write"}),
                    rails=[HardRail.max_spend(100, "amount")],
                )
                kernel.vault.register("cred", app_id="svc", secret_payload=secret, granted_scopes=["write"])

                def leaky(args):
                    raise RuntimeError(f"upstream rejected {secret}")

                kernel.register_tool("pay", leaky, effect=EffectClass.IDEMPOTENT, app_id="svc", required_scopes=["write"])
                with self.assertRaises(OutcomeUncertainError) as caught:
                    _run(kernel, mode, "pay", {"amount": 80})
                error = caught.exception
                self.assertNotIn(secret, f"{error} {error.recovery_hint} {error!r}")
                self.assertIsNone(error.__cause__)  # the tool's own exception is not chained when a credential was in play
                self.assertTrue(error.__suppress_context__)
                self.assertNotIn(secret, json.dumps(kernel.export_audit_log()))
                self.assertNotIn(secret, json.dumps(kernel.uncertain_spend()))
                self.assertEqual(len(kernel.uncertain_spend()), 1)

    def test_a_failure_with_no_spend_at_stake_is_reported_as_it_always_was(self):
        for mode in self.modes:
            with self.subTest(mode):
                kernel = AgentKernel(capability=Capability(max_effect=EffectClass.READ), rails=[HardRail.max_spend(100, "amount")])

                def lookup(args):
                    raise RuntimeError("upstream down")

                kernel.register_tool("lookup", lookup)
                with self.assertRaises(RuntimeError):
                    _run(kernel, mode, "lookup", {})  # nothing was reserved, so nothing is held and nothing is renamed
                self.assertEqual(kernel.uncertain_spend(), [])

    def test_elicitation_pauses_and_refunds(self):
        for mode in self.modes:
            with self.subTest(mode):
                kernel = AgentKernel(capability=Capability(max_effect=EffectClass.IDEMPOTENT), rails=[HardRail.max_spend(100, "amount")])

                def needs_input(args):
                    raise ElicitationNeeded("Which account?")

                kernel.register_tool("pay", needs_input, effect=EffectClass.IDEMPOTENT)
                for _ in range(3):  # a leaked reservation would exhaust the 100 limit by the second pause
                    result = _run(kernel, mode, "pay", {"amount": 80})
                    self.assertTrue(result["paused_for_elicitation"])

    def test_credential_is_scrubbed_from_handler_errors(self):
        secret = "s3cr3t-token-value"
        for mode in self.modes:
            with self.subTest(mode):
                kernel = AgentKernel(capability=Capability(max_effect=EffectClass.READ, credential_ref="cred", credential_scopes={"read"}), rails=[])
                kernel.vault.register("cred", app_id="svc", secret_payload=secret, granted_scopes=["read"])

                def leaky(args):
                    raise RuntimeError(f"upstream rejected {secret}")

                kernel.register_tool("lookup", leaky, app_id="svc", required_scopes=["read"])
                with self.assertRaises(RuntimeError) as caught:
                    _run(kernel, mode, "lookup", {})
                self.assertNotIn(secret, str(caught.exception))
                self.assertIn("[REDACTED_SECRET]", str(caught.exception))

    def test_idempotent_replay_runs_the_handler_once(self):
        for mode in self.modes:
            with self.subTest(mode):
                kernel = AgentKernel(capability=Capability(max_effect=EffectClass.IDEMPOTENT), rails=[])
                calls = []
                kernel.register_tool("write", lambda args: calls.append(args) or {"n": len(calls)}, effect=EffectClass.IDEMPOTENT)
                first = _run(kernel, mode, "write", {"v": 1}, idempotency_key="k1")
                second = _run(kernel, mode, "write", {"v": 1}, idempotency_key="k1")
                self.assertEqual(len(calls), 1)
                self.assertTrue(second["idempotent_replay"])
                self.assertEqual(first["handle"].ref_id, second["handle"].ref_id)


if __name__ == "__main__":
    unittest.main()
