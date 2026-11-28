"""`call` and `acall` share every stage except handler invocation; these cases pin that for failure paths."""
import asyncio
import unittest

from sxp import AgentKernel, Capability, ElicitationNeeded, EffectClass, HardRail, HardRailViolationError


def _run(kernel, mode, *args, **kwargs):
    if mode == "sync":
        return kernel.call(*args, **kwargs)
    return asyncio.run(kernel.acall(*args, **kwargs))


class CallParityTests(unittest.TestCase):
    modes = ("sync", "async")

    def test_handler_failure_refunds_cumulative_spend(self):
        for mode in self.modes:
            with self.subTest(mode):
                kernel = AgentKernel(capability=Capability(max_effect=EffectClass.IDEMPOTENT), rails=[HardRail.max_spend(100, "amount")])
                outcomes = iter([RuntimeError("upstream down"), {"ok": True}, {"ok": True}])

                def pay(args):
                    outcome = next(outcomes)
                    if isinstance(outcome, Exception):
                        raise outcome
                    return outcome

                kernel.register_tool("pay", pay, effect=EffectClass.IDEMPOTENT)
                with self.assertRaises(RuntimeError):
                    _run(kernel, mode, "pay", {"amount": 80})
                _run(kernel, mode, "pay", {"amount": 80})  # fails with HARD_RAIL if the 80 was not refunded
                with self.assertRaises(HardRailViolationError):
                    _run(kernel, mode, "pay", {"amount": 80})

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
