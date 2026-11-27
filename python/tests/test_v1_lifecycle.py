import asyncio
import unittest
from unittest.mock import patch

from sxp import AgentKernel, Budget, CoreEnvelope, DataClassification, DataPolicy, EffectClass, SXPError
from sxp.bridges.a2a import A2ABridge
from sxp.types import now_ms


class TestServiceLifecycle(unittest.TestCase):
    def test_idle_service_and_explicit_session_budget(self):
        for budget in (None, Budget(wall_ms=60_000)):
            kernel = AgentKernel(budget=budget)
            kernel.register_tool("ping", lambda args: args)
            kernel.budget.started_at_ms -= 120_000
            envelope = CoreEnvelope(None, kernel.capability.to_dict(), {}, EffectClass.READ, {"target": "ping"})
            if budget is None:
                self.assertTrue(kernel.handle_envelope(envelope).payload["ok"])
            else:
                with self.assertRaises(SXPError) as rejected:
                    kernel.handle_envelope(envelope)
                self.assertEqual(rejected.exception.code, "BUDGET_EXHAUSTED")
            self.assertFalse(kernel._request_budgets)

    def test_retry_lifetime_and_capacity(self):
        kernel = AgentKernel()
        ran = []
        kernel.register_tool("read", lambda args: ran.append(args) or args)
        start = now_ms()
        with patch("sxp.kernel._MAX_RETRY_KEYS", 1), patch("sxp.kernel.now_ms", return_value=start):
            first = kernel.call("read", {}, idempotency_key="one")
            with self.assertRaises(SXPError) as rejected:
                kernel.call("read", {}, idempotency_key="two")
            self.assertEqual(rejected.exception.code, "IDEMPOTENCY_CAPACITY")
            self.assertTrue(asyncio.run(kernel.acall("read", {}, idempotency_key="one"))["idempotent_replay"])
            kernel.store.purge(first["handle"].ref_id)
            with self.assertRaises(SXPError) as missing:
                kernel.call("read", {}, idempotency_key="one")
            self.assertEqual(missing.exception.code, "IDEMPOTENCY_RESULT_UNAVAILABLE")
            self.assertEqual(len(ran), 1)
        with patch("sxp.kernel.now_ms", return_value=start + 300_000):
            self.assertFalse(kernel.call("read", {}, idempotency_key="one").get("idempotent_replay"))
        self.assertEqual(len(ran), 2)

    def test_returned_handler_with_unavailable_result_is_not_repeated(self):
        kernel = AgentKernel()
        ran = []
        kernel.register_tool("read", lambda _: ran.append(True) or object())
        with self.assertRaises(TypeError):
            asyncio.run(kernel.acall("read", {}, idempotency_key="one"))
        with self.assertRaises(SXPError) as rejected:
            kernel.call("read", {}, idempotency_key="one")
        self.assertEqual(rejected.exception.code, "IDEMPOTENCY_RESULT_UNAVAILABLE")
        self.assertEqual(len(ran), 1)

    def test_expiring_a2a_tasks_and_erased_artifacts(self):
        kernel = AgentKernel()
        kernel.register_tool("echo", lambda args: args, output_policy=DataPolicy(classification=DataClassification.PUBLIC))
        bridge = A2ABridge(kernel, max_tasks=1, retention_ms=1000)
        def send(mid):
            return bridge.handle_jsonrpc({"id": 1, "method": "SendMessage", "params": {"message": {
                "messageId": mid, "role": "ROLE_USER", "parts": [{"text": "example"}],
            }}})
        start = now_ms()
        with patch("sxp.bridges.a2a.now_ms", return_value=start):
            task = send("one")["result"]["task"]
            self.assertEqual(send("two")["error"]["code"], -32000)
            kernel.store.purge(task["artifacts"][0]["metadata"]["sxp_ref_id"])
            self.assertEqual(send("one")["result"]["task"]["artifacts"], [])
        with patch("sxp.bridges.a2a.now_ms", return_value=start + 1000):
            self.assertEqual(bridge.handle_jsonrpc({"id": 1, "method": "GetTask", "params": {"id": task["id"]}})["error"]["code"], -32001)
            self.assertNotEqual(send("one")["result"]["task"]["id"], task["id"])

    def test_tool_level_approval_with_custom_rails(self):
        kernel = AgentKernel(rails=[])
        ran = []
        kernel.register_tool("review", lambda _: ran.append(True), requires_human_approval=True)
        with self.assertRaises(SXPError) as rejected:
            kernel.call("review", {})
        self.assertEqual(rejected.exception.code, "HUMAN_APPROVAL_REQUIRED")
        self.assertFalse(ran)
        token = kernel.call("review", {}, preview=True)["lease"].confirm_token
        kernel.approve_preview(token)
        kernel.call("review", {}, confirm_token=token)
        self.assertTrue(ran)
