import pathlib
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

from sxp import AgentKernel, EffectClass
from sxp.bridges.mcp import effect_to_mcp_annotations, handle_inbound_mcp_jsonrpc
from sxp.state import MemoryStateStore, SQLiteStateStore, verify_state_store_contract


class ContractTests(unittest.TestCase):
    def test_annotations(self):
        kernel = AgentKernel()
        for effect in EffectClass:
            kernel.register_tool(effect.value, lambda _: {}, effect=effect)
        for progressive in (True, False):
            tools = handle_inbound_mcp_jsonrpc(kernel, {"method": "tools/list", "id": 1}, progressive_facade=progressive)["result"]["tools"]
            self.assertTrue(tools)
            for tool in tools:
                hints = tool["annotations"]
                self.assertEqual(set(hints), {"readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"})
                self.assertTrue(all(type(v) is bool for v in hints.values()))
                if progressive:
                    self.assertEqual(hints, effect_to_mcp_annotations(EffectClass.READ if tool["name"] == "sxp_inspect" else EffectClass.UNVERIFIED_WRITE))

    def test_state_contract(self):
        verify_state_store_contract(MemoryStateStore(max_nonces=2), replay_capacity=2)
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "state.db"
            def reopen():
                return SQLiteStateStore(path, max_nonces=2)
            store = reopen()
            try:
                verify_state_store_contract(store, reopen=reopen, replay_capacity=2)
                script = ("from sxp.state import SQLiteStateStore; import sys; s=SQLiteStateStore(sys.argv[1]); "
                          "print(sum(s.reserve_grant_spend('shared', 1, 50)[0] for _ in range(20))); s.close()")
                with ThreadPoolExecutor(6) as pool:
                    counts = list(pool.map(lambda _: subprocess.check_output([sys.executable, "-c", script, str(path)]), range(6)))
                self.assertEqual(sum(map(int, counts)), 50)
                self.assertEqual(store.get("grant-spend:shared"), 50)
            finally:
                store.close()
