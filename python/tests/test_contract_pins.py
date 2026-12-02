import json
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

from sxp import AgentKernel
from sxp.bridges.pins import contract_hashes
from sxp.types import SXPError

VECTORS = Path(__file__).resolve().parents[2] / "conformance/vectors.json"


class ContractPinTests(unittest.TestCase):
    def test_facade_and_drift(self):
        for case in json.loads(VECTORS.read_text())["tool_contracts"]:
            self.assertEqual(contract_hashes(case["tool"]), case["expected"])
            tool = deepcopy(case["tool"])
            calls = []
            def rpc(req):
                if req["method"] == "tools/list":
                    return {"result": {"tools": [tool]}}
                self.assertEqual(req["method"], "tools/call")
                calls.append(req)
                return {"result": {"content": []}}
            with tempfile.TemporaryDirectory() as tmp:
                config = Path(tmp) / "mcp.json"
                config.write_text('{"mcpServers":{"app":{"command":"fixture"}}}')
                pins = {"version": 1, "skills": {}, "servers": {"app": {"lookup": {**case["expected"], "effect": "read"}}}}
                config.with_name("sxp.pins.json").write_text(json.dumps(pins))
                kernel = AgentKernel.from_mcp_config(config, rpc_factory=lambda *_: rpc)
                kernel.call("app.lookup", {"id": "abc"})
                for field, value, component in [("description", "changed", "description"), ("inputSchema", {}, "schema"),
                                                ("annotations", {"destructiveHint": True}, "annotations")]:
                    tool = {**case["tool"], field: value}
                    with self.assertRaises(SXPError) as ctx:
                        kernel.call("app.lookup", {})
                    self.assertEqual(ctx.exception.code, "PIN_MISMATCH")
                    self.assertIn(component, str(ctx.exception))
                self.assertEqual(len(calls), 1)

    def test_approval(self):
        from sxp import Capability, EffectClass
        for approve in (False, True):
            effects = []
            kernel = AgentKernel(capability=Capability(max_effect=EffectClass.IRREVERSIBLE), on_approval=lambda _: approve)
            kernel.register_tool("send", lambda args: effects.append(args), effect=EffectClass.IRREVERSIBLE)
            if approve:
                kernel.call("send", {})
            else:
                with self.assertRaisesRegex(SXPError, "declined"):
                    kernel.call("send", {})
            self.assertEqual(len(effects), int(approve))
