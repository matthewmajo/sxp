import json
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from sxp import AgentKernel, EffectClass, SQLiteStateStore
from sxp.grants import attenuate, mint, verify
from sxp.types import SXPError


class GrantTests(unittest.TestCase):
    def test_vectors(self):
        for v in json.loads((Path(__file__).parents[2] / "conformance/vectors.json").read_text())["mission_grants"]:
            key = bytes.fromhex(v["key_hex"])
            grant = mint(key, **v["identity"])
            for i, step in enumerate(v["chain"]):
                if i:
                    grant = attenuate(grant, step["caveats"][-1])
                self.assertEqual(grant, step)
            for c in v["checks"]:
                token = deepcopy(grant)
                try:
                    if "append" in c:
                        token = attenuate(token, c["append"])
                    if "extra" in c:
                        token["caveats"].append(c["extra"])
                    token["sig"] = c.get("sig", token["sig"])
                    b = verify(token, key, aud="provider", mission_id="mission-1", now=c.get("now", 1000))
                    b.authorize(c.get("tool", "app.read"), EffectClass.READ, "local-runtime", ["src/a.ts"])
                    ok = True
                except SXPError:
                    ok = False
                self.assertEqual(ok, c["accepted"], c["name"])

    def test_replicas(self):
        grant = attenuate(mint(b"test", grant_id="g", mission_id="m", aud="a"), {"max_spend_usd": 3})
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.db"
            SQLiteStateStore(path).close()
            def run(_):
                store = SQLiteStateStore(path)
                try:
                    k = AgentKernel(state_store=store, grant_verifier=lambda g: verify(g, b"test", aud="a", mission_id="m"))
                    k.register_tool("lookup", lambda _: "ok")
                    k.call("lookup", {"amount": 1}, grant=grant)
                    return True
                except SXPError as err:
                    self.assertEqual(err.code, "HARD_RAIL:mission_grant")
                    return False
                finally:
                    store.close()
            with ThreadPoolExecutor(5) as pool:
                self.assertEqual(sum(pool.map(run, range(5))), 3)
