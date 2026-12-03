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
        vectors = json.loads((Path(__file__).parents[2] / "conformance/vectors.json").read_text())
        crypto = vectors["crypto_agility"]
        key = bytes.fromhex(crypto["key_hex"])
        alg, kid = crypto["alg"], crypto["kid"]
        ring = {"default": key, kid: key}
        for v in vectors["mission_grants"]:
            audience = {"aud": v["identity"]["aud"], "mission_id": v["identity"]["mission_id"]}
            with self.assertRaises(SXPError):
                verify(v["chain"][-1], key, **audience)
            with self.assertRaises(SXPError):
                mint(bytes.fromhex(v["key_hex"]), **v["identity"])
            grant = mint(key, **v["identity"], alg=alg, kid=kid)
            for i, step in enumerate(v["chain"]):
                if i:
                    grant = attenuate(grant, step["caveats"][-1])
                self.assertEqual(grant, {**step, "alg": alg, "kid": kid, "sig": crypto["grant_chain"][i]})
            for c in v["checks"]:
                token = deepcopy(grant)
                try:
                    if "append" in c:
                        token = attenuate(token, c["append"])
                    if "extra" in c:
                        token["caveats"].append(c["extra"])
                    token["sig"] = crypto["unknown_caveat_sig"] if "extra" in c else c.get("sig", token["sig"])
                    b = verify(token, key_ring=ring, **audience, now=c.get("now", 1000))
                    b.authorize(c.get("tool", "app.read"), EffectClass.READ, "local-runtime", ["src/a.ts"])
                    ok = True
                except SXPError:
                    ok = False
                self.assertEqual(ok, c["accepted"], c["name"])

            for case in crypto["reject"]:
                with self.subTest(case=case["name"]):
                    token = {**grant, **case.get("fields", {})}
                    token.pop(case.get("omit"), None)
                    keys = {**ring, kid: key[:case.get("key_bytes", len(key))]}
                    with self.assertRaises(SXPError):
                        verify(token, key_ring=keys, allowed_algs=case.get("allowed_algs", [alg]), **audience, now=1000)

    def test_replicas(self):
        grant = attenuate(mint(b"g" * 32, grant_id="g", mission_id="m", aud="a"), {"max_spend_usd": 3})
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.db"
            SQLiteStateStore(path).close()
            def run(_):
                store = SQLiteStateStore(path)
                try:
                    k = AgentKernel(state_store=store, grant_verifier=lambda g: verify(g, b"g" * 32, aud="a", mission_id="m"))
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
