import unittest

from sxp import AgentKernel, Capability, EffectClass, SXPError
from sxp.bridges import wrap_http_endpoint, wrap_openapi_spec

_VERBS = ("get", "head", "put", "post", "patch", "delete")
SPEC = {"info": {"title": "Billing"}, "paths": {"/inv/{id}": {verb: {"operationId": f"{verb}_inv"} for verb in _VERBS}}}
EXPECTED = {
    "get": EffectClass.READ,
    "head": EffectClass.READ,
    "put": EffectClass.IDEMPOTENT,
    "post": EffectClass.UNVERIFIED_WRITE,
    "patch": EffectClass.UNVERIFIED_WRITE,
    "delete": EffectClass.IRREVERSIBLE,
}


class HttpBridgeEffectTests(unittest.TestCase):
    def test_openapi_operations_map_each_verb_to_an_effect_class(self):
        app = wrap_openapi_spec("billing", SPEC, lambda *_: {})
        self.assertEqual({name.removesuffix("_inv"): action.effect for name, action in app.actions.items()}, EXPECTED)

    def test_single_endpoints_use_the_same_mapping(self):
        for verb, effect in {**EXPECTED, "options": EffectClass.READ}.items():
            with self.subTest(verb):
                tool = wrap_http_endpoint("t", lambda _: {}, origin_url="https://api.test", method=verb)
                self.assertEqual(tool["effect"], effect)

    def test_a_write_capable_agent_cannot_reach_a_delete_endpoint_without_an_irreversible_grant(self):
        verbs_called = []

        def call_api(method, path, args):
            verbs_called.append(method)
            return {"ok": True}

        def kernel_with(max_effect):
            # No rails, so the only thing deciding these calls is the capability.
            kernel = AgentKernel(capability=Capability(max_effect=max_effect), rails=[])
            kernel.connect_app(wrap_openapi_spec("billing", SPEC, call_api))
            return kernel

        writer = kernel_with(EffectClass.UNVERIFIED_WRITE)
        writer.call("billing.post_inv", {"id": "7"})
        self.assertEqual(verbs_called, ["POST"])
        with self.assertRaises(SXPError) as refused:
            writer.call("billing.delete_inv", {"id": "7"})
        self.assertEqual(refused.exception.code, "CAPABILITY_ESCALATION")
        self.assertEqual(verbs_called, ["POST"])

        kernel_with(EffectClass.IRREVERSIBLE).call("billing.delete_inv", {"id": "7"})
        self.assertEqual(verbs_called, ["POST", "DELETE"])


if __name__ == "__main__":
    unittest.main()
