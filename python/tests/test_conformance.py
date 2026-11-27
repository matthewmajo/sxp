import json, pathlib, unittest
from sxp import (
    Budget,
    BudgetExhaustedError,
    Capability,
    CapabilityEscalationError,
    Clearance,
    CoreEnvelope,
    DataClassification,
    DataPolicy,
    EffectClass,
    FieldRule,
    HandleStore,
    PrivacyViolationError,
    Reducer,
    SXPError,
    TaintLevel,
)
from sxp.bridges.mcp import map_mcp_annotations_to_effect
from sxp.budget import BudgetAccount
from sxp.canonical import canonical_bytes, canonical_json, content_hash
from sxp.realtime import negotiate_0rtt_profile
from sxp.security import HardRail, evaluate_hard_rails
from sxp.transport import decode_ndjson_frame, encode_ndjson_frame, sign_envelope

VECTORS_PATH = pathlib.Path(__file__).resolve().parents[2] / "conformance" / "vectors.json"


class TestConformanceVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))

    def test_canonical_hashing(self):
        for case in self.vectors["canonical_hashing"]:
            with self.subTest(case["name"]):
                self.assertEqual(canonical_json(case["input"]), case["expected_canonical"])
                self.assertEqual(content_hash(case["input"]), case["expected_hash"])

    def test_wire_hmac_and_policy_addressing(self):
        case = self.vectors["wire_hmac"]
        envelope = CoreEnvelope.from_dict(case["envelope"])
        secret = case["secret"].encode()
        self.assertEqual(sign_envelope(envelope, secret), case["signature"])
        frame = encode_ndjson_frame(envelope, signing_secret=secret)
        self.assertEqual(decode_ndjson_frame(frame, signing_secret=secret).id, case["envelope"]["id"])
        case = self.vectors["ref_policy_addressing"]
        v2 = self.vectors["ref_policy_addressing_v2"]
        store = HandleStore(pii_identity_key=bytes.fromhex(v2["key_hex"]))
        ref = store.put(case["payload"], policy=DataPolicy.from_dict(case["policy"]), taint=TaintLevel(case["taint"]))
        self.assertEqual(ref.ref_id, v2["expected_ref_id"])
        masked = {**case["payload"], "nested": [{"mail": "[PII_REDACTED]"}]}
        legacy = {"payload": masked, "policy": case["policy"], "taint": case["taint"], "expires_at_ms": None}
        store.backend.put_raw(case["expected_ref_id"], b"SXP-REF/1\n" + canonical_bytes(legacy))
        self.assertEqual(store.get_l2(case["expected_ref_id"]), masked)

    def test_capability_attenuation(self):
        for case in self.vectors["capability_attenuation"]:
            with self.subTest(case["name"]):
                p, c = case["parent"], case["child"]
                parent = Capability(
                    allowed_actions=set(p["allowed_actions"]),
                    allowed_scopes=set(p["allowed_scopes"]),
                    max_effect=EffectClass(p["max_effect"]),
                    taint=TaintLevel(p["taint"]),
                    expires_at_ms=p["expires_at_ms"],
                )
                if case["should_succeed"]:
                    child = parent.attenuate(
                        allowed_actions=c["allowed_actions"], allowed_scopes=c["allowed_scopes"],
                        max_effect=EffectClass(c["max_effect"]), taint=TaintLevel(c["taint"]), expires_at_ms=c["expires_at_ms"],
                    )
                    self.assertEqual(child.max_effect, EffectClass(c["max_effect"]))
                else:
                    with self.assertRaises(CapabilityEscalationError):
                        parent.attenuate(
                            allowed_actions=c["allowed_actions"], allowed_scopes=c["allowed_scopes"],
                            max_effect=EffectClass(c["max_effect"]), taint=TaintLevel(c["taint"]), expires_at_ms=c["expires_at_ms"],
                        )

    def test_budget_reserve(self):
        for case in self.vectors["budget_reserve"]:
            with self.subTest(case["name"]):
                acct = BudgetAccount(limit=Budget(**case["limit"]))
                if case["should_succeed"]:
                    acct.check_and_consume(tokens=case["consume_tokens"], teardown=case["teardown"])
                else:
                    with self.assertRaises(BudgetExhaustedError) as ctx:
                        acct.check_and_consume(tokens=case["consume_tokens"], teardown=case["teardown"])
                    self.assertEqual(ctx.exception.teardown_available, case["teardown_available"])

    def test_l0_anti_spoofing(self):
        store = HandleStore()
        for case in self.vectors["l0_anti_spoofing"]:
            with self.subTest(case["name"]):
                h = store.put(case["payload"], taint=TaintLevel(case["taint"]), sender_l0_hint=case["sender_l0_hint"])
                if case["expect_sender_hint_ignored"]:
                    self.assertNotEqual(h.l0_summary, case["sender_l0_hint"])
                self.assertGreaterEqual(len(h.unprojected_fields), case["expect_min_unprojected_fields"])
                self.assertTrue(any("unprojected field" in a for a in h.anomalies))

    def test_profile_negotiation(self):
        for case in self.vectors["profile_negotiation"]:
            with self.subTest(case["name"]):
                self.assertEqual(negotiate_0rtt_profile(case["local"], case["remote"]).active, case["expected_active"])

    def test_credential_binding_vectors(self):
        for case in self.vectors["credential_binding"]:
            with self.subTest(case["name"]):
                p, c = case["parent"], case["child"]
                parent = Capability(
                    allowed_actions=set(p["allowed_actions"]),
                    allowed_scopes=set(p["allowed_scopes"]),
                    max_effect=EffectClass(p["max_effect"]),
                    taint=TaintLevel(p["taint"]),
                    expires_at_ms=p["expires_at_ms"],
                    credential_ref=p.get("credential_ref"),
                    credential_scopes=set(p.get("credential_scopes", [])),
                )
                if case["should_succeed"]:
                    child = parent.attenuate(
                        allowed_actions=c["allowed_actions"],
                        allowed_scopes=c["allowed_scopes"],
                        max_effect=EffectClass(c["max_effect"]),
                        taint=TaintLevel(c["taint"]),
                        expires_at_ms=c["expires_at_ms"],
                        credential_ref=c.get("credential_ref"),
                        credential_scopes=c.get("credential_scopes"),
                    )
                    self.assertEqual(child.credential_ref, case["expected_credential_ref"])
                else:
                    with self.assertRaises(CapabilityEscalationError):
                        parent.attenuate(
                            allowed_actions=c["allowed_actions"],
                            allowed_scopes=c["allowed_scopes"],
                            max_effect=EffectClass(c["max_effect"]),
                            taint=TaintLevel(c["taint"]),
                            expires_at_ms=c["expires_at_ms"],
                            credential_ref=c.get("credential_ref"),
                            credential_scopes=c.get("credential_scopes"),
                        )

    def test_privacy_clearance_vectors(self):
        for case in self.vectors["privacy_clearance"]:
            with self.subTest(case["name"]):
                p = Clearance.from_dict(case["parent"])
                c = case["child"]
                if case["should_succeed"]:
                    out = p.attenuate(
                        max_classification=DataClassification(c["max_classification"]),
                        allowed_residencies=c["allowed_residencies"],
                        allowed_purposes=c["allowed_purposes"],
                    )
                    self.assertEqual(out.max_classification, DataClassification(c["max_classification"]))
                else:
                    with self.assertRaises(PrivacyViolationError):
                        p.attenuate(
                            max_classification=DataClassification(c["max_classification"]),
                            allowed_residencies=c["allowed_residencies"],
                            allowed_purposes=c["allowed_purposes"],
                        )

    def test_extractive_span_grounding_vectors(self):
        for case in self.vectors["extractive_span_grounding"]:
            with self.subTest(case["name"]):
                schema = {k: FieldRule(**v) for k, v in case["schema"].items()}
                reducer = Reducer(schema)
                if case["should_succeed"]:
                    data, spans = reducer.extract_spans(case["source_text"], lambda _: case["spans"])
                    self.assertEqual(data, case["expected"])
                    self.assertEqual(len(spans), len(schema))
                else:
                    with self.assertRaises(SXPError):
                        reducer.extract_spans(case["source_text"], lambda _: case["spans"])

    def test_hardrail_anti_evasion_vectors(self):
        for case in self.vectors["hardrail_anti_evasion"]:
            with self.subTest(case["name"]):
                if case["kind"] == "deny_domains":
                    rail = HardRail.deny_domains(case["domains"])
                else:
                    rail = HardRail.max_spend(case["max"], case["field"])
                if case["should_block"]:
                    with self.assertRaises(SXPError):
                        evaluate_hard_rails([rail], action="op", args=case["args"], effect=EffectClass.READ, branch_tainted=False, is_preview=False, has_confirm_token=False)
                else:
                    evaluate_hard_rails([rail], action="op", args=case["args"], effect=EffectClass.READ, branch_tainted=False, is_preview=False, has_confirm_token=False)

    def test_mcp_annotation_mapping_vectors(self):
        for case in self.vectors["mcp_annotation_mapping"]:
            with self.subTest(case["name"]):
                eff = map_mcp_annotations_to_effect(case["annotations"], default_mutating=case["default_mutating"])
                self.assertEqual(eff.value, case["expected_effect"])


if __name__ == "__main__":
    unittest.main()
