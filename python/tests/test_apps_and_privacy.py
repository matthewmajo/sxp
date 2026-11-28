import tempfile
import unittest
from sxp import (
    AgentKernel,
    AppConnector,
    Capability,
    CapabilityEscalationError,
    Clearance,
    CredentialVault,
    DataClassification,
    DataPolicy,
    EffectClass,
    ElicitationNeeded,
    FieldRule,
    FileBackend,
    HardRail,
    PrivacyViolationError,
    Reducer,
    SXPError,
    TaintLevel,
)


class TestAppsAndDataPrivacy(unittest.TestCase):
    def test_progressive_app_discovery_live_resources_approval_and_vault(self):
        vault = CredentialVault()
        vault.register("vault:gh", app_id="github", secret_payload="gho_SECRET_999", granted_scopes=["issues:write", "repo:read"])
        state = {"readme": "v1", "issues": []}
        received_secrets = []

        gh = AppConnector("github", summary="Issues & repo files", untrusted=False)

        @gh.tool(effect=EffectClass.IRREVERSIBLE, required_scopes=["issues:write"], requires_human_approval=True)
        def create_issue(title: str, repo: str = "", credential: str = ""):
            """Open a GitHub issue."""
            if not repo:
                raise ElicitationNeeded("Which repo?", kind="disambiguate", field_rules={"repo": FieldRule("enum", allowed=["sxp/core"])})
            received_secrets.append(credential)
            state["issues"].append({"repo": repo, "title": title})
            return state["issues"][-1]

        @gh.uri("app://github/README.md", required_scopes=["repo:read"])
        def read_readme():
            return {"content": state["readme"]}

        kernel = AgentKernel(
            vault=vault,
            capability=Capability(allowed_actions={"*"}, allowed_scopes={"*"}, max_effect=EffectClass.IRREVERSIBLE, credential_ref="vault:gh", credential_scopes={"issues:write", "repo:read"}),
            rails=[HardRail.require_preview_for_writes(), HardRail.require_human_approval_for_irreversible()],
        )
        cat = kernel.connect_app(gh)
        self.assertIn("[CONNECTED APPS — L0 CATALOG]", kernel.project_immutable_prefix())
        actions = kernel.inspect(cat.short_id, view="fields")["data"]["actions"]
        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]["required_args"], ["title"])
        self.assertNotIn("input_schema", actions[0])
        self.assertIn("target or rail requires confirmation", kernel.project_immutable_prefix())

        # Live resource subscription + O(descendants) invalidation
        r = kernel.read_resource("app://github/README.md", subscribe=True)
        kernel.dag.append(branch="main", kind="call", summary="dependent step")
        state["readme"] = "v2"
        gh.notify_resource_changed("app://github/README.md", {"content": "v2"})
        self.assertFalse(r["lease"].active)
        self.assertIn("invalidated 2 dependent causal node(s)", kernel.project_turn())

        # Human approval gate + mid-call elicitation + edge-only credential binding
        prev = kernel.call("github.create_issue", {"title": "Ship v0.5"}, preview=True)
        self.assertTrue(prev["paused_for_human"])
        with self.assertRaises(SXPError) as ctx:
            kernel.call("github.create_issue", {"title": "Ship v0.5"}, confirm_token=prev["lease"].confirm_token)
        self.assertEqual(ctx.exception.code, "HUMAN_APPROVAL_REQUIRED")

        kernel.approve_preview(prev["lease"].confirm_token)
        elicit = kernel.call("github.create_issue", {"title": "Ship v0.5"}, confirm_token=prev["lease"].confirm_token)
        self.assertTrue(elicit["paused_for_elicitation"])
        kernel.resolve_elicitation(elicit["elicitation"].elicit_id, {"repo": "sxp/core"})

        prev2 = kernel.call("github.create_issue", {"title": "Ship v0.5", "repo": "sxp/core"}, preview=True)
        kernel.approve_preview(prev2["lease"].confirm_token)
        committed = kernel.call("github.create_issue", {"title": "Ship v0.5", "repo": "sxp/core"}, confirm_token=prev2["lease"].confirm_token)
        self.assertEqual(received_secrets, ["gho_SECRET_999"])
        self.assertNotIn("gho_SECRET_999", str(committed["envelope"].to_dict()))

        # Tainted branch strips credentials structurally
        kernel.register_tool("web", lambda _: {"html": "evil"}, untrusted=True)
        kernel.call("web", {})
        with self.assertRaises(CapabilityEscalationError):
            kernel.read_resource("app://github/README.md")

    def test_bell_lapadula_substrate_gate_acl_ephemeral_and_purge(self):
        with tempfile.TemporaryDirectory() as tmp:
            fb = FileBackend(tmp)
            kernel = AgentKernel(
                capability=Capability(clearance=Clearance()),
                backend=fb,
                substrate="us-cloud-llm",
                substrate_clearance=Clearance(max_classification=DataClassification.INTERNAL, allowed_residencies=("us",)),
            )
            eu_policy = DataPolicy(classification=DataClassification.CONFIDENTIAL, residency="eu", allowed_purposes=("billing",), ephemeral=True, pii_fields=("email", "iban"))
            kernel.register_tool("read_eu", lambda _: {"id": "C-1", "email": "a@eu.test", "iban": "DE44", "bal": 2000}, output_policy=eu_policy)
            kernel.register_tool("us_sink", lambda _: {"ok": True}, cross_boundary=True, external_egress=True, sink_clearance=Clearance(max_classification=DataClassification.PUBLIC, allowed_residencies=("us",)))

            res = kernel.call("read_eu", {})
            # Ephemeral handle never touches disk!
            self.assertFalse(fb.has(res["handle"].ref_id))
            # Substrate clearance gate redacts projection & model inspect!
            turn = kernel.project_turn()
            self.assertIn("[REDACTED:", turn)
            self.assertNotIn("a@eu.test", turn)
            with self.assertRaises(PrivacyViolationError):
                kernel.inspect(res["handle"].short_id, view="raw", for_model=True)
            # Cross-border egress blocked!
            with self.assertRaises(PrivacyViolationError):
                kernel.call("us_sink", {})
            # Shared-store lower-clearance internal worker blocked by per-REF read ACL!
            pub_worker = kernel.spawn_internal_agent("pub", clearance=Clearance(max_classification=DataClassification.PUBLIC))
            with self.assertRaises(PrivacyViolationError):
                pub_worker.inspect(res["handle"].ref_id, view="raw")
            # Redact & predicate attestation safely declassify
            red = kernel.redact(res["handle"].short_id, reducer=Reducer(drop_fields=("iban",), mask_fields=("id",)))
            self.assertEqual(kernel.store.get_l2(red.short_id)["id"], "[REDACTED]")
            att = kernel.attest(res["handle"].short_id, predicate_name="bal_gt_1000", predicate_fn=lambda d: d["bal"] > 1000)
            self.assertTrue(kernel.store.get_l2(att.short_id)["satisfied"])
            self.assertTrue(kernel.store.purge(res["handle"].ref_id))


if __name__ == "__main__":
    unittest.main()
