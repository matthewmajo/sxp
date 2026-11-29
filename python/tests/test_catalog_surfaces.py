"""Every catalog surface applies one visibility rule, so none reveals what another hides.

The fixture mixes open and restricted targets, asks every surface in every mode as a caller cleared only for `internal`,
and searches each reply, refusals and error hints included, for markers that exist only on restricted items. Each "nothing
leaked" assertion has a positive control (an open item, or a caller who is cleared, does see its data), so a test cannot pass
by returning nothing. The stored catalog snapshot and its content-addressed id never change: filtering happens on read.
"""
import json
import unittest
from unittest import mock

from sxp import AgentKernel, AppConnector, Capability, DataClassification, DataPolicy, EffectClass
from sxp.bridges import A2ABridge
from sxp.bridges.mcp import handle_inbound_mcp_jsonrpc
from sxp.privacy import Clearance
from sxp.types import CoreEnvelope, PrivacyViolationError, SXPError

INTERNAL = DataPolicy(classification=DataClassification.INTERNAL)
CONFIDENTIAL = DataPolicy(classification=DataClassification.CONFIDENTIAL)
LOW = Clearance(max_classification=DataClassification.INTERNAL)
HIGH = Clearance(max_classification=DataClassification.CONFIDENTIAL)
MODES = ("standard", "compact", "flat", "unified")

# Text that exists only on restricted items. If any of it appears, a surface leaked.
RESTRICTED = ("secret_tool", "TOPSECRET_DESC", "secret_notes", "TOPSECRET_RES", "payroll_input", "direct_secret", "DIRECT_SECRET_DESC")


def _ok(args=None, credential=None):
    return {"ok": True}


def build(mode, *, clearance=LOW, substrate=None, secret_metadata=None):
    app = AppConnector("mixed", summary="Mixed policies", default_data_policy=INTERNAL)
    app.action("open_tool", _ok, description="open desc")
    app.action(
        "secret_tool", _ok, description="TOPSECRET_DESC payroll export", output_policy=CONFIDENTIAL, metadata_policy=secret_metadata,
        input_schema={"type": "object", "properties": {"payroll_input": {"type": "string"}}},
    )
    app.resource("app://mixed/open", lambda: {"n": 1}, description="open res")
    app.resource("app://mixed/secret_notes", lambda: {"n": 2}, description="TOPSECRET_RES", data_policy=CONFIDENTIAL)
    kernel = AgentKernel(mode=mode, capability=Capability(max_effect=EffectClass.READ, clearance=clearance), substrate_clearance=substrate)
    kernel.connect_app(app)
    kernel.register_tool("direct_secret", _ok, description="DIRECT_SECRET_DESC", output_policy=CONFIDENTIAL, metadata_policy=secret_metadata)
    kernel.register_tool("direct_open", _ok, description="direct open desc", output_policy=INTERNAL)
    return kernel


def text(thunk):
    """A surface's reply as text. A refusal's wording and hint are part of the surface, so they are searched too."""
    try:
        return json.dumps(thunk(), default=str)
    except SXPError as error:
        # `str(error)` is only the message. The recovery hint is what the model is shown next to it, so it is part of the surface.
        return f"{type(error).__name__}: {error.to_diagnostic()}"
    except Exception as error:  # noqa: BLE001 - any failure is a reply
        return f"{type(error).__name__}: {error}"


def mcp(kernel, method, params=None, *, clearance=LOW, facade=False):
    request = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
    return handle_inbound_mcp_jsonrpc(kernel, request, caller_clearance=clearance, progressive_facade=facade)


def surfaces(kernel, *, clearance=LOW):
    catalog = kernel._app_catalog_refs["mixed"]
    short, full = catalog.short_id, catalog.ref_id

    def wire(target):
        envelope = CoreEnvelope(None, kernel.capability.to_dict(), {}, EffectClass.READ, {"target": target, "args": {}, "preview": False})
        return kernel.handle_envelope(envelope, caller_clearance=clearance).payload

    return {
        "immutable prefix": lambda: kernel.project_immutable_prefix(),
        "flat export": lambda: kernel.export_active_tools(flat=True),
        "inspect catalog (l0)": lambda: kernel.inspect(short, "l0"),
        "inspect catalog (fields)": lambda: kernel.inspect(short, "fields"),
        "inspect catalog (raw)": lambda: kernel.inspect(short, "raw"),
        "inspect catalog (full id)": lambda: kernel.inspect(full, "raw"),
        "inspect catalog (host view)": lambda: kernel.inspect(short, "raw", for_model=False),
        "project_reference": lambda: kernel.project_reference(short),
        "meta-tool inspect": lambda: kernel.dispatch_tool_call("inspect", {"ref": short, "view": "raw"}),
        "meta-tool catalog search": lambda: kernel.dispatch_tool_call("inspect", {"ref": "catalog", "query": "secret payroll"}),
        "call unknown target": lambda: kernel.call("nope.nope", {}),
        "read unknown resource": lambda: kernel.read_resource("app://mixed/nope"),
        "inspect unknown uri": lambda: kernel.inspect("app://mixed/nope"),
        "wire unknown target": lambda: wire("nope.nope"),
        "mcp tools/list": lambda: mcp(kernel, "tools/list", clearance=clearance),
        "mcp tools/list (facade)": lambda: mcp(kernel, "tools/list", clearance=clearance, facade=True),
        "mcp resources/list": lambda: mcp(kernel, "resources/list", clearance=clearance),
        "mcp resources/read catalog": lambda: mcp(kernel, "resources/read", {"uri": f"sxp://ref/{short}"}, clearance=clearance),
        "mcp resources/read unknown": lambda: mcp(kernel, "resources/read", {"uri": "app://mixed/nope"}, clearance=clearance),
        "mcp sxp_inspect catalog": lambda: mcp(kernel, "tools/call", {"name": "sxp_inspect", "arguments": {"ref": short, "view": "fields"}}, clearance=clearance, facade=True),
        "a2a agent card": lambda: A2ABridge(kernel, caller_clearance=clearance).generate_agent_card(),
    }


class NoSurfaceLeaksTests(unittest.TestCase):
    def test_no_surface_reveals_a_restricted_target_action_or_resource_in_any_mode(self):
        for mode in MODES:
            kernel = build(mode)
            for name, thunk in surfaces(kernel).items():
                with self.subTest(mode=mode, surface=name):
                    body = text(thunk)
                    for marker in RESTRICTED:
                        self.assertNotIn(marker, body)

    def test_the_inbound_mcp_unknown_resource_error_no_longer_lists_resources(self):
        # The regression this pins: `read_resource` once answered "Available: [...]", naming every URI including restricted ones.
        for mode in MODES:
            with self.subTest(mode=mode):
                reply = json.dumps(mcp(build(mode), "resources/read", {"uri": "app://mixed/nope"}))
                self.assertIn("not found", reply)  # it is a real error, not an empty reply
                self.assertNotIn("app://mixed/secret_notes", reply)
                self.assertNotIn("app://mixed/open", reply)  # nothing is listed: not even what the caller may use

    def test_unknown_target_and_resource_hints_list_nothing_at_all(self):
        kernel = build("standard")
        with self.assertRaises(SXPError) as unknown_target:
            kernel.call("nope.nope", {})
        with self.assertRaises(SXPError) as unknown_resource:
            kernel.read_resource("app://mixed/nope")
        self.assertEqual((unknown_target.exception.code, unknown_resource.exception.code), ("UNKNOWN_TARGET", "UNKNOWN_RESOURCE"))
        for error in (unknown_target.exception, unknown_resource.exception):
            # `str(error)` is the message alone, so check the diagnostic: the recovery hint is where a list of names used to be.
            self.assertTrue(error.recovery_hint, "the error still tells the caller what to do next")
            shown = error.to_diagnostic()
            for name in ("direct_open", "mixed.open_tool", "app://mixed/open", "direct_secret", "secret_tool", "secret_notes"):
                self.assertNotIn(name, shown)

    def test_a_refused_catalog_is_a_privacy_violation_that_names_nothing_in_it(self):
        for mode in ("standard", "compact", "flat"):
            kernel = build(mode)
            with self.assertRaises(PrivacyViolationError) as refused:
                kernel.inspect(kernel._app_catalog_refs["mixed"].short_id, "fields")
            self.assertIn("above the caller's clearance", str(refused.exception), mode)


class PositiveControlTests(unittest.TestCase):
    """The same surfaces do show a caller what it may see, so the leak tests above cannot pass vacuously."""

    def test_open_targets_are_still_named_for_a_restricted_caller(self):
        prefix = build("standard").project_immutable_prefix()
        self.assertIn("direct_open", prefix)
        self.assertNotIn("direct_secret", prefix)
        # Flat mode names an app action by its flattened alias, so these checks use the part of the name that is the same either way.
        flat_prefix = build("flat").project_immutable_prefix()
        self.assertIn("direct_open", flat_prefix)
        self.assertIn("open_tool", flat_prefix)  # an open action of a mixed app is still an ordinary flat target
        self.assertNotIn("secret_tool", flat_prefix)
        exported = json.dumps(build("flat").export_active_tools(flat=True))
        self.assertIn("direct_open", exported)
        self.assertIn("open_tool", exported)
        self.assertNotIn("direct_secret", exported)
        self.assertNotIn("secret_tool", exported)

    def test_a_caller_cleared_for_everything_sees_everything_on_every_surface(self):
        for mode in ("standard", "compact", "flat"):
            kernel = build(mode, clearance=HIGH)
            with self.subTest(mode=mode):
                self.assertIn("direct_secret", kernel.project_immutable_prefix())
                raw = json.dumps(kernel.inspect(kernel._app_catalog_refs["mixed"].short_id, "raw"))
                for marker in ("secret_tool", "TOPSECRET_DESC", "secret_notes", "TOPSECRET_RES", "payroll_input"):
                    self.assertIn(marker, raw)
                self.assertIn("mixed.secret_tool", json.dumps(mcp(kernel, "tools/list", clearance=HIGH)))
                self.assertIn("secret_tool", json.dumps(mcp(kernel, "resources/read", {"uri": f"sxp://ref/{kernel._app_catalog_refs['mixed'].short_id}"}, clearance=HIGH)))
                skills = {skill["id"] for skill in A2ABridge(kernel, caller_clearance=HIGH).generate_agent_card()["skills"]}
                self.assertIn("mixed.secret_tool", skills)
                short = kernel._app_catalog_refs["mixed"].short_id
                self.assertIn(f"sxp://ref/{short}", json.dumps(mcp(kernel, "resources/list", clearance=HIGH)))  # offered to a caller who can read it

    def test_a_catalog_the_caller_cannot_read_is_not_offered_by_resources_list_either(self):
        for mode in ("standard", "compact", "flat"):
            kernel = build(mode)
            with self.subTest(mode=mode):
                self.assertNotIn(f"sxp://ref/{kernel._app_catalog_refs['mixed'].short_id}", json.dumps(mcp(kernel, "resources/list")))

    def test_one_restricted_app_does_not_hide_another_apps_catalog(self):
        kernel = build("standard")
        open_app = AppConnector("plain", summary="Plain app", default_data_policy=INTERNAL)
        open_app.action("lookup", _ok, description="PLAIN_LOOKUP_DESC")
        catalog = kernel.connect_app(open_app)
        self.assertIn("PLAIN_LOOKUP_DESC", json.dumps(kernel.inspect(catalog.short_id, "raw")))
        self.assertIn("app:plain", kernel.project_immutable_prefix())
        self.assertNotIn("app:mixed", kernel.project_immutable_prefix())  # the mixed app's line would advertise a catalog that is refused

    def test_filtering_happens_on_read_so_the_stored_catalog_and_its_id_never_change(self):
        low, high = build("standard"), build("standard", clearance=HIGH)
        self.assertEqual(low._app_catalog_refs["mixed"].ref_id, high._app_catalog_refs["mixed"].ref_id)  # content-addressed, clearance-free
        stored = json.dumps(low.store.get_l2(low._app_catalog_refs["mixed"].ref_id, clearance=HIGH), sort_keys=True)
        for marker in ("secret_tool", "TOPSECRET_DESC", "secret_notes", "payroll_input"):
            self.assertIn(marker, stored)  # the snapshot still holds everything; only reads are gated
        self.assertEqual(low.apps["mixed"].manifest_l2(), high.apps["mixed"].manifest_l2())


class OneRuleTests(unittest.TestCase):
    """`metadata_policy` and the model's narrower clearance are honoured by every listing, not only by unified discovery."""

    def listings(self, kernel, clearance):
        return {
            "immutable prefix": kernel.project_immutable_prefix(),
            "flat export": json.dumps(kernel.export_active_tools(flat=True)),
            "mcp tools/list": json.dumps(mcp(kernel, "tools/list", clearance=clearance)),
            "a2a agent card": json.dumps(A2ABridge(kernel, caller_clearance=clearance).generate_agent_card()),
        }

    def test_a_stricter_metadata_policy_hides_a_target_whose_output_the_caller_may_read(self):
        # The output is internal, but the tool's name and description are confidential: a name can be the secret.
        app = AppConnector("hr", summary="HR", default_data_policy=INTERNAL)
        app.action("fire_alice", _ok, description="FIRE_ALICE_DESC", output_policy=INTERNAL, metadata_policy=CONFIDENTIAL)
        app.action("list_staff", _ok, description="LIST_STAFF_DESC")
        for mode in ("standard", "flat"):
            kernel = AgentKernel(mode=mode, capability=Capability(max_effect=EffectClass.READ, clearance=LOW))
            catalog = kernel.connect_app(app)
            kernel.register_tool("fire_bob", _ok, description="FIRE_BOB_DESC", output_policy=INTERNAL, metadata_policy=CONFIDENTIAL)
            for surface, body in self.listings(kernel, LOW).items():
                with self.subTest(mode=mode, surface=surface):
                    for marker in ("fire_alice", "FIRE_ALICE_DESC", "fire_bob", "FIRE_BOB_DESC"):
                        self.assertNotIn(marker, body)
            with self.assertRaises(PrivacyViolationError):
                kernel.inspect(catalog.short_id, "raw")  # one confidential name hides the whole catalog, as for any restricted action

    def test_a_narrower_model_clearance_hides_what_the_branch_may_read_but_the_model_may_not(self):
        # The branch is cleared for confidential data, the model behind it only for internal.
        for mode in ("standard", "flat"):
            hidden = build(mode, clearance=HIGH, substrate=LOW)
            visible = build(mode, clearance=HIGH, substrate=LOW, secret_metadata=INTERNAL)
            with self.subTest(mode=mode):
                self.assertNotIn("direct_secret", hidden.project_immutable_prefix())
                self.assertNotIn("direct_secret", json.dumps(hidden.export_active_tools(flat=True)))
                self.assertIn("direct_secret", visible.project_immutable_prefix())  # its metadata is declared safe for the model
                self.assertIn("direct_secret", json.dumps(visible.export_active_tools(flat=True)))
                with self.assertRaises(PrivacyViolationError):
                    hidden.inspect(hidden._app_catalog_refs["mixed"].short_id, "raw")

    def test_one_restricted_resource_alone_hides_the_catalog(self):
        # Every action is open, so only the resource clause of the rule can hide this catalog.
        app = AppConnector("files", summary="Files", default_data_policy=INTERNAL)
        app.action("list_files", _ok, description="LIST_FILES_DESC")
        app.resource("app://files/payroll_dump", lambda: {"n": 3}, description="PAYROLL_DUMP_DESC", data_policy=CONFIDENTIAL)
        for mode in ("standard", "compact", "flat"):
            low = AgentKernel(mode=mode, capability=Capability(max_effect=EffectClass.READ, clearance=LOW))
            catalog = low.connect_app(app)
            high = AgentKernel(mode=mode, capability=Capability(max_effect=EffectClass.READ, clearance=HIGH))
            cleared = high.connect_app(app)
            with self.subTest(mode=mode):
                self.assertFalse(low.catalog_visible_to("files", LOW))
                with self.assertRaises(PrivacyViolationError):
                    low.inspect(catalog.short_id, "raw")
                for body in (low.project_immutable_prefix(), json.dumps(low.export_active_tools(flat=True)), json.dumps(mcp(low, "resources/list"))):
                    self.assertNotIn("payroll_dump", body)
                    self.assertNotIn("PAYROLL_DUMP_DESC", body)
                self.assertIn("list_files", low.project_immutable_prefix() + json.dumps(mcp(low, "tools/list")))  # the open action is still offered
                self.assertTrue(high.catalog_visible_to("files", HIGH))
                self.assertIn("payroll_dump", json.dumps(high.inspect(cleared.short_id, "raw")))

    def test_the_apps_default_policy_alone_hides_the_catalog(self):
        # The action and the resource each carry an explicit internal policy, so only the app's own default policy can hide this one.
        app = AppConnector("vault", summary="Vault", default_data_policy=CONFIDENTIAL)
        app.action("peek", _ok, description="PEEK_DESC", output_policy=INTERNAL)
        app.resource("app://vault/open", lambda: {"n": 4}, description="OPEN_RES", data_policy=INTERNAL)
        low = AgentKernel(capability=Capability(max_effect=EffectClass.READ, clearance=LOW))
        catalog = low.connect_app(app)
        self.assertFalse(low.catalog_visible_to("vault", LOW))
        with self.assertRaises(PrivacyViolationError):
            low.inspect(catalog.short_id, "raw")
        high = AgentKernel(capability=Capability(max_effect=EffectClass.READ, clearance=HIGH))
        cleared = high.connect_app(app)
        self.assertTrue(high.catalog_visible_to("vault", HIGH))
        self.assertIn("PEEK_DESC", json.dumps(high.inspect(cleared.short_id, "raw")))

    def test_a_unified_call_is_refused_for_a_target_the_model_may_not_learn(self):
        # Unified mode has no listing to hide a name from, so the call itself must refuse what the model behind its substrate may not know.
        hidden = build("unified", clearance=HIGH, substrate=LOW)
        with self.assertRaises(SXPError) as refused:
            hidden.dispatch_tool_call("direct_secret", {})
        self.assertEqual(refused.exception.code, "UNKNOWN_TARGET")
        self.assertTrue(hidden.dispatch_tool_call("direct_open", {})["handle"])  # an open target still works, so the refusal is specific
        visible = build("unified", clearance=HIGH, substrate=LOW, secret_metadata=INTERNAL)
        self.assertTrue(visible.dispatch_tool_call("direct_secret", {})["handle"])  # its metadata is declared safe for the model
        self.assertTrue(build("unified", clearance=HIGH).dispatch_tool_call("direct_secret", {})["handle"])  # and a substrate as cleared as the branch is told everything

    def test_the_rule_is_one_function_and_the_bridges_use_it(self):
        kernel = build("standard")
        spec = kernel.targets["direct_secret"]
        self.assertFalse(kernel.metadata_visible_to(spec, LOW))
        self.assertTrue(kernel.metadata_visible_to(spec, HIGH))
        self.assertFalse(kernel.metadata_visible_to(spec, HIGH, LOW))  # the reader is narrower than the caller
        self.assertFalse(kernel.catalog_visible_to("mixed", LOW))
        self.assertTrue(kernel.catalog_visible_to("mixed", HIGH))
        self.assertTrue(kernel.catalog_visible_to("not-an-app", LOW))
        with mock.patch.object(AgentKernel, "metadata_visible_to", return_value=False) as rule:
            self.assertEqual(mcp(kernel, "tools/list")["result"]["tools"], [])  # inbound MCP asks the kernel, not its own copy
            self.assertEqual(A2ABridge(kernel, caller_clearance=LOW).generate_agent_card()["skills"], [])
            self.assertGreaterEqual(rule.call_count, 2)


class PrefixCacheTests(unittest.TestCase):
    def test_the_prefix_follows_the_active_branch_in_every_mode(self):
        # The prefix names only what the active branch's clearance may learn, so a cached prefix must not outlive a branch switch.
        for mode in ("standard", "compact"):
            kernel = build(mode, clearance=HIGH)
            kernel.branch("fork", "narrow")
            kernel._branch_capabilities["narrow"] = Capability(max_effect=EffectClass.READ, clearance=LOW)
            kernel.branch("switch", "main")
            with self.subTest(mode=mode):
                self.assertIn("direct_secret", kernel.project_immutable_prefix())
                kernel.branch("switch", "narrow")
                self.assertNotIn("direct_secret", kernel.project_immutable_prefix())
                kernel.branch("switch", "main")
                self.assertIn("direct_secret", kernel.project_immutable_prefix())

    def test_with_nothing_restricted_the_prefix_is_byte_identical_to_the_unfiltered_one(self):
        # Ordinary kernels must see no change, so prefix caches and token counts are unaffected.
        def open_kernel(mode):
            app = AppConnector("docs", summary="Docs", default_data_policy=INTERNAL)
            app.action("search", _ok, description="Search docs")
            kernel = AgentKernel(mode=mode)
            kernel.connect_app(app)
            kernel.register_tool("ping", _ok, description="Ping", output_policy=INTERNAL)
            return kernel

        for mode in ("standard", "compact", "flat"):
            with self.subTest(mode=mode):
                actual = open_kernel(mode).project_immutable_prefix()
                with mock.patch.object(AgentKernel, "metadata_visible_to", return_value=True), mock.patch.object(AgentKernel, "catalog_visible_to", return_value=True):
                    unfiltered = open_kernel(mode).project_immutable_prefix()
                self.assertEqual(actual, unfiltered)
                self.assertIn("ping", actual)


if __name__ == "__main__":
    unittest.main()
