from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from sxp import AgentKernel, Capability, EffectClass, MemoryBackend
from sxp.canonical import content_hash
from sxp.harness import classify_shell, confined_path, load_skill
from sxp.types import SXPError

VECTORS = json.loads(
    (Path(__file__).parents[2] / "conformance/vectors.json").read_text()
)


class HarnessTests(unittest.TestCase):
    def test_parallel_and_branch(self):
        k = AgentKernel(
            capability=Capability(max_effect=EffectClass.IRREVERSIBLE),
            backend=MemoryBackend(max_items=3),
        )
        k.register_tool("read", lambda a: a, effect=EffectClass.READ)
        k.register_tool("pay", lambda a: a, effect=EffectClass.IRREVERSIBLE)
        pinned = k.call("read", {})["handle"]
        k.pin_ref(pinned.short_id)
        children = [k.fork(grant_caveat={"max_spend_usd": 3}) for _ in range(5)]

        def run(child):
            try:
                child.call("read", {"amount": 1})
                return True
            except SXPError as exc:
                self.assertEqual(exc.code, "HARD_RAIL:mission_grant")
                return False

        with ThreadPoolExecutor(5) as pool:
            self.assertEqual(sum(pool.map(run, children)), 3)
        k = k.fork(grant_caveat={"max_spend_usd": 5})
        pin = k.call("read", {})["handle"]
        k.pin_ref(pin.short_id)
        self.assertEqual(k.compaction_manifest(), k.compaction_manifest())
        checkpoint = k.snapshot()
        lease = k.call("pay", {"amount": 2}, preview=True)["lease"]
        k.approve_preview(lease.confirm_token)
        k.call("pay", {"amount": 2}, confirm_token=lease.confirm_token)
        branch = k.branch_from(checkpoint)
        self.assertEqual(branch.compaction_manifest()["remaining_usd"], 0)
        self.assertEqual(len(branch.compaction_manifest()["refs"]), 1)
        with self.assertRaises(SXPError):
            branch.call("pay", {"amount": 2}, confirm_token=lease.confirm_token)
        with self.assertRaises(SXPError):
            branch.call("read", {"amount": 1})

    def test_isolation_join_and_lru(self):
        k = AgentKernel(backend=MemoryBackend(max_items=3))
        k.register_tool("read", lambda a: a)
        k.register_tool("unsafe", lambda a: a, untrusted=True)
        pinned = k.call("read", {"x": 0})["handle"]
        k.pin_ref(pinned.short_id)
        for i in range(1, 12):
            k.call("read", {"x": i})
        self.assertIsNotNone(k.store.get_handle(pinned.ref_id))
        child = k.fork()
        result = child.call("unsafe", {"x": "secret"})["handle"]
        self.assertIsNone(k.store.get_handle(result.ref_id))
        self.assertNotEqual(k.compaction_manifest()["taint"], "untrusted_data")
        k.join(child, import_refs=[result.ref_id])
        self.assertEqual(k.compaction_manifest()["taint"], "untrusted_data")

    def test_workspace_and_vectors(self):
        for v in VECTORS["context_digests"]:
            self.assertEqual(content_hash(v["payload"]), "sha256:" + v["sha256"])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "out").symlink_to(root.parent, target_is_directory=True)
            for path in (
                "out/escape",
                "../escape",
                ".git/config",
                "src/id_rsa",
                "src/key.pem",
                "src/.env.local",
            ):
                with self.assertRaises(SXPError):
                    confined_path(root, path)
            for cmd in (
                "rg --pre helper abc",
                "git -c core.x=y status",
                "find . -exec cat data",
                "git diff --ext-diff",
            ):
                self.assertNotEqual(classify_shell(cmd, root), EffectClass.READ)
            self.assertEqual(classify_shell("cat 'src/a b'", root), EffectClass.READ)
            (root / "AGENTS.md").write_text(
                'rules\n```sxp-policy\n{"allowed_tools":["read"],"max_spend_usd":2}\n```\n'
            )
            bundle = root / "notes"
            bundle.mkdir()
            vector = VECTORS["skill_bundles"][0]
            for name, data in vector["contents"].items():
                (bundle / name).parent.mkdir(parents=True, exist_ok=True)
                (bundle / name).write_bytes(data.encode())
            skill = load_skill(bundle)
            self.assertEqual(
                (skill["files"], skill["bundle_sha256"]),
                (vector["files"], vector["bundle_sha256"]),
            )
            crypto = VECTORS["crypto_agility"]
            self.assertEqual(skill["hash_alg"], crypto["pin_hash_alg"])
            pin = {"hash_alg": skill["hash_alg"], "bundle_sha256": skill["bundle_sha256"]}
            pins = {"version": 1, "servers": {}, "skills": {"notes": pin}}
            location = root / "sxp.pins.json"
            location.write_text(json.dumps(pins))
            k = AgentKernel.from_workspace(root)
            k.register_tool("read", lambda a: a)
            k.register_tool("other", lambda a: a)
            for alg in crypto["reject_pin_hash_algs"]:
                if alg is None:
                    pin.pop("hash_alg")
                else:
                    pin["hash_alg"] = alg
                location.write_text(json.dumps(pins))
                with self.assertRaises(SXPError) as err:
                    k.activate_skill(bundle)
                self.assertEqual(err.exception.code, "SKILL_PIN_MISMATCH")
            pin["hash_alg"] = skill["hash_alg"]
            location.write_text(json.dumps(pins))
            with self.assertRaises(SXPError) as err:
                k.activate_skill(bundle, allowed_algs=[])
            self.assertEqual(err.exception.code, "SKILL_PIN_MISMATCH")
            child = k.activate_skill(bundle)
            child.call("read", {})
            with self.assertRaises(SXPError):
                child.call("other", {})
            (bundle / "injected").write_text("extra")
            with self.assertRaises(SXPError) as err:
                k.activate_skill(bundle)
            self.assertEqual(err.exception.code, "SKILL_PIN_MISMATCH")

    def test_hooks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sxp.policy.json").write_text(
                '{"max_spend_usd":1,"redact_fields":["secret"]}'
            )

            def hook(stage, payload, fmt="generic"):
                run = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "sxp",
                        "hook",
                        stage,
                        "--workspace",
                        tmp,
                        "--format",
                        fmt,
                    ],
                    input=json.dumps(payload),
                    text=True,
                    capture_output=True,
                )
                return run.returncode, json.loads(run.stdout)

            event = {
                "session_id": "x",
                "tool_name": "Read",
                "tool_input": {"file_path": "notes"},
                "quoted_cost_usd": 1,
            }
            self.assertEqual(hook("pre-tool", event)[1]["decision"], "allow")
            self.assertEqual(hook("pre-tool", event)[0], 2)
            post = hook(
                "post-tool", {**event, "tool_response": {"secret": "sensitive"}}
            )[1]
            self.assertNotIn("sensitive", str(post))
            self.assertTrue(post["tainted"])
            event.update(tool_name="Edit", quoted_cost_usd=0)
            self.assertEqual(
                hook("pre-tool", event, "claude-code")[1]["hookSpecificOutput"][
                    "permissionDecision"
                ],
                "deny",
            )
