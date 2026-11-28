"""The repository rules in AGENTS.md, enforced by CI instead of by convention."""
import json
import pathlib
import re
import unittest

import sxp
from sxp import AgentKernel, Capability, EffectClass

ROOT = pathlib.Path(__file__).resolve().parents[2]
SKIPPED_DIRS = {".git", "node_modules", "dist", "build", "__pycache__", ".venv", "venv"}
TEXT_SUFFIXES = {".py", ".ts", ".mjs", ".md", ".json", ".txt", ".yml", ".yaml", ".cff", ".xml", ".toml", ".html"}
# "P" in SXP already stands for "Protocol", so the name is never followed by that word.
REDUNDANT_NAME = re.compile(r"sxp[\s_\-]+protocol", re.IGNORECASE)


def _text_files():
    for path in ROOT.rglob("*"):
        parts = set(path.relative_to(ROOT).parts)
        if path.is_file() and path.suffix in TEXT_SUFFIXES and not parts & SKIPPED_DIRS and not any(p.endswith(".egg-info") for p in parts):
            yield path


class RepoInvariantTests(unittest.TestCase):
    def test_both_sdks_have_zero_runtime_dependencies(self):
        pyproject = (ROOT / "python" / "pyproject.toml").read_text(encoding="utf-8")
        self.assertRegex(pyproject, re.compile(r"^dependencies\s*=\s*\[\s*\]", re.MULTILINE))
        package = json.loads((ROOT / "typescript" / "package.json").read_text(encoding="utf-8"))
        self.assertEqual(package.get("dependencies"), {})

    def test_the_root_namespace_stays_at_28_exports(self):
        self.assertEqual(len(sxp.__all__), 28, "Add new symbols to a submodule, not the root namespace.")
        self.assertEqual(len(set(sxp.__all__)), 28)
        self.assertEqual([name for name in sxp.__all__ if not hasattr(sxp, name)], [])

    def test_docs_state_the_real_export_count_and_the_llms_copies_match(self):
        count = len(sxp.__all__)
        llms = (ROOT / "llms.txt").read_text(encoding="utf-8")
        self.assertEqual((ROOT / "docs" / "llms.txt").read_text(encoding="utf-8"), llms)
        self.assertIn(f"{count} root exports", llms)
        self.assertIn(f"the {count} Python `sxp.__all__` exports", (ROOT / "spec" / "SPEC.md").read_text(encoding="utf-8"))

    def test_the_name_is_never_followed_by_the_word_protocol(self):
        offenders = []
        for path in _text_files():
            text = path.read_text(encoding="utf-8", errors="ignore")
            offenders.extend(f"{path.relative_to(ROOT)}: {match.group(0)!r}" for match in REDUNDANT_NAME.finditer(text))
        self.assertEqual(offenders, [])

    def test_the_immutable_prefix_does_not_change_while_the_session_runs(self):
        for mode in ("standard", "compact", "flat"):
            with self.subTest(mode):
                kernel = AgentKernel(mode=mode, capability=Capability(max_effect=EffectClass.SOFT_HOLD))
                kernel.register_tool("notes.read", lambda args: {"echo": args}, description="Read a note.")
                before = kernel.project_immutable_prefix()
                kernel.call("notes.read", {"id": 1})
                kernel.call("notes.read", {"id": 2})
                kernel.project_turn()
                self.assertEqual(kernel.project_immutable_prefix(), before)


if __name__ == "__main__":
    unittest.main()
