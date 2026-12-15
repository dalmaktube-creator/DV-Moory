"""Phase 1b discoverability: catalog/capabilities cannot drift."""
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "src/moory/server.py"


class Discoverability(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        (root / "config").mkdir()
        (root / "logs").mkdir()
        (root / "config/projects.json").write_text("{}")
        with patch.dict(os.environ, {"MOORY_ROOT": str(root)}):
            spec = importlib.util.spec_from_file_location("moory_disc_test", SOURCE)
            cls.m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(cls.m)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_catalog_core_matches_profile(self):
        core = self.m.moory_tool_catalog("core")["tools"]["core"]
        self.assertEqual(set(core), set(self.m.CORE_TOOLS))
        self.assertEqual(len(core), len(set(core)))

    def test_catalog_all_covers_registered_once(self):
        groups = self.m.moory_tool_catalog("all")["tools"]
        flat = [name for names in groups.values() for name in names]
        self.assertEqual(len(flat), len(set(flat)))
        self.assertEqual(set(flat), set(self.m.mcp._moory_registered_names))
        for name in ("find_symbol", "find_references", "repo_map", "review_diff",
                     "affected_tests", "affected_tests_shadow"):
            self.assertIn(name, flat)

    def test_capabilities_document_conventions(self):
        caps = self.m.moory_capabilities()
        text = json.dumps(caps)
        for name in self.m.CORE_TOOLS:
            self.assertIn(name, text)
        for token in ("next_cursor", "cursor_stale", "maximum_chars",
                      "error_code", "retryable", "outcome_unknown",
                      "name-only", "review_diff", "root causes", "expected_head"):
            self.assertIn(token, text)

    def test_capabilities_teach_test_workflow_and_discoverability(self):
        caps = self.m.moory_capabilities()
        workflow = " ".join(caps["change_workflow"])
        for token in ("affected_tests", "run_tests", "moory:execute",
                      "commit locally",
                      "do not push solely to trigger CI for every small commit",
                      "one coherent slice", "5 local commits",
                      "400 changed lines", "handoff/pause"):
            self.assertIn(token, workflow)
        policy = caps["ci_policy"]
        for token in ("Local-first, batched CI",
                      "Full CI on the exact head is mandatory before merging to main",
                      "before any server update, release, or deploy",
                      "never merge or deploy on local tests alone",
                      "without batching", "security, auth, money",
                      "dependencies, configuration, workflows, or infrastructure",
                      "unavailable, incomplete, flaky, uncertain",
                      "expands to all tests",
                      "every local commit green", "bisectable",
                      "if full CI is red, stop new work"):
            self.assertIn(token, policy)
        guidance = caps["test_discoverability"]
        for token in ("direct imports", "dynamic/hidden loading",
                      "test_foo.py", "foo.py", "small and focused",
                      "giant central files"):
            self.assertIn(token, guidance)
        for token in ("Local-first, batched CI", "affected_tests",
                      "run_tests", "direct imports", "test_foo.py",
                      "never merge or deploy on local tests alone"):
            self.assertIn(token, self.m.mcp.instructions)
        self.assertIn(policy, self.m.mcp.instructions)


if __name__ == "__main__":
    unittest.main()
