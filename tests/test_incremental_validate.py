"""Phase 1b incremental validation: cache, scope, pre-existing split."""
import importlib.util
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "src/moory/server.py"


class IncrementalValidate(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.repo = root / "repo"
        self.repo.mkdir()
        (root / "config").mkdir()
        (root / "logs").mkdir()
        (root / "config/projects.json").write_text("{}")
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "t@example.com")
        self.git("config", "user.name", "T")
        (self.repo / "a.py").write_text("x = 1\n")
        (self.repo / "b.py").write_text("y = 2\n")
        self.git("add", ".")
        self.git("commit", "-qm", "init")
        with patch.dict(os.environ, {"MOORY_ROOT": str(root)}):
            spec = importlib.util.spec_from_file_location("moory_validate_test", SOURCE)
            self.m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(self.m)
        self.m.PROJECTS["demo"] = {"path": self.repo, "branch": "main", "write_branches": ["main"]}

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.repo, check=True, capture_output=True)

    def test_second_validate_is_cache_hits(self):
        first = self.m.validate_project("demo")
        self.assertTrue(first["ok"], first)
        second = self.m.validate_project("demo")
        self.assertTrue(second["ok"], second)
        self.assertEqual(second["cache"]["misses"], 0)
        self.assertGreaterEqual(second["cache"]["hits"], 2)
        self.assertEqual(first["findings"], second["findings"])

    def test_touch_one_file_reparses_one(self):
        self.m.validate_project("demo")
        (self.repo / "a.py").write_text("x = 10\n")
        result = self.m.validate_project("demo")
        self.assertEqual(result["cache"]["misses"], 1)

    def test_clean_patch_applies_despite_preexisting_breakage(self):
        (self.repo / "broken.py").write_text("def broken(\n")
        self.git("add", "broken.py")
        self.git("commit", "-qm", "broken")
        p = ("diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n"
             "@@ -1 +1 @@\n-x = 1\n+x = 2\n")
        r = self.m.apply_change_set("demo", p, False)
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["validation"]["pre_existing_count"], 1)
        self.assertEqual((self.repo / "a.py").read_text(), "x = 2\n")

    def test_patch_touching_broken_file_still_fails(self):
        (self.repo / "broken.py").write_text("def broken(\n")
        self.git("add", "broken.py")
        self.git("commit", "-qm", "broken")
        p = ("diff --git a/broken.py b/broken.py\n--- a/broken.py\n+++ b/broken.py\n"
             "@@ -1 +1,2 @@\n def broken(\n+z = 1\n")
        r = self.m.apply_change_set("demo", p, False)
        self.assertFalse(r["ok"], r)

    def test_changed_scope(self):
        (self.repo / "broken.py").write_text("def broken(\n")
        self.git("add", "broken.py")
        self.git("commit", "-qm", "broken")
        result = self.m.validate_project("demo", scope="changed")
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["scope"], "changed")


if __name__ == "__main__":
    unittest.main()
