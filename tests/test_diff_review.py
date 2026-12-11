"""Phase 1b diff review + check_only patched-syntax tests."""
import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "src/moory/server.py"
CLEAN = """diff --git a/src/a.py b/src/a.py
--- a/src/a.py
+++ b/src/a.py
@@ -1 +1 @@
-x = 1
+x = 2
diff --git a/tests/test_a.py b/tests/test_a.py
--- a/tests/test_a.py
+++ b/tests/test_a.py
@@ -1 +1,2 @@
 def test_a():
+    assert True
"""


class DiffReview(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo = self.root / "repos/demo"
        self.repo.mkdir(parents=True)
        (self.root / "config").mkdir()
        (self.root / "logs").mkdir()
        (self.root / "config/github-auth.env").write_text("# no credentials\n")
        config = {"demo": {"repo": "example/demo", "branch": "main",
                           "write_branches": ["*"], "path": str(self.repo)}}
        (self.root / "config/projects.json").write_text(json.dumps(config))
        with patch.dict(os.environ, {"MOORY_ROOT": str(self.root)}):
            spec = importlib.util.spec_from_file_location("moory_review_test", SOURCE)
            self.m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(self.m)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "Test")
        (self.repo / "a.py").write_text("x = 1\n")
        self.git("add", ".")
        self.git("commit", "-qm", "baseline")

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.repo), *args], check=True,
                              capture_output=True, text=True).stdout

    def codes(self, result):
        return {f["code"] for f in result["findings"]}

    def test_clean_patch_no_findings(self):
        result = self.m.review_diff("demo", patch_text=CLEAN)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["verdict"], "clean")
        self.assertEqual(result["findings"], [])

    def test_block_and_warn_rules(self):
        bad = CLEAN + """diff --git a/.env b/.env
--- a/.env
+++ b/.env
@@ -1 +1 @@
-A=1
+A=2
diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml
--- a/.github/workflows/ci.yml
+++ b/.github/workflows/ci.yml
@@ -1 +1 @@
-name: ci
+name: ci2
diff --git a/tests/test_old.py b/tests/test_old.py
deleted file mode 100644
--- a/tests/test_old.py
+++ /dev/null
@@ -1,2 +0,0 @@
-def test_old():
-    pass
"""
        result = self.m.review_diff("demo", patch_text=bad)
        self.assertFalse(result["ok"])
        self.assertEqual(result["verdict"], "block")
        self.assertIn("sensitive_path", self.codes(result))
        self.assertIn("workflow_change", self.codes(result))
        self.assertTrue({"test_file_deleted", "test_cases_removed"} & self.codes(result))

    def test_secret_only_in_added_lines(self):
        token = "ghp_" + "A" * 30
        added = f"""diff --git a/a.py b/a.py
--- a/a.py
+++ b/a.py
@@ -1 +1 @@
-x = 1
+x = "{token}"
"""
        result = self.m.review_diff("demo", patch_text=added)
        self.assertIn("secret_in_added_line", self.codes(result))
        self.assertNotIn(token, json.dumps(result))
        removed = added.replace(f'-x = 1\n+x = "{token}"', f'-x = "{token}"\n+x = 1')
        result = self.m.review_diff("demo", patch_text=removed)
        self.assertNotIn("secret_in_added_line", self.codes(result))

    def test_code_without_test_warns(self):
        only_code = CLEAN.split("diff --git a/tests")[0]
        result = self.m.review_diff("demo", patch_text=only_code)
        self.assertEqual(result["verdict"], "warn")
        self.assertIn("code_without_test_change", self.codes(result))

    def test_check_only_catches_syntax_without_applying(self):
        broken = """diff --git a/a.py b/a.py
--- a/a.py
+++ b/a.py
@@ -1 +1,2 @@
 x = 1
+y = [1,
"""
        result = self.m.apply_change_set("demo", broken, check_only=True)
        self.assertFalse(result["ok"], result)
        self.assertEqual(result["stage"], "preflight_syntax")
        self.assertEqual((self.repo / "a.py").read_text(), "x = 1\n")
        good = broken.replace("y = [1,", "y = 2")
        result = self.m.apply_change_set("demo", good, check_only=True)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["syntax"]["checked"]["python"], 1)
        self.assertEqual((self.repo / "a.py").read_text(), "x = 1\n")

    def test_working_diff_review(self):
        (self.repo / "a.py").write_text("x = 2  # TODO fix\n")
        result = self.m.review_diff("demo")
        self.assertTrue(result["ok"], result)
        self.assertIn("new_todo_fixme", self.codes(result))
        self.assertEqual(result["untracked_not_reviewed"], 0)


if __name__ == "__main__":
    unittest.main()
