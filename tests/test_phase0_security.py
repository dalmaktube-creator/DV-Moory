"""Phase 0 security/correctness regressions with a real Git repository."""
import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "src/moory/server.py"


class Phase0Security(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo = self.root / "repos/demo"
        self.repo.mkdir(parents=True)
        (self.root / "config").mkdir()
        (self.root / "logs").mkdir()
        (self.root / "config/github-auth.env").write_text("# no credentials\n")
        config = {"demo": {"repo": "example/demo", "branch": "main", "path": str(self.repo)}}
        (self.root / "config/projects.json").write_text(json.dumps(config))
        with patch.dict(os.environ, {"MOORY_ROOT": str(self.root)}):
            spec = importlib.util.spec_from_file_location("moory_phase0_test", SOURCE)
            self.m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(self.m)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "Test")
        (self.repo / "sample.py").write_text("value = 1\n")
        (self.repo / ".env").write_text("EXAMPLE=value\n")
        self.git("add", ".")
        self.git("commit", "-qm", "baseline")

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.repo), *args], check=True,
                              capture_output=True, text=True).stdout

    def test_default_write_branches_is_registered_branch_only(self):
        self.assertEqual(self.m.PROJECTS["demo"]["write_branches"], ["main"])
        self.assertTrue(self.m.branch_write_allowed("demo", "main"))
        self.assertFalse(self.m.branch_write_allowed("demo", "feat/other"))

    def test_local_git_never_loads_credentials_and_hooks_are_disabled(self):
        calls = []
        real_run = subprocess.Popen

        def capture(*args, **kwargs):
            calls.append((args, kwargs))
            return real_run(*args, **kwargs)

        with patch.object(self.m, "load_key_value_file",
                          side_effect=AssertionError("credentials loaded for local git")), \
                patch.object(self.m.subprocess, "Popen", capture):
            result = self.m.run_git("demo", ["status", "--porcelain"])
        self.assertTrue(result["ok"], result)
        command, kwargs = calls[0][0][0], calls[0][1]
        self.assertIn("core.hooksPath=/dev/null", command)
        self.assertEqual(kwargs["env"]["GIT_CONFIG_NOSYSTEM"], "1")
        self.assertEqual(kwargs["env"]["GIT_CONFIG_GLOBAL"], "/dev/null")

    def test_network_git_loads_auth_config(self):
        seen = []
        original = self.m.load_key_value_file
        self.m.load_key_value_file = lambda path: seen.append(path) or {}
        try:
            result = self.m.run_git("demo", ["status", "--porcelain"], network=True)
        finally:
            self.m.load_key_value_file = original
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(seen), 1)

    def test_commit_hook_is_not_executed(self):
        hook = self.repo / ".git/hooks/pre-commit"
        hook.write_text("#!/bin/sh\ntouch hook-ran\nexit 1\n")
        hook.chmod(0o755)
        (self.repo / "sample.py").write_text("value = 2\n")
        result = self.m.commit_changes("demo", "Change sample value")
        self.assertTrue(result["ok"], result)
        self.assertFalse((self.repo / "hook-ran").exists())

    def test_sensitive_paths_omitted_from_diff_and_listing(self):
        (self.repo / "sample.py").write_text("value = 2\n")
        (self.repo / ".env").write_text("EXAMPLE=changed\n")
        diff = self.m.git_diff("demo")
        self.assertTrue(diff["ok"], diff)
        self.assertIn("sample.py", diff["output"])
        self.assertNotIn(".env", diff["output"])
        self.assertNotIn("changed", diff["output"])
        self.assertEqual(diff["filtered_sensitive_files"], 1)
        listing = self.m.list_tracked_files("demo")
        self.assertIn("sample.py", listing["output"])
        self.assertNotIn(".env", listing["output"])
        self.assertEqual(listing["filtered_sensitive_files"], 1)
        self.assertEqual(listing["total_files"], 1)

    def test_unsafe_patch_kinds_rejected(self):
        patches = [
            "diff --git a/sample.py b/renamed.py\nrename "+"from sample.py\nrename "+"to renamed.py\n",
            "diff --git a/sample.py b/copy.py\ncopy "+"from sample.py\ncopy "+"to copy.py\n",
            "diff --git a/blob.bin b/blob.bin\nnew file mode 100644\nGIT binary "+"patch\nliteral 1\nA\n",
            "diff --git a/link b/link\nnew file mode "+"120000\n--- /dev/null\n+++ b/link\n@@ -0,0 +1 @@\n+sample.py\n",
            "diff --git a/sub b/sub\nnew file mode "+"160000\n--- /dev/null\n+++ b/sub\n@@ -0,0 +1 @@\n+Subproject commit abc\n",
        ]
        for patch_text in patches:
            result = self.m.apply_unified_patch("demo", patch_text, check_only=True)
            self.assertFalse(result["ok"], patch_text)
            self.assertIn("blocked", result["error"])


if __name__ == "__main__":
    unittest.main()
