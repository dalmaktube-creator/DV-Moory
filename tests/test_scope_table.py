"""Explicit tool-scope table + Moory-token secret scanning.

Regression 1: scope came from name prefix/markers, so a new tool
silently inherited a scope from its spelling.
Regression 2: the secret scanner did not know Moory's own token
formats, so a raw per-agent/OAuth token in a patch or commit passed
and reads did not mask it.
"""
import importlib.util
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src/moory"))


class ScopeTableTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        (root / "config").mkdir()
        (root / "logs").mkdir()
        (root / "config/projects.json").write_text("{}")
        with patch.dict(os.environ, {"MOORY_ROOT": str(root)}):
            spec = importlib.util.spec_from_file_location(
                "moory_scope_server", ROOT / "src/moory/server.py")
            cls.m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(cls.m)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_every_registered_tool_has_explicit_scope(self):
        registered = set(self.m.mcp._moory_registered_names)
        self.assertEqual(registered, set(self.m.TOOL_SCOPES))
        self.assertEqual(len(registered), 138)

    def test_scope_groups_are_disjoint(self):
        groups = [self.m.READ_TOOLS, self.m.WRITE_TOOLS,
                  self.m.ADMIN_TOOLS, self.m.EXECUTE_TOOLS]
        total = sum(len(g) for g in groups)
        self.assertEqual(total, len(set().union(*groups)))

    def test_behaviour_unchanged_for_known_tools(self):
        # Destructive operations stay "write" until the owner decides
        # to move them to admin; this table must not change that.
        for name in ("github_merge_pull_request", "delete_branch",
                     "github_create_release", "github_dispatch_workflow"):
            self.assertEqual(self.m._required_scope(name), "moory:write", name)
        self.assertEqual(
            self.m._required_scope("github_update_repository_settings"),
            "moory:admin")
        self.assertEqual(self.m._required_scope("run_tests"), "moory:execute")
        self.assertEqual(
            self.m._required_scope("search_tracked_code"), "moory:read")
        # Unknown names fail closed, never inherit from spelling.
        self.assertEqual(
            self.m._required_scope("github_get_anything_new"), "moory:admin")

    def test_moory_tokens_and_jwt_are_scanned_and_masked(self):
        body = "x" * 43
        samples = [
            "moory_" + "a1b2c3d4_" + body,
            "moory_oauth_" + "a1b2c3d4_" + body,
            "moory_refresh_" + "a1b2c3d4_" + body,
            "eyJ" + "a" * 20 + "." + "b" * 20 + "." + "c" * 20,
        ]
        for sample in samples:
            self.assertTrue(
                re.search(self.m.SECRET_PATTERN, sample, re.IGNORECASE),
                sample[:16])
            masked, spans = self.m._mask_sensitive_text(f"token={sample} end")
            self.assertNotIn(sample, masked)
            self.assertTrue(spans)
        # The git-grep (commit) pattern must catch them too.
        import subprocess
        for sample in samples:
            proc = subprocess.run(
                ["grep", "-E", "-e", self.m.GIT_SECRET_PATTERN],
                input=sample, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, sample[:16])

    def test_ordinary_identifiers_not_masked(self):
        text = "moory_capabilities and moory_tool_catalog are tools"
        masked, spans = self.m._mask_sensitive_text(text)
        self.assertEqual(masked, text)
        self.assertEqual(spans, [])

    def test_secret_variants_and_false_positives(self):
        body = "Ab3_-xY9" * 6  # 48 urlsafe chars, like token_urlsafe(32)+
        token = "moory_" + "a1b2c3d4_" + body
        for wrapped in (f'"{token}"', f"'{token}'", f"({token})",
                        f"Authorization: Bearer {token}\n",
                        f"https://x.test/?t={token}&y=1"):
            masked, spans = self.m._mask_sensitive_text(wrapped)
            self.assertNotIn(token, masked, wrapped[:24])
            self.assertTrue(spans)
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "s" * 43
        masked, _ = self.m._mask_sensitive_text(f"jwt={jwt}")
        self.assertNotIn(jwt, masked)
        # Ordinary code/text must not be masked: short eyJ words,
        # dotted versions, tool names, placeholder-ish identifiers.
        ordinary = ("eyJ is a prefix; version 2.2.0; moory_desktop_token "
                    "and moory_oauth_flow are names; a.b.c.d")
        masked, spans = self.m._mask_sensitive_text(ordinary)
        self.assertEqual(masked, ordinary)
        self.assertEqual(spans, [])

    def test_scanner_variants_fourth_check(self):
        # Samples are built dynamically so this file itself does
        # not contain secret-looking literals.
        samples = [
            "gh" + prefix + "_" + "a" * 36
            for prefix in ("p", "o", "u", "s", "r")
        ] + [
            "https://user:" + "pass" + "@example.test/x",
            "postgres://user:" + "pass" + "@db.test/app",
            "Authorization: Bearer " + "a" * 32,
            "MOORY_TOKEN=" + '"' + "a" * 32 + '"',
            "-----BEGIN " + "ENCRYPTED PRIVATE KEY-----",
            "-----BEGIN " + "DSA PRIVATE KEY-----",
            "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----",
        ]
        import subprocess
        for sample in samples:
            self.assertTrue(
                re.search(self.m.SECRET_PATTERN, sample,
                          re.IGNORECASE), sample[:20])
            proc = subprocess.run(
                ["grep", "-E", "-e", self.m.GIT_SECRET_PATTERN],
                input=sample, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, sample[:20])
            masked, spans = self.m._mask_sensitive_text(
                f"value {sample} end")
            self.assertNotIn(sample, masked, sample[:20])
            self.assertTrue(spans, sample[:20])
        # Fixed-length patterns must mask the whole longer string,
        # not leave a suffix behind.
        for sample in ("AKIA" + "A" * 20, "npm_" + "a" * 40,
                       "AIza" + "a" * 40):
            masked, _spans = self.m._mask_sensitive_text(
                f"value {sample} end")
            self.assertNotIn(sample[-8:], masked, sample[:8])
        # Masking long credential-free text must stay fast: the
        # unbounded URL pattern backtracked catastrophically and
        # hung the whole CI suite.
        import time
        text = ("a" * 100_000
                + "https://example.com/some/path?query=1 " * 5000)
        started = time.monotonic()
        masked, spans = self.m._mask_sensitive_text(text)
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(masked, text)
        self.assertEqual(spans, [])

    def test_titles_commit_message_and_patch_added_lines(self):
        token = "moory_" + "a1b2c3d4_" + "x" * 43
        with self.assertRaises(ValueError):
            self.m.validate_title(f"fix {token}")
        self.assertEqual(
            self.m.validate_title("fix the thing"), "fix the thing")
        result = self.m.commit_changes("dv-moory", f"fix {token}")
        self.assertEqual(result["error_code"], "secret_detected")
        # Removing an existing secret via patch stays possible;
        # adding one is blocked. Scan runs before project guard,
        # so the removal patch must not fail as secret_detected.
        def patch(sign):
            return (
                "diff --git a/a.txt b/a.txt\n"
                "--- a/a.txt\n+++ b/a.txt\n"
                "@@ -1,1 +1,1 @@\n"
                f"{sign}{token}\n"
                f"{'+' if sign == '-' else '-'}clean\n")
        removed = self.m.apply_unified_patch(
            "dv-moory", patch("-"), check_only=True)
        self.assertNotEqual(
            removed.get("error_code"), "secret_detected")
        added = self.m.apply_unified_patch(
            "dv-moory", patch("+"), check_only=True)
        self.assertEqual(added["error_code"], "secret_detected")
        # Commit scan must not skip binary files.
        import inspect
        source = inspect.getsource(self.m.commit_changes)
        self.assertIn('"grep", "--cached"', source)
        self.assertNotIn('"-I"', source)


if __name__ == "__main__":
    unittest.main()
