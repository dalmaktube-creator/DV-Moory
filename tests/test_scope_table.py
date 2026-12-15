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


if __name__ == "__main__":
    unittest.main()
