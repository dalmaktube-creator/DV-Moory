"""discard_local_changes: preview-bound, tracked-first safe discard."""
import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "src/moory/server.py"


class DiscardLocalChanges(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo = self.root / "repos" / "demo"
        self.repo.mkdir(parents=True)
        (self.root / "config").mkdir()
        (self.root / "logs").mkdir()
        (self.root / "config/github-auth.env").write_text("# no credentials\n")
        (self.root / "config/projects.json").write_text(json.dumps({
            "demo": {"repo": "example/demo", "branch": "main",
                     "write_branches": ["main", "feat/*"], "path": str(self.repo)}}))
        with patch.dict(os.environ, {"MOORY_ROOT": str(self.root)}):
            spec = importlib.util.spec_from_file_location("moory_discard_test", SOURCE)
            self.m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(self.m)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "Test")
        (self.repo / "a.txt").write_text("a\n")
        (self.repo / "b.txt").write_text("b\n")
        (self.repo / ".gitignore").write_text("ignored.txt\n")
        self.git("add", ".")
        self.git("commit", "-qm", "baseline")
        self.head = self.git("rev-parse", "HEAD").strip()

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args, check=True):
        return subprocess.run(["git", "-C", str(self.repo), *args], check=check,
                              capture_output=True, text=True).stdout

    def discard(self, **kwargs):
        return self.m.discard_local_changes("demo", **kwargs)

    def execute(self, preview, **kwargs):
        return self.discard(check_only=False,
                            confirmation=preview["required_confirmation"], **kwargs)

    def test_preview_then_discard_tracked_only(self):
        (self.repo / "a.txt").write_text("a changed\n")
        (self.repo / "b.txt").write_text("b staged\n")
        self.git("add", "b.txt")
        (self.repo / "new.txt").write_text("staged add\n")
        self.git("add", "new.txt")
        (self.repo / "untracked.txt").write_text("keep me\n")
        (self.repo / "ignored.txt").write_text("ignored\n")
        preview = self.discard()
        self.assertTrue(preview["ok"], preview)
        self.assertTrue(preview["check_only"])
        self.assertEqual({c["path"] for c in preview["changes"]},
                         {"a.txt", "b.txt", "new.txt"})
        self.assertEqual(preview["untracked_present_count"], 1)
        self.assertEqual(preview["untracked_selected_count"], 0)
        self.assertNotIn("UNTRACKED", preview["required_confirmation"])
        # Preview alone changes nothing; a wrong confirmation discards nothing.
        wrong = self.discard(check_only=False, confirmation="DISCARD demo 000000000000")
        self.assertEqual(wrong["error_code"], "preview_stale")
        self.assertEqual((self.repo / "a.txt").read_text(), "a changed\n")
        identity = self.m.Identity(agent_id="tester", auth_method="token",
                                   scopes=["moory:read", "moory:write"],
                                   projects=["demo"], token_id="tok-test")
        token = self.m.CURRENT_IDENTITY.set(identity)
        try:
            result = self.execute(preview)
        finally:
            self.m.CURRENT_IDENTITY.reset(token)
        self.assertTrue(result["ok"], result)
        self.assertEqual((self.repo / "a.txt").read_text(), "a\n")
        self.assertEqual((self.repo / "b.txt").read_text(), "b\n")
        self.assertFalse((self.repo / "new.txt").exists())
        self.assertEqual((self.repo / "untracked.txt").read_text(), "keep me\n")
        self.assertEqual((self.repo / "ignored.txt").read_text(), "ignored\n")
        self.assertEqual(result["head"], self.head)
        self.assertEqual(self.git("rev-parse", "HEAD").strip(), self.head)
        self.assertEqual(self.git("branch", "--show-current").strip(), "main")
        audit = (self.root / "logs/audit.jsonl").read_text()
        self.assertIn('"action": "discard_local_changes"', audit)
        self.assertIn('"agent_id": "tester"', audit)

    def test_include_untracked_and_sensitive_untracked_blocked(self):
        (self.repo / "a.txt").write_text("changed\n")
        nested = self.repo / "scratch" / "deep"
        nested.mkdir(parents=True)
        (nested / "junk.txt").write_text("junk\n")
        preview = self.discard(include_untracked=True)
        self.assertTrue(preview["required_confirmation"].endswith(" UNTRACKED"))
        result = self.execute(preview, include_untracked=True)
        self.assertTrue(result["ok"], result)
        self.assertTrue(result["clean"])
        self.assertFalse((self.repo / "scratch").exists())
        # A sensitive untracked file is never deleted, even when requested.
        (self.repo / ".env").write_text("EXAMPLE=1\n")
        (self.repo / "other.txt").write_text("other\n")
        preview = self.discard(include_untracked=True)
        self.assertFalse(preview["can_execute"])
        self.assertIsNone(preview["required_confirmation"])
        blocked = self.discard(include_untracked=True, check_only=False,
                               confirmation="DISCARD demo whatever UNTRACKED")
        self.assertEqual(blocked["error_code"], "discard_blocked")
        self.assertTrue((self.repo / ".env").exists())
        # Selecting only the safe untracked path still works.
        preview = self.discard(paths=["other.txt"], include_untracked=True)
        self.assertTrue(self.execute(preview, paths=["other.txt"],
                                     include_untracked=True)["ok"])
        self.assertFalse((self.repo / "other.txt").exists())
        self.assertTrue((self.repo / ".env").exists())

    def test_subset_stale_preview_and_path_validation(self):
        (self.repo / "a.txt").write_text("a2\n")
        (self.repo / "b.txt").write_text("b2\n")
        preview = self.discard(paths=["a.txt"])
        self.assertEqual([c["path"] for c in preview["changes"]], ["a.txt"])
        # Any change after the preview invalidates its confirmation.
        (self.repo / "a.txt").write_text("a3\n")
        stale = self.execute(preview, paths=["a.txt"])
        self.assertEqual(stale["error_code"], "preview_stale")
        self.assertEqual((self.repo / "a.txt").read_text(), "a3\n")
        fresh = self.discard(paths=["a.txt"])
        self.assertTrue(self.execute(fresh, paths=["a.txt"])["ok"])
        self.assertEqual((self.repo / "a.txt").read_text(), "a\n")
        self.assertEqual((self.repo / "b.txt").read_text(), "b2\n")
        for bad in (["../outside.txt"], ["/tmp/outside.txt"], [".git/config"], [""]):
            self.assertEqual(self.discard(paths=bad)["error_code"], "invalid_argument")
        self.assertEqual(self.discard(paths=[".gitignore"])["error_code"],
                         "invalid_argument")  # unchanged
        (self.repo / "loose.txt").write_text("loose\n")
        refused = self.discard(paths=["loose.txt"])
        self.assertEqual(refused["error_code"], "invalid_argument")
        self.assertIn("include_untracked", refused["error"])

    def test_rename_by_original_path_and_literal_pathspec(self):
        self.git("mv", "b.txt", "b-renamed.txt")
        preview = self.discard(paths=["b.txt"])
        self.assertEqual(preview["changes"][0]["rename_from"], "b.txt")
        self.assertTrue(self.execute(preview, paths=["b.txt"])["ok"])
        self.assertEqual((self.repo / "b.txt").read_text(), "b\n")
        self.assertFalse((self.repo / "b-renamed.txt").exists())
        # Glob-looking filenames are literal paths, not pathspec patterns.
        (self.repo / "[a].txt").write_text("glob\n")
        self.git("add", "[a].txt")
        self.git("commit", "-qm", "glob name")
        (self.repo / "[a].txt").write_text("glob changed\n")
        (self.repo / "a.txt").write_text("a changed\n")
        preview = self.discard(paths=["[a].txt"])
        self.assertTrue(self.execute(preview, paths=["[a].txt"])["ok"])
        self.assertEqual((self.repo / "[a].txt").read_text(), "glob\n")
        self.assertEqual((self.repo / "a.txt").read_text(), "a changed\n")

    def test_staged_delete_recreated_untracked_needs_flag(self):
        self.git("rm", "-q", "--cached", "a.txt")
        preview = self.discard()
        self.assertFalse(preview["can_execute"])
        self.assertIn("untracked", preview["changes"][0]["blocked"])
        preview = self.discard(include_untracked=True)
        self.assertTrue(self.execute(preview, include_untracked=True)["ok"])
        self.assertEqual((self.repo / "a.txt").read_text(), "a\n")
        self.assertEqual(self.git("status", "--porcelain"), "")

    def test_blocked_branch_and_audit_unavailable(self):
        self.git("checkout", "-qb", "other")
        (self.repo / "a.txt").write_text("changed\n")
        preview = self.discard()
        self.assertFalse(preview["branch_write_allowed"])
        self.assertFalse(preview["can_execute"])
        result = self.discard(check_only=False, confirmation="DISCARD demo x")
        self.assertEqual(result["error_code"], "blocked_branch")
        self.assertEqual((self.repo / "a.txt").read_text(), "changed\n")
        self.git("checkout", "-q", "--", "a.txt")
        self.git("checkout", "-q", "main")
        (self.repo / "a.txt").write_text("changed\n")
        preview = self.discard()
        audit_log = self.root / "logs/audit.jsonl"
        audit_log.unlink(missing_ok=True)
        audit_log.mkdir()
        result = self.execute(preview)
        self.assertEqual(result["error_code"], "audit_unavailable")
        self.assertEqual((self.repo / "a.txt").read_text(), "changed\n")

    def test_clean_tree_conflict_and_scope(self):
        preview = self.discard()
        self.assertEqual(preview["selected_count"], 0)
        result = self.execute(preview)
        self.assertTrue(result["ok"] and result["clean"], result)
        self.assertEqual(self.m._required_scope("discard_local_changes"), "moory:write")
        self.assertIn("discard_local_changes", self.m.CORE_TOOLS)
        self.assertIn("discard_local_changes",
                      self.m.moory_tool_catalog("core")["tools"]["core"])
        reader = self.m.Identity(agent_id="reader", scopes=["moory:read"],
                                 projects=["demo"], read_only=True)
        writer = self.m.Identity(agent_id="writer",
                                 scopes=["moory:read", "moory:write"], projects=["demo"])
        self.assertFalse(self.m._identity_tool_allowed("discard_local_changes", reader))
        self.assertTrue(self.m._identity_tool_allowed("discard_local_changes", writer))
        # A conflicted path can be discarded back to HEAD; the merge itself
        # is reported as still in progress rather than silently "clean".
        self.git("checkout", "-qb", "side")
        (self.repo / "a.txt").write_text("side\n")
        self.git("commit", "-qam", "side")
        self.git("checkout", "-q", "main")
        (self.repo / "a.txt").write_text("main\n")
        self.git("commit", "-qam", "main change")
        self.git("merge", "side", check=False)
        preview = self.discard()
        self.assertTrue(preview["git_operation_in_progress"])
        self.assertEqual(preview["changes"][0]["status"], "UU")
        result = self.execute(preview)
        self.assertTrue(result["ok"], result)
        self.assertEqual((self.repo / "a.txt").read_text(), "main\n")
        self.assertFalse(result["clean"])


if __name__ == "__main__":
    unittest.main()
