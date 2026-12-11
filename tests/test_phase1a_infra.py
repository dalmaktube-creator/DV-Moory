"""Phase 1a: per-project locks, streaming git, cursors/budgets, structured errors, commit guards."""
import importlib.util
import json
import os
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "src/moory/server.py"


class Phase1aInfra(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repos = {}
        config = {}
        for name in ("demo", "other"):
            repo = self.root / "repos" / name
            repo.mkdir(parents=True)
            self.repos[name] = repo
            config[name] = {"repo": f"example/{name}", "branch": "main",
                            "write_branches": ["*"], "path": str(repo)}
        (self.root / "config").mkdir()
        (self.root / "logs").mkdir()
        (self.root / "config/github-auth.env").write_text("# no credentials\n")
        (self.root / "config/projects.json").write_text(json.dumps(config))
        with patch.dict(os.environ, {"MOORY_ROOT": str(self.root)}):
            spec = importlib.util.spec_from_file_location("moory_phase1a_test", SOURCE)
            self.m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(self.m)
        for name, repo in self.repos.items():
            self.git(name, "init", "-q", "-b", "main")
            self.git(name, "config", "user.email", "test@example.invalid")
            self.git(name, "config", "user.name", "Test")
            (repo / "sample.py").write_text("value = 1\n" + "".join(f"needle_{i} = {i}\n" for i in range(150)))
            self.git(name, "add", ".")
            self.git(name, "commit", "-qm", "baseline")

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, name, *args):
        return subprocess.run(["git", "-C", str(self.repos[name]), *args], check=True,
                              capture_output=True, text=True).stdout

    def test_no_global_write_lock_and_per_project_parallelism(self):
        self.assertNotIn("WRITE_LOCK", SOURCE.read_text())
        entered = threading.Event()
        release = threading.Event()
        done = []

        def hold():
            with self.m.project_lock("demo"):
                entered.set()
                release.wait(5)
            done.append("demo")

        thread = threading.Thread(target=hold)
        thread.start()
        self.assertTrue(entered.wait(5))
        # Another project proceeds while demo is held.
        with self.m.project_lock("other"):
            done.append("other")
        self.assertEqual(done, ["other"])
        # Same project serialises.
        acquired = threading.Event()

        def wait_same():
            with self.m.project_lock("demo"):
                acquired.set()

        waiter = threading.Thread(target=wait_same)
        waiter.start()
        self.assertFalse(acquired.wait(0.3))
        release.set()
        thread.join(5)
        waiter.join(5)
        self.assertTrue(acquired.is_set())

    def test_audit_concurrent_lines_parse(self):
        threads = [threading.Thread(target=self.m.audit, args=("test", "demo", True, str(i)))
                   for i in range(30)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(5)
        lines = (self.root / "logs/audit.jsonl").read_text().splitlines()
        self.assertEqual(len(lines), 30)
        for line in lines:
            json.loads(line)

    def test_streaming_head_counts_and_sink(self):
        seen = []
        result = self.m.run_git("demo", ["grep", "-n", "needle_"], output_limit=100,
                                line_sink=lambda line, chars, trunc: seen.append(line),
                                hash_output=True)
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(result["output"]), 100)
        self.assertTrue(result["output"].startswith("sample.py:2:needle_0"))
        self.assertEqual(result["output_lines"], 150)
        self.assertEqual(len(seen), 150)
        self.assertGreater(result["output_characters"], 100)
        self.assertTrue(result["output_truncated"])
        self.assertEqual(len(result["output_sha256"]), 64)

    def test_search_cursor_pages_exact_and_stale(self):
        page1 = self.m.search_tracked_code("demo", "needle_", maximum_results=60)
        self.assertTrue(page1["ok"], page1)
        self.assertEqual(page1["total_safe_matches"], 150)
        self.assertEqual(len(page1["output"].splitlines()), 60)
        page2 = self.m.search_tracked_code("demo", "needle_", maximum_results=60,
                                           cursor=page1["next_cursor"])
        self.assertEqual(page2["offset"], 60)
        page3 = self.m.search_tracked_code("demo", "needle_", maximum_results=60,
                                           cursor=page2["next_cursor"])
        self.assertEqual(len(page3["output"].splitlines()), 30)
        self.assertIsNone(page3["next_cursor"])
        all_lines = (page1["output"] + "\n" + page2["output"] + "\n" + page3["output"]).splitlines()
        self.assertEqual(len(set(all_lines)), 150)
        # Changing the repo makes the cursor stale; changing the query mismatches.
        (self.repos["demo"] / "sample.py").write_text("needle_x = 1\n")
        stale = self.m.search_tracked_code("demo", "needle_", cursor=page1["next_cursor"])
        self.assertEqual(stale["error_code"], "cursor_stale")
        mismatch = self.m.search_tracked_code("demo", "value", cursor=page1["next_cursor"])
        self.assertEqual(mismatch["error_code"], "cursor_mismatch")
        invalid = self.m.search_tracked_code("demo", "needle_", cursor="garbage")
        self.assertEqual(invalid["error_code"], "cursor_invalid")

    def test_worker_and_list_cursors_and_budget(self):
        worker = self.m.worker_context("demo", operation="search", query="needle_", limit=20)
        self.assertEqual(len(worker["matches"]), 20)  # summary cap no longer 10
        self.assertEqual(worker["total_matches"], 150)
        budgeted = self.m.worker_context("demo", operation="search", query="needle_",
                                         detail="full", limit=100, maximum_chars=3000)
        self.assertGreaterEqual(len(budgeted["matches"]), 1)
        self.assertTrue(budgeted["budget_truncated"])
        self.assertIsNotNone(budgeted["next_cursor"])
        for i in range(5):
            (self.repos["demo"] / f"file_{i}.txt").write_text("x\n")
        self.git("demo", "add", ".")
        self.git("demo", "commit", "-qm", "more files")
        listing = self.m.list_tracked_files("demo", limit=2)
        self.assertEqual(listing["total_files"], 6)
        self.assertTrue(listing["truncated"])
        page2 = self.m.list_tracked_files("demo", limit=2, cursor=listing["next_cursor"])
        self.assertEqual(page2["offset"], 2)
        self.assertNotEqual(listing["output"], page2["output"])

    def test_structured_errors(self):
        result = self.m.search_tracked_code("demo", "[invalid", regex=True)
        self.assertEqual(result["error_code"], "invalid_regex")
        self.assertIn("retryable", result)
        self.assertIn("stage", result)
        unknown = self.m.run_git("nope", ["status"])
        self.assertEqual(unknown["error_code"], "unknown_project")
        err = self.m.MooryError("rate_limited", "slow down", retryable=True, status=429,
                                retry_after_seconds=12)
        payload = err.as_dict()
        self.assertEqual(payload["status"], 429)
        self.assertEqual(payload["retry_after_seconds"], 12)

    def test_commit_guards(self):
        repo = self.repos["demo"]
        head = self.git("demo", "rev-parse", "HEAD").strip()
        (repo / "a.txt").write_text("a\n")
        (repo / "b.txt").write_text("b\n")
        wrong = self.m.commit_changes("demo", "Commit a only", expected_head="0" * 40, paths=["a.txt"])
        self.assertEqual(wrong["error_code"], "source_changed")
        self.assertEqual(self.git("demo", "diff", "--cached", "--name-only"), "")
        typo = self.m.commit_changes("demo", "Commit typo", paths=["missing.txt"])
        self.assertEqual(typo["error_code"], "invalid_argument")
        result = self.m.commit_changes("demo", "Commit a only", expected_head=head, paths=["a.txt"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["head_before"], head)
        self.assertNotEqual(result["head_after"], head)
        status = self.git("demo", "status", "--porcelain")
        self.assertIn("b.txt", status)
        self.assertNotIn("a.txt", status)
        # Pre-staged outside work is refused for subset commits.
        self.git("demo", "add", "b.txt")
        (repo / "c.txt").write_text("c\n")
        refused = self.m.commit_changes("demo", "Commit c only", paths=["c.txt"])
        self.assertEqual(refused["error_code"], "invalid_argument")
        self.assertEqual(refused["staged_outside_paths"], ["b.txt"])


if __name__ == "__main__":
    unittest.main()
