"""Phase 2b PR-2B3: job tools, staging, unittest parser.  Synthetic."""
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src/moory"))
import identity as ident  # noqa: E402
import test_profiles as tp  # noqa: E402
import test_runner as runner  # noqa: E402

SAMPLE = """test_a (tests.test_a.T) ... ok
test_b (tests.test_a.T) ... FAIL
test_c (tests.test_a.T) ... ERROR
test_d (tests.test_a.T) ... skipped 'later'

======================================================================
FAIL: test_b (tests.test_a.T)
----------------------------------------------------------------------
Traceback (most recent call last):
  File "tests/test_a.py", line 9, in test_b
AssertionError: 1 != 2

======================================================================
ERROR: test_c (tests.test_a.T)
----------------------------------------------------------------------
Traceback (most recent call last):
ValueError: boom

----------------------------------------------------------------------
Ran 4 tests in 0.123s

FAILED (failures=1, errors=1, skipped=1)
"""


class ParserTests(unittest.TestCase):
    def test_counts_and_root_causes(self):
        parsed = runner.parse_unittest_output(SAMPLE)
        self.assertEqual(parsed["verdict"], "failed")
        self.assertEqual((parsed["ran"], parsed["passed"], parsed["failed"],
                          parsed["errors"], parsed["skipped"]), (4, 1, 1, 1, 1))
        self.assertEqual(len(parsed["root_causes"]), 2)
        self.assertEqual(parsed["root_causes"][0]["test"], "tests.test_a.T.test_b")
        self.assertIn("AssertionError", parsed["root_causes"][0]["message"])

    def test_ok_and_detail_budgets(self):
        ok = runner.parse_unittest_output(
            "test_a (t.T) ... ok\n\nRan 1 test in 0.01s\n\nOK\n")
        self.assertEqual(ok["verdict"], "passed")
        job = {"job_id": "a" * 32, "status": "failed", "output": SAMPLE * 50}
        summary = runner.format_job(job, "summary")
        self.assertEqual(summary["output"], "")
        self.assertTrue(summary["output_truncated"])
        evidence = runner.format_job(job, "evidence")
        self.assertLessEqual(len(evidence["output"]), 4000)
        full = runner.format_job(job, "full", maximum_chars=2000)
        self.assertLessEqual(len(full["output"]), 2000)

    def test_human_summary_lines(self):
        base = {"project": "dv-moory",
                "selectors": ["tests/test_a.py", "tests/test_b.py"]}
        passed = runner.format_job(
            {**base, "status": "passed",
             "output": "test_a (t.T) ... ok\n\nRan 1 test in 0.5s\n\nOK\n"})
        self.assertEqual(
            passed["summary"],
            "✔ 1 passed in 0.5s — dv-moory, 2 test file(s)")
        failed = runner.format_job(
            {**base, "status": "failed", "output": SAMPLE})
        self.assertTrue(failed["summary"].startswith(
            "✖ 2 failed, 1 passed"), failed["summary"])
        self.assertIn("first:", failed["summary"])
        queued = runner.format_job({**base, "status": "queued"})
        self.assertIn("queued", queued["summary"])
        staging = runner.format_job({**base, "status": "staging"})
        self.assertIn("staging", staging["summary"])
        self.assertEqual(staging["next_action"], "poll test_job_status")
        error = runner.format_job(
            {**base, "status": "error", "error": "broker down"})
        self.assertIn("broker down", error["summary"])


class StagingTests(unittest.TestCase):
    def test_stage_excludes_git_secrets_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            (root / "tests").mkdir(parents=True)
            (root / "tests/test_a.py").write_text("x=1\n")
            (root / ".env").write_text("SECRET=1\n")
            (root / ".git").mkdir()
            (root / ".git/config").write_text("x")
            os.symlink("/etc/passwd", root / "link.py")
            dest = Path(tmp) / "staging"
            info = runner.stage_snapshot(
                root, ["tests/test_a.py", ".env", ".git/config", "link.py"],
                dest)
            self.assertEqual(info["files"], 1)
            self.assertTrue((dest / "tests/test_a.py").exists())
            self.assertFalse((dest / ".env").exists())
            self.assertEqual(len(info["fingerprint"]), 64)

    def test_stage_excludes_databases_backups_tokens_and_hash_is_stable(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir(parents=True)
            (root / "test_a.py").write_text("x=1\n")
            for name in ("app.db", "data.sqlite3", "old.bak",
                         "dump.dump", "api.token", ".netrc"):
                (root / name).write_text("secret\n")
            files = ["test_a.py", "app.db", "data.sqlite3", "old.bak",
                     "dump.dump", "api.token", ".netrc"]
            first = runner.stage_snapshot(root, files, Path(tmp) / "s1")
            second = runner.stage_snapshot(root, files, Path(tmp) / "s2")
            self.assertEqual(first["files"], 1)
            self.assertEqual(first["skipped"], 6)
            self.assertEqual(first["fingerprint"], second["fingerprint"])
            for name in files[1:]:
                self.assertFalse((Path(tmp) / "s1" / name).exists())



def fake_run_git(project, args, **kw):
    if args[0] == "status":
        return {"ok": True, "output": "", "error": ""}
    if "-s" in args:
        return {"ok": True,
                "output": "100644 " + "a" * 40 + " 0\ttests/test_a.py\x00",
                "error": ""}
    return {"ok": True, "output": "tests/test_a.py\x00", "error": ""}

class FakeBroker:
    def __init__(self):
        self.requests = []
        self.job = {"job_id": "b" * 32, "project": "demo",
                    "profile_id": "python-unit",
                    "selectors": ["tests/test_a.py"], "status": "passed",
                    "exit_code": 0, "output": SAMPLE, "snapshot": {"files": 2}}

    def request(self, payload, timeout=None):
        self.requests.append(payload)
        if payload["action"] == "cancel":
            return {"ok": True, "job": {**self.job, "status": "cancelled"}}
        if payload["action"] == "reserve":
            job = {**self.job, "status": "staging"}
            if getattr(self, "deduplicated", False):
                job["deduplicated"] = True
            return {"ok": True, "job": job}
        if payload["action"] == "attach":
            return {"ok": True, "job": {**self.job, "status": "queued"}}
        return {"ok": True, "job": self.job}


class ToolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        (root / "config").mkdir()
        (root / "logs").mkdir()
        repo = root / "repos/demo"
        (repo / "tests").mkdir(parents=True)
        (repo / "tests/test_a.py").write_text(
            "import unittest\nclass T(unittest.TestCase):\n"
            "    def test_a(self): pass\n")
        registry = {"demo": {
            "repo": "owner/demo", "branch": "main", "path": str(repo),
            "test_profiles": {"python-unit": tp.python_unit_profile(enabled=True)},
        }}
        (root / "config/projects.json").write_text(json.dumps(registry))
        with patch.dict(os.environ, {"MOORY_ROOT": str(root)}):
            spec = importlib.util.spec_from_file_location(
                "moory_runner_server", ROOT / "src/moory/server.py")
            cls.m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(cls.m)
        cls.root = root
        cls.repo = repo

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.fake = FakeBroker()
        self.m._broker_client = lambda: self.fake
        who = ident.Identity(agent_id="muse", auth_method="static_token",
                             scopes=["moory:read", "moory:execute"],
                             token_id="tok1")
        self.reset = ident.CURRENT_IDENTITY.set(who)

    def tearDown(self):
        ident.CURRENT_IDENTITY.reset(self.reset)

    def test_run_status_cancel_flow_and_audit(self):
        # git ls-files needs a repo; stub run_git for the listing only.
        original = self.m.run_git
        self.m.run_git = fake_run_git
        started = []
        original_start = self.m._start_staging_thread
        self.m._start_staging_thread = lambda *args: started.append(args)
        try:
            result = self.m.run_tests("demo", "python-unit",
                                      ["tests/test_a.py"])
        finally:
            self.m.run_git = original
            self.m._start_staging_thread = original_start
        # Submit returns at once with the job_id; staging is background.
        self.assertEqual(result["status"], "staging")
        self.assertEqual(result["job_id"], "b" * 32)
        self.assertEqual(len(started), 1)
        submit = self.fake.requests[0]
        self.assertEqual(submit["action"], "reserve")
        self.assertEqual(submit["identity"]["agent_id"], "muse")
        self.assertNotIn("argv", submit)
        # Running the background half stages and attaches.
        self.m.run_git = fake_run_git
        try:
            self.m._stage_and_attach(*started[0])
        finally:
            self.m.run_git = original
        self.assertEqual(self.fake.requests[-1]["action"], "attach")
        # Staging was cleaned after the broker copied it.
        staging = self.root / "state/test-staging"
        self.assertEqual(list(staging.iterdir()) if staging.exists() else [], [])
        status = self.m.test_job_status("b" * 32, detail="evidence")
        self.assertEqual(status["result"]["failed"], 1)
        cancelled = self.m.cancel_test_job("b" * 32)
        self.assertEqual(cancelled["status"], "cancelled")
        audit = (self.root / "logs/audit.jsonl").read_text()
        self.assertIn('"action": "run_tests"', audit)
        self.assertIn('"agent_id": "muse"', audit)
        self.assertIn('"action": "cancel_test_job"', audit)


    def test_deduplicated_reserve_starts_no_staging(self):
        # Retry with the same idempotency key: the broker returns
        # the original job and no snapshot work happens at all.
        self.fake.deduplicated = True
        original = self.m.run_git
        self.m.run_git = fake_run_git
        started = []
        original_start = self.m._start_staging_thread
        self.m._start_staging_thread = lambda *args: started.append(args)
        try:
            result = self.m.run_tests(
                "demo", "python-unit", ["tests/test_a.py"],
                idempotency_key="retry-key-1")
        finally:
            self.m.run_git = original
            self.m._start_staging_thread = original_start
            self.fake.deduplicated = False
        self.assertTrue(result["deduplicated"])
        self.assertEqual(started, [])
        reserve = self.fake.requests[0]
        self.assertEqual(reserve["action"], "reserve")
        self.assertEqual(len(reserve["request_fingerprint"]), 64)

    def test_disabled_profile_and_bad_selector_and_unknown_job(self):
        self.m.PROJECTS["demo"]["test_profiles"]["python-unit"]["enabled"] = False
        try:
            result = self.m.run_tests("demo", "python-unit", [])
            self.assertEqual(result["error_code"], "profile_disabled")
        finally:
            self.m.PROJECTS["demo"]["test_profiles"]["python-unit"]["enabled"] = True
        result = self.m.run_tests("demo", "python-unit", ["../test_x.py"])
        self.assertEqual(result["error_code"], "invalid_selector")
        result = self.m.test_job_status("not-a-job")
        self.assertEqual(result["error_code"], "invalid_argument")
        result = self.m.run_tests("nope", "python-unit", [])
        self.assertEqual(result["error_code"], "unknown_project")

    def test_missing_selector_and_selectors_required_fail_fast(self):
        original = self.m.run_git
        self.m.run_git = fake_run_git
        try:
            result = self.m.run_tests("demo", "python-unit",
                                      ["tests/test_missing.py"])
        finally:
            self.m.run_git = original
        self.assertEqual(result["error_code"], "invalid_selector")
        self.assertIn("test_missing.py", result["error"])
        self.assertEqual(self.fake.requests, [])
        profile = self.m.PROJECTS["demo"]["test_profiles"]["python-unit"]
        profile["selectors_required"] = True
        try:
            result = self.m.run_tests("demo", "python-unit", [])
        finally:
            profile["selectors_required"] = False
        self.assertEqual(result["error_code"], "selectors_required")
        self.assertEqual(self.fake.requests, [])

    def test_broker_unavailable_is_structured(self):
        def unavailable():
            raise runner.RunnerError("broker_unavailable", "broker is stopped")
        self.m._broker_client = unavailable
        result = self.m.test_job_status("b" * 32)
        self.assertEqual(result["error_code"], "broker_unavailable")

    def test_discoverability_and_scope(self):
        for name in ("run_tests", "test_job_status", "cancel_test_job"):
            self.assertIn(name, self.m.CORE_TOOLS)
            self.assertIn(name, self.m.TOOL_GROUPS["core"])
            self.assertEqual(self.m._required_scope(name), "moory:execute")
        caps = self.m.moory_capabilities()
        self.assertIn("moory:execute", caps["test_execution"])
        self.assertIn("run_tests", self.m.mcp.instructions)


if __name__ == "__main__":
    unittest.main()
