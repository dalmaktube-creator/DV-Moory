"""Package B: admission gate, mask cache, light search, symbol flight."""
import asyncio
import importlib.util
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src/moory"))


class AdmissionCacheTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        (root / "config").mkdir(); (root / "logs").mkdir()
        (root / "config/projects.json").write_text("{}")
        with patch.dict(os.environ, {"MOORY_ROOT": str(root)}):
            spec = importlib.util.spec_from_file_location(
                "moory_admission_server", ROOT / "src/moory/server.py")
            cls.m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(cls.m)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_mask_cache_identical_and_bounded(self):
        text = ("ordinary code line with no secrets at all\n" * 400)
        first = self.m._mask_sensitive_text_cached(text)
        second = self.m._mask_sensitive_text_cached(text)
        self.assertEqual(first, self.m._mask_sensitive_text(text))
        self.assertEqual(first, second)
        self.assertLessEqual(self.m._MASK_CACHE_BYTES,
                             self.m._MASK_CACHE_MAX_BYTES)
        secret = "moory_" + "a1b2c3d4_" + "x" * 43
        masked, spans = self.m._mask_sensitive_text_cached(
            text + secret + text)
        self.assertNotIn(secret, masked)
        self.assertTrue(spans)

    def test_heavy_gate_sheds_load_retryable(self):
        acquired = [self.m._HEAVY_GATE.acquire(blocking=False)
                    for _ in range(2)]
        self.assertTrue(all(acquired))
        try:
            result = asyncio.run(self.m.mcp.call_tool(
                "search_tracked_code",
                {"project": "dv-moory", "text": "x"}))
            self.assertTrue(result.is_error)
            payload = json.loads(result.content[0].text)
            self.assertEqual(payload["error_code"], "tool_busy")
            self.assertTrue(payload["retryable"])
        finally:
            for _ in acquired:
                self.m._HEAVY_GATE.release()

    def test_symbol_single_flight_lock_per_project(self):
        # Holding the project lock with a tiny deadline must yield a
        # retryable busy error, not duplicate parse work.
        with self.m._SYMBOL_BUILD_LOCKS_GUARD:
            lock = self.m._SYMBOL_BUILD_LOCKS.setdefault(
                "dv-moory", threading.Lock())
        lock.acquire()
        try:
            with patch.object(self.m, "_SYMBOL_DEADLINE_SECONDS", 0.05):
                result = self.m._get_symbol_index("dv-moory", "")
            self.assertEqual(result["error_code"], "symbol_busy")
            self.assertTrue(result["retryable"])
        finally:
            lock.release()

    def test_global_gate_sheds_and_releases_on_error(self):
        # Cap fits TasksMax=64 arithmetic (thread+git+2 readers
        # per git tool, plus up to 4 run_tests staging threads
        # outside the gate: 1 + 10*4 + 4*4 = 57 < 64); log tools
        # are heavy like other pile-ups.
        self.assertIn("inspect_ci_failure", self.m.HEAVY_TOOLS)
        self.assertIn("github_get_actions_log", self.m.HEAVY_TOOLS)
        acquired = [self.m._GLOBAL_GATE.acquire(blocking=False)
                    for _ in range(10)]
        self.assertTrue(all(acquired))
        try:
            result = asyncio.run(self.m.mcp.call_tool(
                "moory_capabilities", {}))
            self.assertTrue(result.is_error)
            payload = json.loads(result.content[0].text)
            self.assertEqual(payload["error_code"], "tool_busy")
            self.assertTrue(payload["retryable"])
        finally:
            for _ in acquired:
                self.m._GLOBAL_GATE.release()
        # After release the light tool works again: no leaked slot.
        result = asyncio.run(self.m.mcp.call_tool(
            "moory_capabilities", {}))
        self.assertFalse(result.is_error, result.content[0].text[:300])

    def test_mask_cache_counts_spans_and_is_concurrent_safe(self):
        secret = "moory_" + "a1b2c3d4_" + "x" * 43
        text = (secret + "\n") * 200  # >4k chars, 200 spans
        masked, spans = self.m._mask_sensitive_text_cached(text)
        self.assertNotIn(secret, masked)
        self.assertEqual(len(spans), 200)
        self.assertGreater(
            self.m._mask_cache_entry_size(masked, spans),
            # Real span cost ~248 bytes; accounting must not
            # undercount it or the 8MB cap holds ~23MB.
            len(masked.encode()) + 200 * 200)
        self.assertLessEqual(self.m._MASK_CACHE_BYTES,
                             self.m._MASK_CACHE_MAX_BYTES)
        errors = []
        def hammer(n):
            try:
                for i in range(30):
                    t = ("line %d %d ordinary\n" % (n, i)) * 300
                    got = self.m._mask_sensitive_text_cached(t)
                    assert got == self.m._mask_sensitive_text(t)
            except AssertionError as e:
                errors.append(e)
        threads = [threading.Thread(target=hammer, args=(n,))
                   for n in range(8)]
        for t in threads: t.start()
        for t in threads: t.join()
        self.assertEqual(errors, [])
        self.assertLessEqual(self.m._MASK_CACHE_BYTES,
                             self.m._MASK_CACHE_MAX_BYTES)

    def test_symbol_waiter_deadline_starts_after_wait(self):
        # Regression: deadline included queueing time, so a waiter
        # behind a near-deadline build timed out instead of using
        # the finished cache.
        import time as _time
        seen = {}
        def fake_inner(project, ref, deadline):
            seen["remaining"] = deadline - _time.monotonic()
            return {"index": {}, "meta": {}}
        with self.m._SYMBOL_BUILD_LOCKS_GUARD:
            lock = self.m._SYMBOL_BUILD_LOCKS.setdefault(
                "dv-moory", threading.Lock())
        lock.acquire()
        timer = threading.Timer(0.25, lock.release)
        try:
            with patch.object(self.m, "_SYMBOL_DEADLINE_SECONDS", 0.4), \
                    patch.object(self.m, "_get_symbol_index_inner",
                                 fake_inner):
                timer.start()
                result = self.m._get_symbol_index("dv-moory", "")
            self.assertIn("index", result)
            self.assertGreater(seen["remaining"], 0.3)
        finally:
            timer.cancel()
            if lock.locked():
                lock.release()

    def test_fingerprint_and_search_dirty_staged_untracked(self):
        import subprocess
        repo = Path(self.tmp.name) / "repo2"
        repo.mkdir()
        def git(*args):
            subprocess.run(["git", "-C", str(repo), *args],
                           check=True, capture_output=True)
        git("init", "-q", "-b", "main")
        git("config", "user.email", "t@t.t"); git("config", "user.name", "t")
        (repo / "a.py").write_text("needle = 1\n")
        (repo / "b.py").write_text("needle = 2\n")
        git("add", "."); git("commit", "-qm", "init")
        self.m.PROJECTS["dv-moory"] = {"path": repo}
        clean = self.m._repo_fingerprint("dv-moory", "")
        found = self.m.search_tracked_code("dv-moory", "needle")
        self.assertEqual(found["total_safe_matches"], 2)
        # Untracked files are not in the tracked result set and
        # must not invalidate pagination.
        (repo / "new.py").write_text("needle = 3\n")
        self.assertEqual(self.m._repo_fingerprint("dv-moory", ""), clean)
        # Unstaged edit changes fingerprint and search output.
        (repo / "a.py").write_text("needle = 10\n")
        dirty = self.m._repo_fingerprint("dv-moory", "")
        self.assertNotEqual(dirty, clean)
        found = self.m.search_tracked_code("dv-moory", "needle = 10")
        self.assertEqual(found["total_safe_matches"], 1)
        # Staging it changes the fingerprint again.
        git("add", "a.py")
        self.assertNotEqual(self.m._repo_fingerprint("dv-moory", ""), dirty)
        # Ref search sees committed content, not the worktree.
        found = self.m.search_tracked_code(
            "dv-moory", "needle = 1", ref="main")
        self.assertEqual(found["total_safe_matches"], 1)
        # Preverify batch is actually used for worktree previews:
        # many candidate files, one ls-files total in preverify.
        for i in range(6):
            (repo / f"f{i}.py").write_text("needle = 9\n")
        git("add", "."); git("commit", "-qm", "more")
        calls = []
        real_run_git = self.m.run_git
        def counting(project, args, **kw):
            calls.append(args[0])
            return real_run_git(project, args, **kw)
        with patch.object(self.m, "run_git", counting):
            found = self.m.search_tracked_code(
                "dv-moory", "needle", maximum_results=50)
        self.assertGreaterEqual(found["total_safe_matches"], 8)
        self.assertEqual(calls.count("ls-files"), 1, calls)

    def test_preverify_batch(self):
        import subprocess
        repo = Path(self.tmp.name) / "repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-q", "-b", "main", str(repo)],
                       check=True)
        (repo / "README.md").write_text("hi\n")
        subprocess.run(["git", "-C", str(repo), "add", "README.md"],
                       check=True)
        self.m.PROJECTS["dv-moory"] = {"path": repo}
        verified = self.m._preverify_tracked(
            "dv-moory", ["README.md", "no-such-file.md", ".env"], "")
        self.assertIn("README.md", verified)
        self.assertNotIn("no-such-file.md", verified)
        self.assertNotIn(".env", verified)
        # A pathspec-magic filename must not poison the batch.
        (repo / ":(badmagic)x.txt").write_text("needle = 3\n")
        subprocess.run(["git", "-C", str(repo), "add", "."],
                       check=True)
        verified = self.m._preverify_tracked(
            "dv-moory", ["README.md", ":(badmagic)x.txt"], "")
        self.assertIn("README.md", verified)
        self.assertIn(":(badmagic)x.txt", verified)
        found = self.m.search_tracked_code("dv-moory", "needle")
        self.assertEqual(found["unavailable_matches"], 0)

    def _make_repo(self, name, files):
        import subprocess
        repo = Path(self.tmp.name) / name
        repo.mkdir()
        def git(*args):
            subprocess.run(["git", "-C", str(repo), *args],
                           check=True, capture_output=True)
        git("init", "-q", "-b", "main")
        git("config", "user.email", "t@t.t")
        git("config", "user.name", "t")
        for path, text in files.items():
            (repo / path).write_text(text, encoding="utf-8")
        if files:
            git("add", "."); git("commit", "-qm", "init")
        self.m.PROJECTS["dv-moory"] = {"path": repo}
        return repo, git

    def test_unicode_tab_colon_paths_everywhere(self):
        # Fourth check: git quotes non-ASCII/tab paths unless -z is
        # used, and a:12:b.txt was parsed as path a line 12.
        names = ["café-فایل.txt", "tab\tname.txt", "a:12:b.txt"]
        self._make_repo("repo-unicode",
                        {name: "needle = 1\n" for name in names})
        found = self.m.search_tracked_code("dv-moory", "needle")
        self.assertEqual(found["total_safe_matches"], 3)
        self.assertEqual(found["unavailable_matches"], 0)
        for name in names:
            self.assertIn(name, found["output"])
        listed = self.m.list_tracked_files("dv-moory")
        for name in names:
            self.assertIn(name, listed["output"])
        read = self.m.read_tracked_file(
            "dv-moory", names[0], ref="main")
        self.assertIn("needle", read.get("content", ""))
        worker = self.m.worker_context(
            "dv-moory", operation="search", query="needle")
        self.assertEqual(worker["total_matches"], 3)
        self.assertEqual(
            {m["path"] for m in worker["matches"]}, set(names))
        # Multiline search text was several OR patterns in git grep.
        bad = self.m.search_tracked_code("dv-moory", "needle\nx")
        self.assertEqual(bad["error_code"], "invalid_argument")
        bad = self.m.worker_context(
            "dv-moory", operation="search", query="needle\nx")
        self.assertEqual(bad["error_code"], "invalid_argument")

    def test_fingerprint_ignores_branch_name_only_change(self):
        # Regression from the fingerprint speedup: --branch lines
        # made fetch/checkout of another branch at the same commit
        # stale pagination cursors for an identical result set.
        repo, git = self._make_repo(
            "repo-fingerprint", {"a.py": "needle = 1\n"})
        before = self.m._repo_fingerprint("dv-moory", "")
        git("checkout", "-qb", "other")
        self.assertEqual(
            self.m._repo_fingerprint("dv-moory", ""), before)
        (repo / "a.py").write_text("needle = 2\n")
        git("add", "."); git("commit", "-qm", "change")
        self.assertNotEqual(
            self.m._repo_fingerprint("dv-moory", ""), before)

    def test_worker_search_on_empty_repo(self):
        # Search needs neither HEAD nor the inventory.
        self._make_repo("repo-empty", {})
        worker = self.m.worker_context(
            "dv-moory", operation="search", query="needle")
        self.assertTrue(worker["ok"], worker)
        self.assertEqual(worker["total_matches"], 0)

    def test_dirty_symbol_bytes_capped_and_lock_dict_bounded(self):
        repo, _git = self._make_repo(
            "repo-dirty", {"a.py": "x = 1\n"})
        (repo / "a.py").write_text("x = '" + "y" * 5000 + "'\n")
        with patch.object(self.m, "SYMBOL_MAX_TOTAL_BYTES", 1000):
            result = self.m._get_symbol_index("dv-moory", "")
        self.assertEqual(result["error_code"], "index_too_large")
        # Invalid project names must not grow the lock dictionary.
        before = len(self.m._SYMBOL_BUILD_LOCKS)
        result = self.m._get_symbol_index("no-such-project-xyz", "")
        self.assertEqual(result["error_code"], "unknown_project")
        self.assertEqual(len(self.m._SYMBOL_BUILD_LOCKS), before)
        self.assertNotIn(
            "no-such-project-xyz", self.m._SYMBOL_BUILD_LOCKS)

    # --- Admission fairness: lock waiters must not hold slots ---
    def _register_queue_projects(self):
        for name in ("queue-demo", "queue-other"):
            self.m.PROJECTS[name] = {"path": Path(self.tmp.name)}
        self.addCleanup(lambda: [self.m.PROJECTS.pop(n, None) for n in
                                 ("queue-demo", "queue-other")])

    def _hold_project_lock(self, project):
        entered, release = threading.Event(), threading.Event()
        def hold():
            with self.m.project_lock(project):
                entered.set()
                release.wait(15)
        thread = threading.Thread(target=hold, daemon=True)
        thread.start()
        self.assertTrue(entered.wait(5))
        return release, thread

    @staticmethod
    def _payload(result):
        return json.loads(result.content[0].text)

    def test_project_lock_waiters_do_not_hold_admission_slots(self):
        # Stress: 1 writer holding the project lock + 12 waiters on
        # the same project. Before the fix the waiters filled all
        # 10 global slots (2 shed) and a light tool got tool_busy
        # although only the writer was doing work. Waiters must
        # park their slots, finish in FIFO order, and leak none.
        self._register_queue_projects()
        release, holder = self._hold_project_lock("queue-demo")
        order = []
        async def scenario():
            async def waiter(index):
                result = await self.m.mcp.call_tool(
                    "checkout_branch",
                    {"project": "queue-demo", "branch": "main"})
                order.append(index)
                return result
            tasks = []
            for index in range(12):
                tasks.append(asyncio.create_task(waiter(index)))
                await asyncio.sleep(0.05)
            await asyncio.sleep(0.5)
            # Another project and a light tool proceed meanwhile.
            other = await asyncio.wait_for(self.m.mcp.call_tool(
                "checkout_branch",
                {"project": "queue-other", "branch": "main"}), 5)
            light = await asyncio.wait_for(self.m.mcp.call_tool(
                "moory_capabilities", {}), 5)
            release.set()
            results = await asyncio.wait_for(
                asyncio.gather(*tasks), 15)
            return other, light, results
        try:
            other, light, results = asyncio.run(scenario())
        finally:
            release.set(); holder.join(5)
        self.assertNotEqual(
            self._payload(other).get("error_code"), "tool_busy")
        self.assertFalse(light.is_error, light.content[0].text[:300])
        for result in results:
            self.assertEqual(self._payload(result)["error_code"],
                             "confirmation_mismatch")
        self.assertEqual(order, list(range(12)))
        for gate, capacity in ((self.m._GLOBAL_GATE, 10),
                               (self.m._HEAVY_GATE, 2)):
            if hasattr(gate, "available"):
                self.assertEqual(gate.available(), capacity)
                self.assertEqual(gate.waiting(), 0)

    def test_symbol_waiters_do_not_hold_heavy_slots(self):
        # 1 symbol builder + 4 waiters on the same project must
        # not fill the heavy gate (cap 2): a heavy tool for
        # another project is admitted, waiters finish FIFO.
        self._register_queue_projects()
        building, release = threading.Event(), threading.Event()
        def fake_inner(project, ref, deadline):
            building.set()
            release.wait(15)
            return {"index": {"by_name": {}, "defs": [],
                              "parse_errors": [],
                              "skipped": {"too_large": False}},
                    "meta": {}}
        order = []
        async def scenario():
            async def waiter(index):
                result = await self.m.mcp.call_tool(
                    "find_symbol",
                    {"project": "queue-demo", "name": "thing"})
                order.append(index)
                return result
            builder = asyncio.create_task(waiter(-1))
            while not building.is_set():
                await asyncio.sleep(0.01)
            tasks = []
            for index in range(4):
                tasks.append(asyncio.create_task(waiter(index)))
                await asyncio.sleep(0.05)
            await asyncio.sleep(0.5)
            heavy = await asyncio.wait_for(self.m.mcp.call_tool(
                "search_tracked_code",
                {"project": "queue-other", "text": "x"}), 5)
            light = await asyncio.wait_for(self.m.mcp.call_tool(
                "moory_capabilities", {}), 5)
            release.set()
            results = await asyncio.wait_for(
                asyncio.gather(builder, *tasks), 15)
            return heavy, light, results
        try:
            with patch.object(self.m, "_get_symbol_index_inner",
                              fake_inner):
                release.set()
                single = asyncio.run(self.m.mcp.call_tool(
                    "find_symbol",
                    {"project": "queue-demo", "name": "thing"}))
                self.assertTrue(self._payload(single)["ok"],
                                single.content[0].text[:500])
                building.clear(); release.clear()
                heavy, light, results = asyncio.run(scenario())
        finally:
            release.set()
        self.assertNotEqual(
            self._payload(heavy).get("error_code"), "tool_busy")
        self.assertFalse(light.is_error, light.content[0].text[:300])
        for result in results:
            self.assertTrue(self._payload(result)["ok"],
                            result.content[0].text[:300])
        self.assertEqual(order, [-1, 0, 1, 2, 3])
        if hasattr(self.m._HEAVY_GATE, "available"):
            self.assertEqual(self.m._HEAVY_GATE.available(), 2)
            self.assertEqual(self.m._HEAVY_GATE.waiting(), 0)

    def test_parked_queue_is_bounded_for_tasksmax(self):
        # Parked waiters still occupy anyio pool threads, so the
        # total in-flight calls stay capped (TasksMax=64):
        # excess arrivals shed retryable instead of queueing
        # unbounded threads, and admitted waiters all complete.
        self._register_queue_projects()
        cap = getattr(self.m, "_MAX_INFLIGHT_CALLS", 14)
        release, holder = self._hold_project_lock("queue-demo")
        async def scenario():
            tasks = []
            for _ in range(20):
                tasks.append(asyncio.create_task(self.m.mcp.call_tool(
                    "checkout_branch",
                    {"project": "queue-demo", "branch": "main"})))
                # Let each waiter reach the lock queue and park
                # before the next admission decision.
                await asyncio.sleep(0.03)
            deadline = asyncio.get_event_loop().time() + 5
            while sum(t.done() for t in tasks) < 20 - cap:
                if asyncio.get_event_loop().time() > deadline:
                    break
                await asyncio.sleep(0.02)
            await asyncio.sleep(0.5)
            shed_while_held = sum(t.done() for t in tasks)
            light = await asyncio.wait_for(self.m.mcp.call_tool(
                "moory_capabilities", {}), 5)
            release.set()
            results = await asyncio.wait_for(
                asyncio.gather(*tasks), 15)
            return shed_while_held, light, results
        try:
            shed, light, results = asyncio.run(scenario())
        finally:
            release.set(); holder.join(5)
        self.assertEqual(shed, 20 - cap)
        self.assertEqual(
            self._payload(light)["error_code"], "tool_busy")
        codes = [self._payload(r)["error_code"] for r in results]
        self.assertEqual(codes.count("tool_busy"), 20 - cap)
        self.assertEqual(
            codes.count("confirmation_mismatch"), cap)
        # No leaked slot after the burst drains.
        result = asyncio.run(self.m.mcp.call_tool(
            "moory_capabilities", {}))
        self.assertFalse(result.is_error, result.content[0].text[:300])

    def test_fair_gate_fifo_and_no_barging(self):
        gate_cls = getattr(self.m, "_FairGate", None)
        self.assertIsNotNone(gate_cls, "fair FIFO gate missing")
        gate = gate_cls(1)
        self.assertTrue(gate.acquire(blocking=False))
        order = []
        def waiter(index):
            gate.acquire()
            order.append(index)
            gate.release()
        threads = []
        for index in range(3):
            thread = threading.Thread(target=waiter, args=(index,))
            thread.start(); threads.append(thread)
            deadline = threading.Event()
            while gate.waiting() < index + 1:
                self.assertFalse(deadline.wait(0.01))
        # A newcomer may not barge ahead of the queued waiters,
        # even in the instant a slot is released to the head.
        gate.release()
        self.assertFalse(gate.acquire(blocking=False))
        for thread in threads:
            thread.join(5)
            self.assertFalse(thread.is_alive())
        self.assertEqual(order, [0, 1, 2])
        self.assertEqual(gate.available(), 1)
        self.assertEqual(gate.waiting(), 0)
        # Over-release is a leak bug and must stay loud.
        with self.assertRaises(ValueError):
            gate.release()


if __name__ == "__main__":
    unittest.main()
