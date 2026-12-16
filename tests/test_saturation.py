"""Saturation/backpressure regression tests.

Live incident: under parallel review load on CPUQuota=25% every
tool returned persistent 504s and SIGTERM stop timed out into
SIGKILL. Root causes pinned here: result masking ran synchronously
on the event loop (twice per result), light tools were shed by the
in-flight cap filled with parked waiters, a disconnected client's
worker kept burning CPU after its admission slots were released,
and uvicorn graceful shutdown was unbounded.
"""
import asyncio
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src/moory"))


class SaturationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        (root / "config").mkdir(); (root / "logs").mkdir()
        (root / "config/projects.json").write_text("{}")
        with patch.dict(os.environ, {"MOORY_ROOT": str(root)}):
            spec = importlib.util.spec_from_file_location(
                "moory_saturation_server", ROOT / "src/moory/server.py")
            cls.m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(cls.m)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    @staticmethod
    def _payload(result):
        return json.loads(result.content[0].text)

    def test_sanitization_does_not_block_event_loop(self):
        # Masking a large result is CPU work; on the event loop it
        # stalls admission shedding, light tools and shutdown.
        real_safe = self.m._safe_payload
        slept = []
        sanitize_threads = []
        def slow_safe(value):
            # _safe_payload recurses through the module global;
            # sleep once, for the top-level payload only.
            if not slept:
                slept.append(1)
                sanitize_threads.append(threading.get_ident())
                time.sleep(0.8)
            return real_safe(value)
        async def scenario():
            lag = [0.0]
            stop = asyncio.Event()
            async def ticker():
                last = time.monotonic()
                while not stop.is_set():
                    await asyncio.sleep(0.01)
                    now = time.monotonic()
                    lag[0] = max(lag[0], now - last - 0.01)
                    last = now
            tick = asyncio.create_task(ticker())
            try:
                result = await self.m.mcp.call_tool(
                    "moory_capabilities", {})
            finally:
                stop.set()
                await tick
            return result, lag[0]
        with patch.object(self.m, "_safe_payload", slow_safe):
            result, lag = asyncio.run(scenario())
        self.assertFalse(result.is_error, result.content[0].text[:300])
        # Deterministic proof: masking ran off the loop thread.
        self.assertTrue(sanitize_threads)
        self.assertNotEqual(sanitize_threads[0],
                            threading.get_ident())
        self.assertLess(lag, 0.6,
                        f"event loop blocked {lag:.2f}s by masking")

    def test_light_tool_bypasses_inflight_cap(self):
        # Parked lock waiters fill the in-flight cap while doing no
        # work; a light read must still run (the global gate still
        # bounds execution), heavy/write excess sheds retryable.
        gate = self.m._INFLIGHT_GATE
        cap = self.m._MAX_INFLIGHT_CALLS
        acquired = [gate.acquire(blocking=False) for _ in range(cap)]
        self.assertTrue(all(acquired))
        try:
            light = asyncio.run(self.m.mcp.call_tool(
                "moory_capabilities", {}))
            self.assertFalse(light.is_error,
                             light.content[0].text[:300])
            heavy = asyncio.run(self.m.mcp.call_tool(
                "search_tracked_code",
                {"project": "dv-moory", "text": "x"}))
            self.assertEqual(self._payload(heavy)["error_code"],
                             "tool_busy")
            self.assertTrue(self._payload(heavy)["retryable"])
        finally:
            for _ in acquired:
                gate.release()

    def test_heavy_shed_fast_and_light_ok_under_heavy_load(self):
        gate = self.m._HEAVY_GATE
        acquired = []
        while gate.acquire(blocking=False):
            acquired.append(1)
        try:
            started = time.monotonic()
            heavy = asyncio.run(self.m.mcp.call_tool(
                "search_tracked_code",
                {"project": "dv-moory", "text": "x"}))
            elapsed = time.monotonic() - started
            self.assertEqual(self._payload(heavy)["error_code"],
                             "tool_busy")
            self.assertTrue(self._payload(heavy)["retryable"])
            self.assertLess(elapsed, 5.0)
            light = asyncio.run(self.m.mcp.call_tool(
                "moory_capabilities", {}))
            self.assertFalse(light.is_error,
                             light.content[0].text[:300])
        finally:
            for _ in acquired:
                gate.release()

    def test_cancelled_call_stops_worker_and_restores_gates(self):
        # Client disconnect must cooperatively stop the worker and
        # admission must stay accounted until it actually stops;
        # otherwise retries pile new work on top of abandoned work.
        self.m.PROJECTS["sat-demo"] = {"path": Path(self.tmp.name)}
        self.addCleanup(lambda: self.m.PROJECTS.pop("sat-demo", None))
        building = threading.Event()
        observed_cancel = threading.Event()
        release = threading.Event()
        def fake_inner(project, ref, deadline):
            building.set()
            while not release.is_set():
                check = getattr(self.m, "_cancel_requested", None)
                if check is not None and check():
                    observed_cancel.set()
                    break
                release.wait(0.01)
            return {"index": {"by_name": {}, "defs": [],
                              "parse_errors": []},
                    "meta": {"skipped": {"too_large": False}}}
        async def scenario():
            task = asyncio.create_task(self.m.mcp.call_tool(
                "find_symbol", {"project": "sat-demo", "name": "x"}))
            while not building.is_set():
                await asyncio.sleep(0.01)
            task.cancel()
            try:
                await asyncio.wait_for(task, 10)
            except asyncio.CancelledError:
                pass
            return task
        try:
            with patch.object(self.m, "_get_symbol_index_inner",
                              fake_inner):
                task = asyncio.run(scenario())
        finally:
            release.set()
        self.assertTrue(task.cancelled())
        self.assertTrue(observed_cancel.is_set(),
                        "worker never saw the cancellation")
        self.assertEqual(self.m._HEAVY_GATE.available(),
                         self.m._HEAVY_GATE._capacity)
        self.assertEqual(self.m._GLOBAL_GATE.available(),
                         self.m._GLOBAL_GATE._capacity)
        self.assertEqual(self.m._INFLIGHT_GATE.available(),
                         self.m._MAX_INFLIGHT_CALLS)

    def test_large_result_masked_once_not_twice(self):
        # structured_content and the text block carry the same dict;
        # masking both re-runs the scanner over the whole payload.
        repo = Path(self.tmp.name) / "repo-big"
        repo.mkdir()
        def git(*args):
            subprocess.run(["git", "-C", str(repo), *args],
                           check=True, capture_output=True)
        git("init", "-q", "-b", "main")
        git("config", "user.email", "t@t.t")
        git("config", "user.name", "t")
        body = "".join(
            f"value_{i} = 'ordinary code {i}'  # comment\n"
            for i in range(600))
        (repo / "big.py").write_text(body)
        git("add", "."); git("commit", "-qm", "init")
        self.m.PROJECTS["sat-big"] = {"path": repo}
        self.addCleanup(lambda: self.m.PROJECTS.pop("sat-big", None))
        real_mask = self.m._mask_sensitive_text
        large_calls = []
        def counting_mask(text):
            if len(text) > 8000:
                large_calls.append(len(text))
            return real_mask(text)
        with patch.object(self.m, "_mask_sensitive_text",
                          counting_mask):
            result = asyncio.run(self.m.mcp.call_tool(
                "read_tracked_file",
                {"project": "sat-big", "path": "big.py",
                 "maximum_lines": 500, "maximum_chars": 20000}))
        self.assertFalse(result.is_error, result.content[0].text[:300])
        # One mask of the source file in the worker plus one mask
        # of the result payload; not a second payload mask.
        self.assertLessEqual(len(large_calls), 2, large_calls)

    def test_uvicorn_shutdown_is_bounded(self):
        # TimeoutStopSec=20 in the unit: graceful shutdown must
        # finish well inside it instead of waiting forever on
        # stuck connections and dying by SIGKILL.
        captured = {}
        fake = types.ModuleType("uvicorn")
        fake.run = lambda app, **kwargs: captured.update(kwargs)
        with patch.dict(sys.modules, {"uvicorn": fake}):
            self.m.main()
        self.assertIn("timeout_graceful_shutdown", captured)
        self.assertLessEqual(captured["timeout_graceful_shutdown"], 10)
        self.assertIn("limit_concurrency", captured)
        self.assertLessEqual(captured["limit_concurrency"], 64)


if __name__ == "__main__":
    unittest.main()
