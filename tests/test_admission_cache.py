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


if __name__ == "__main__":
    unittest.main()
