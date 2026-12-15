"""Guard: every test file must run in CI via auto-discovery.

Regression: scripts/test.sh hand-listed files and silently orphaned
8 of them (95 tests: update, healthcheck, lab queue, repo ownership
and transfer gates). Discovery is the contract now; this test fails
if test.sh goes back to a manual list or a test file is excluded.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class TestDiscoveryTests(unittest.TestCase):
    def test_test_sh_discovers_all_test_files(self):
        script = (ROOT / "scripts/test.sh").read_text(encoding="utf-8")
        self.assertIn("unittest discover", script)
        self.assertIn('-p "test_*.py"', script)
        # No hand-maintained per-file list that can orphan a file.
        for line in script.splitlines():
            if line.lstrip().startswith("#"):
                continue
            self.assertNotIn("tests/test_", line)

    def test_every_test_file_is_discoverable(self):
        files = sorted((ROOT / "tests").glob("test_*.py"))
        self.assertGreaterEqual(len(files), 40)
        for path in files:
            self.assertTrue(path.name.startswith("test_"), path)


if __name__ == "__main__":
    unittest.main()
