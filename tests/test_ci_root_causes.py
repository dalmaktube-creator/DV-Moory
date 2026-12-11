"""Phase 1b CI root-cause summary fixtures (pure parser)."""
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "src/moory/server.py"

PYTEST_LOG = """[test.txt] 2026-12-11T10:00:00.0000000Z ____ test_total ____
[test.txt] 2026-12-11T10:00:01.0000000Z E       assert 3 == 4
[test.txt] 2026-12-11T10:00:02.0000000Z tests/test_app.py:42: AssertionError
[test.txt] 2026-12-11T10:00:03.0000000Z FAILED tests/test_app.py::test_total - assert 3 == 4
[test.txt] 2026-12-11T10:00:04.0000000Z ##[error]Process completed with exit code 1.
"""

GRADLE_LOG = """[build.txt] 2026-12-11T10:00:00.0000000Z e: file:///home/runner/work/app/app/src/main/java/com/x/Main.kt:12:34 Unresolved reference: foo
[build.txt] 2026-12-11T10:00:01.0000000Z > Task :app:compileDebugKotlin FAILED
[build.txt] 2026-12-11T10:00:02.0000000Z * What went wrong:
[build.txt] 2026-12-11T10:00:03.0000000Z Execution failed for task ':app:compileDebugKotlin'.
[build.txt] 2026-12-11T10:00:04.0000000Z > Compilation error. See log for more details
[build.txt] 2026-12-11T10:00:05.0000000Z BUILD FAILED in 42s
"""

JAVA_LOG = "[build.txt] 2026-12-11T10:00:00.0000000Z /home/runner/work/app/src/main/java/com/x/Foo.java:7: error: cannot find symbol\n"
UNKNOWN_LOG = "[x.txt] 2026-12-11T10:00:00.0000000Z something exploded with a fatal error\n"


class CiRootCauses(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        (root / "config").mkdir()
        (root / "logs").mkdir()
        (root / "config/projects.json").write_text("{}")
        with patch.dict(os.environ, {"MOORY_ROOT": str(root)}):
            spec = importlib.util.spec_from_file_location("moory_ci_test", SOURCE)
            cls.m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(cls.m)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_pytest_cause(self):
        result = self.m._ci_root_causes(PYTEST_LOG)
        self.assertEqual(len(result["root_causes"]), 1)
        cause = result["root_causes"][0]
        self.assertEqual(cause["parser"], "pytest")
        self.assertEqual(cause["confidence"], "high")
        self.assertIn("assert 3 == 4", cause["message"])
        self.assertTrue(PYTEST_LOG[cause["evidence_offset"]:].startswith("[test.txt]"))
        self.assertLessEqual(result["summary_chars"], 3000)

    def test_kotlin_cause_suppresses_gradle_wrappers(self):
        result = self.m._ci_root_causes(GRADLE_LOG)
        self.assertEqual(len(result["root_causes"]), 1)
        cause = result["root_causes"][0]
        self.assertEqual(cause["parser"], "kotlin_compile")
        self.assertEqual(cause["line"], 12)
        self.assertEqual(cause["column"], 34)
        self.assertIn("Main.kt", cause["file"])

    def test_java_and_unknown(self):
        java = self.m._ci_root_causes(JAVA_LOG)
        self.assertEqual(java["root_causes"][0]["parser"], "java_compile")
        unknown = self.m._ci_root_causes(UNKNOWN_LOG)
        self.assertEqual(unknown["root_causes"][0]["parser"], "generic")
        self.assertEqual(unknown["root_causes"][0]["confidence"], "low")

    def test_budget_and_max_three(self):
        log = "".join(
            f"[t.txt] 2026-12-11T10:00:0{i}.0000000Z FAILED tests/test_{i}.py::test_{i} - {'x' * 500}\n"
            for i in range(6))
        result = self.m._ci_root_causes(log)
        self.assertLessEqual(len(result["root_causes"]), 3)
        self.assertLessEqual(result["summary_chars"], 3000)
        self.assertGreaterEqual(result["causes_omitted"], 3)


if __name__ == "__main__":
    unittest.main()
