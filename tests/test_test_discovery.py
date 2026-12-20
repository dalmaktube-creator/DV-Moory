"""Guard: every test file must run in CI via auto-discovery.

Regression: scripts/test.sh hand-listed files and silently orphaned
8 of them (95 tests: update, healthcheck, lab queue, repo ownership
and transfer gates). Discovery is the contract now; this test fails
if test.sh goes back to a manual list or a test file is excluded.

Double-check hardening: discovery alone is not proof a file runs
anything -- a test_*.py with no TestCase and no top-level asserts
imports cleanly and contributes zero tests. Every file must either
define TestCase test methods or be an explicit script-style file
(top-level asserts executed at import). Test files outside tests/
must be enumerated here with their CI entry point.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT_STYLE = {"test_runtime_security.py", "test_static_security.py"}
OUTSIDE_TESTS = {"desktop-worker/tests/test_signed_exec.py", "desktop-worker/tests/test_desktop_input.py", "desktop-worker/tests/test_desktop_fast.py", "desktop-worker/tests/test_live_client.py", "desktop-worker/tests/test_worker_settings.py", "desktop-worker/tests/test_desktop_freeze.py"}
# Production modules that happen to be named test_*.py; enumerated
# explicitly so a new test file under src/ cannot hide behind a
# blanket src/ exemption and silently never run.
PRODUCTION_TEST_MODULES = {
    "src/moory/test_activation.py",
    "src/moory/test_broker.py",
    "src/moory/test_profiles.py",
    "src/moory/test_runner.py",
}


def contributes_tests(path: Path) -> bool:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    # Top-level only: a TestCase nested in a function or under
    # `if False:` is never collected by discover.
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            bases = [ast.unparse(b) for b in node.bases]
            names = {b.rsplit(".", 1)[-1] for b in bases}
            if names & {"TestCase", "IsolatedAsyncioTestCase"}:
                kinds = (ast.FunctionDef, ast.AsyncFunctionDef) \
                    if "IsolatedAsyncioTestCase" in names \
                    else (ast.FunctionDef,)
                if any(isinstance(n, kinds)
                       and n.name.startswith("test_")
                       for n in node.body):
                    return True
    # Script-style files must still contain top-level asserts;
    # emptying one must fail the guard, not pass by basename.
    if path.name not in SCRIPT_STYLE:
        return False
    # Only asserts that actually execute at import count: a dead
    # assert under `if False:`, `if __name__ == "__main__":` or a
    # swallowed `except AssertionError: pass` runs nothing under
    # discover and must not satisfy the guard.
    def live(body) -> bool:
        for node in body:
            if isinstance(node, ast.Assert):
                return True
            if isinstance(node, ast.If):
                test = node.test
                if isinstance(test, ast.Constant):
                    if live(node.body if test.value else node.orelse):
                        return True
                elif "__main__" in ast.unparse(test):
                    if live(node.orelse):
                        return True
                continue
            if isinstance(node, ast.Try):
                swallowed = any(
                    handler.type is None
                    or "AssertionError" in ast.unparse(handler.type)
                    or "Exception" in ast.unparse(handler.type)
                    for handler in node.handlers)
                if not swallowed and live(node.body):
                    return True
                if live(node.finalbody):
                    return True
                continue
            if isinstance(node, (ast.With, ast.For, ast.AsyncFor)):
                if live(node.body):
                    return True
                continue
            if isinstance(node, ast.While):
                if not (isinstance(node.test, ast.Constant)
                        and not node.test.value) and live(node.body):
                    return True
                continue
        return False
    return live(tree.body)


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
        # Recursive: a nested tests/sub/test_x.py without a package
        # is not discovered and must fail here, not orphan silently.
        files = sorted((ROOT / "tests").rglob("test_*.py"))
        self.assertGreaterEqual(len(files), 40)
        for path in files:
            self.assertEqual(
                path.parent, ROOT / "tests",
                f"{path.relative_to(ROOT)} is nested; discover "
                "only runs top-level tests/test_*.py")
        # The *_test.py suffix style is never discovered either.
        suffix = [p.relative_to(ROOT).as_posix()
                  for p in ROOT.rglob("*_test.py")]
        self.assertEqual(suffix, [])

    def test_every_test_file_contributes_tests(self):
        for path in sorted((ROOT / "tests").glob("test_*.py")):
            self.assertTrue(
                contributes_tests(path),
                f"{path.name} would import but run zero tests")

    def test_guard_rejects_empty_test_file(self):
        # Negative probe: the guard itself must fail on an orphan.
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            orphan = Path(tmp) / "test_orphan_probe.py"
            orphan.write_text("def helper():\n    assert False\n")
            self.assertFalse(contributes_tests(orphan))
            real = Path(tmp) / "test_real_probe.py"
            real.write_text(
                "import unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_x(self):\n        pass\n")
            self.assertTrue(contributes_tests(real))
            for name, body in (
                ("test_runtime_security.py", "# emptied\n"),
                ("test_nested_probe.py",
                 "import unittest\ndef make():\n"
                 "    class T(unittest.TestCase):\n"
                 "        def test_x(self): pass\n"),
                ("test_async_probe.py",
                 "import unittest\nclass T(unittest.TestCase):\n"
                 "    async def test_x(self): pass\n"),
            ):
                probe = Path(tmp) / name
                probe.write_text(body)
                self.assertFalse(contributes_tests(probe), name)
            # Dead asserts in a script-style file run nothing.
            for body in (
                "if False:\n    assert False\n",
                "if __name__ == '__main__':\n    assert False\n",
                "try:\n    assert False\n"
                "except AssertionError:\n    pass\n",
            ):
                probe = Path(tmp) / "test_runtime_security.py"
                probe.write_text(body)
                self.assertFalse(contributes_tests(probe), body)
            probe.write_text("assert True\n")
            self.assertTrue(contributes_tests(probe))

    def test_no_unlisted_test_files_outside_tests_dir(self):
        found = set()
        for path in ROOT.rglob("test_*.py"):
            rel = path.relative_to(ROOT).as_posix()
            if rel.startswith("tests/") \
                    or rel in PRODUCTION_TEST_MODULES:
                continue
            found.add(rel)
        self.assertEqual(found, OUTSIDE_TESTS)
        workflow = (ROOT / ".github/workflows/lab-worker-windows.yml")
        self.assertIn("desktop-worker/tests", workflow.read_text())


if __name__ == "__main__":
    unittest.main()
