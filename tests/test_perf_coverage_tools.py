"""Unit tests for scripts/perf_bench.py and scripts/coverage_report.py.

Logic only, no timing assertions: budgets are enforced by the bench
step in CI against measured baselines, and a wall-clock assert here
would be exactly the flake those budgets are sized to avoid.
"""
import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_script(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


perf = load_script("perf_bench")
coverage = load_script("coverage_report")


class PerfBenchTests(unittest.TestCase):
    def test_fixtures_are_deterministic_and_sized(self):
        self.assertEqual(perf.mask_fixture(), perf.mask_fixture())
        self.assertGreater(len(perf.mask_fixture()), 150_000)
        records = perf.search_records()
        self.assertEqual(len(records), 20_000)
        self.assertTrue(all(r.count("\x00") == 2 for r in records[:50]))
        texts = perf.symbol_texts()
        self.assertEqual(len(texts), 60)
        self.assertIn("def func_3_7(x):", texts["pkg/mod3.py"])

    def test_budgets_cover_exactly_the_benches(self):
        # Names are duplicated here on purpose: renaming a bench
        # without recalibrating its budget must fail loudly.
        self.assertEqual(set(perf.BUDGETS_MS), {
            "mask_200kb", "search_parse_20k", "symbol_index_60_files",
            "repo_map_render", "admission_park_resume_2k",
        })
        for budget in perf.BUDGETS_MS.values():
            # None = report-only while calibrating on CI; a set
            # budget must be a positive number.
            if budget is not None:
                self.assertIsInstance(budget, (int, float))
                self.assertGreater(budget, 0)

    def test_check_budgets_flags_only_overruns(self):
        budgets = {"a": 10.0, "b": None, "c": 5.0}
        over = perf.check_budgets({"a": 9.0, "b": 999.0, "c": 5.1},
                                  budgets)
        self.assertEqual(over, [("c", 5.1, 5.0)])
        self.assertEqual(perf.check_budgets({"a": 10.0}, budgets), [])


class CoverageReportTests(unittest.TestCase):
    def test_executable_lines_skip_comments_and_blanks(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mod.py"
            path.write_text("# comment\n\nx = 1\n\ndef f():\n"
                            "    return x\n")
            lines = coverage.executable_lines(path)
        self.assertIn(3, lines)
        self.assertIn(5, lines)
        self.assertIn(6, lines)
        self.assertNotIn(1, lines)
        self.assertNotIn(2, lines)

    def test_summarize_totals_and_percent(self):
        rows = coverage.summarize(
            {"a.py": {1, 2, 3, 4}, "b.py": {1, 2}},
            {"a.py": {1, 2}, "b.py": {1, 2, 99}})
        self.assertEqual(rows["a.py"], (2, 4, 50.0))
        self.assertEqual(rows["b.py"], (2, 2, 100.0))
        self.assertEqual(rows["TOTAL"][:2], (4, 6))
        self.assertAlmostEqual(rows["TOTAL"][2], 66.667, places=2)

    def test_collector_records_executed_lines_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mod.py"
            path.write_text("x = 1\ny = x + 1\nz = 3\n")
            collector = coverage.Collector({str(path): "mod.py"})

            def run_two_lines():
                code = compile("x = 1\ny = x + 1\n", str(path), "exec")
                exec(code, {})

            collector.run(run_two_lines)
        self.assertEqual(collector.covered["mod.py"], {1, 2})


if __name__ == "__main__":
    unittest.main()
