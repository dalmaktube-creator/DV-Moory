#!/usr/bin/env python3
"""Line-coverage report for src/moory, stdlib only.

Runs the unittest suite in-process under sys.monitoring (Python 3.12+,
the CI test job) and reports per-file line coverage. Each executable
line fires at most one event: the callback records it and returns
DISABLE, so overhead stays small and the suite runs once, not twice.
On older Pythons a sys.settrace fallback gives the same report more
slowly (developer use; CI's test job is pinned to 3.12).

Scope, honestly: only code executed in this process counts. Lines run
only inside subprocesses the tests spawn are reported uncovered, so
the percentage is a floor for true coverage, comparable run to run
because the method is fixed. The optional --fail-under floor is set
from the measured value with margin, to catch a real drop (a test
file silently orphaned, a module losing its tests), not noise.

Usage: python3 scripts/coverage_report.py [--fail-under PERCENT]
Exit code: 1 if tests fail or coverage is under the floor.
"""
import argparse
import json
import os
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "moory"


def executable_lines(path: Path) -> set:
    """Line numbers that can execute, from the compiled code objects."""
    code = compile(path.read_bytes(), str(path), "exec",
                   dont_inherit=True)
    lines = set()
    stack = [code]
    while stack:
        current = stack.pop()
        for _start, _end, lineno in current.co_lines():
            if lineno is not None:
                lines.add(lineno)
        stack.extend(c for c in current.co_consts
                     if hasattr(c, "co_lines"))
    return lines


def summarize(executable: dict, covered: dict) -> dict:
    """{relpath: (covered, executable, percent)} plus a TOTAL row."""
    rows = {}
    total_cov = total_exe = 0
    for name in sorted(executable):
        exe = executable[name]
        cov = len(exe & covered.get(name, set()))
        total_cov += cov
        total_exe += len(exe)
        rows[name] = (cov, len(exe),
                      100.0 * cov / len(exe) if exe else 100.0)
    rows["TOTAL"] = (total_cov, total_exe,
                     100.0 * total_cov / total_exe if total_exe else 100.0)
    return rows


class Collector:
    """Record covered lines for target files, once per line."""

    def __init__(self, targets: dict):
        # targets: {absolute filename: relpath}
        self.targets = targets
        self.covered = {rel: set() for rel in targets.values()}
        self.method = "none"

    def run(self, fn):
        if hasattr(sys, "monitoring"):
            return self._run_monitoring(fn)
        return self._run_settrace(fn)

    def _run_monitoring(self, fn):
        mon = sys.monitoring
        tool_id = next((i for i in range(6)
                        if mon.get_tool(i) is None), None)
        if tool_id is None:
            return self._run_settrace(fn)
        self.method = "sys.monitoring"
        targets, covered = self.targets, self.covered

        def on_line(code, lineno):
            rel = targets.get(code.co_filename)
            if rel is not None:
                covered[rel].add(lineno)
            # One event per location is enough for line coverage;
            # disabling keeps suite overhead near zero after first hit.
            return mon.DISABLE

        mon.use_tool_id(tool_id, "moory-coverage")
        try:
            mon.register_callback(tool_id, mon.events.LINE, on_line)
            mon.set_events(tool_id, mon.events.LINE)
            return fn()
        finally:
            mon.set_events(tool_id, 0)
            mon.register_callback(tool_id, mon.events.LINE, None)
            mon.free_tool_id(tool_id)

    def _run_settrace(self, fn):
        self.method = "sys.settrace (fallback)"
        targets, covered = self.targets, self.covered

        def local(frame, event, _arg):
            if event == "line":
                rel = targets.get(frame.f_code.co_filename)
                if rel is not None:
                    covered[rel].add(frame.f_lineno)
            return local

        def global_trace(frame, event, _arg):
            if frame.f_code.co_filename in targets:
                return local
            return None

        sys.settrace(global_trace)
        try:
            return fn()
        finally:
            sys.settrace(None)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fail-under", type=float, default=0.0,
                        help="minimum TOTAL percent (0 = report only)")
    args = parser.parse_args(argv)

    files = sorted(SRC.glob("*.py"))
    targets = {str(p): f"src/moory/{p.name}" for p in files}
    executable = {targets[str(p)]: executable_lines(p) for p in files}

    sys.path.insert(0, str(ROOT / "src"))
    loader = unittest.TestLoader()
    suite = loader.discover(str(ROOT / "tests"), pattern="test_*.py",
                            top_level_dir=str(ROOT / "tests"))
    collector = Collector(targets)
    start = time.perf_counter()
    result = collector.run(
        lambda: unittest.TextTestRunner(verbosity=1).run(suite))
    elapsed = time.perf_counter() - start

    rows = summarize(executable, collector.covered)
    print(f"\nCoverage ({collector.method}, in-process only; "
          f"{result.testsRun} tests in {elapsed:.1f}s)")
    print(f"{'file':<36} {'covered':>8} {'lines':>8} {'percent':>8}")
    for name, (cov, exe, pct) in rows.items():
        print(f"{name:<36} {cov:>8} {exe:>8} {pct:>7.1f}%")
    total_pct = rows["TOTAL"][2]
    print("coverage-json: " + json.dumps({
        "method": collector.method, "tests_run": result.testsRun,
        "elapsed_seconds": round(elapsed, 1),
        "total_percent": round(total_pct, 2),
        "files": {k: round(v[2], 2) for k, v in rows.items()},
    }, sort_keys=True))
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write("## Coverage (in-process, stdlib)\n\n"
                     "| file | covered | lines | percent |\n"
                     "|---|---:|---:|---:|\n")
            for name, (cov, exe, pct) in rows.items():
                fh.write(f"| {name} | {cov} | {exe} | {pct:.1f}% |\n")
    if not result.wasSuccessful():
        print("TESTS FAILED", file=sys.stderr)
        return 1
    if total_pct < args.fail_under:
        print(f"COVERAGE DROP: {total_pct:.1f}% < floor "
              f"{args.fail_under}%", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
