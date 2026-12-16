#!/usr/bin/env python3
"""Lightweight performance-regression bench for Moory's hot paths.

Stdlib only, synthetic deterministic fixtures, no git/network/server:
the CPU-bound Python work behind search result parsing, read masking,
symbol indexing, repo_map rendering and admission park/resume.

Each bench reports the best (minimum) per-op time over several rounds,
which is stable against CI noise. Budgets are deliberately several
times the measured CI baseline: the goal is catching multi-x
regressions (an accidental quadratic, a lost cache), not policing
few-percent wobble, so a healthy run must never flake.

Usage: python3 scripts/perf_bench.py [--check]
Without --check it only reports. With --check it exits 1 when a bench
exceeds its budget (budgets of None are report-only, used while
calibrating on a new runner class).
"""
import argparse
import os
import sys
import tempfile
import time
from collections import OrderedDict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Budgets in milliseconds per op, calibrated 2026-12-16 from two
# real CI runs (49920988272, 49921009155; best-of-5-rounds, run to
# run spread under 9%): mask 90.5-90.8, search_parse 4.4-4.8,
# symbol_index 95.1-100.5, repo_map 0.78-0.82, admission 6.7-6.9.
# Budgets are ~4x the measured baseline (repo_map ~5x, sub-ms), so
# only a multi-x regression trips them, never CI noise.
BUDGETS_MS = {
    "mask_200kb": 360.0,
    "search_parse_20k": 20.0,
    "symbol_index_60_files": 400.0,
    "repo_map_render": 4.0,
    "admission_park_resume_2k": 28.0,
}

ROUNDS = 5


def _load_server():
    sys.path.insert(0, str(ROOT / "src"))
    if "MOORY_ROOT" not in os.environ:
        tmp = tempfile.mkdtemp(prefix="moory-bench-")
        Path(tmp, "config").mkdir()
        Path(tmp, "logs").mkdir()
        Path(tmp, "config", "projects.json").write_text("{}")
        os.environ["MOORY_ROOT"] = tmp
    from moory import server
    return server


def mask_fixture() -> str:
    lines = [
        f"def handler_{i}(request, value={i}): return compute(request, value * {i % 97})"
        for i in range(4000)
    ]
    return "\n".join(lines) + "\n"


def search_records() -> list:
    return [
        f"src/pkg/mod{i % 50}.py\x00{i + 1}\x00def handler_{i}(): return {i}"
        for i in range(20000)
    ]


def symbol_texts() -> dict:
    texts = {}
    for f in range(60):
        body = [f"CONST_{f} = {f}"]
        for j in range(40):
            body.append(f"def func_{f}_{j}(x):")
            body.append(f"    return helper_{f}(x) + {j}")
        body.append(f"def helper_{f}(x):")
        body.append("    return x + 1")
        body.append(f"class Service_{f}:")
        body.append("    def run(self):")
        body.append(f"        return func_{f}_0(1)")
        texts[f"pkg/mod{f}.py"] = "\n".join(body) + "\n"
    return texts


def build_benches(server):
    """Return {name: (callable, reps_per_round)}; fixtures built once."""
    text = mask_fixture()
    records = search_records()
    texts = symbol_texts()
    index, _stats = server._index_from_texts(texts, OrderedDict())

    def mask():
        server._mask_sensitive_text(text)

    def search_parse():
        for record in records:
            server._parse_grep_sink(record)

    def symbol_index():
        server._index_from_texts(texts, OrderedDict())

    def repo_map_render():
        server._render_repo_map(index, "", 6000)

    def admission():
        gates = [server._FairGate(2), server._FairGate(10)]
        for gate in gates:
            assert gate.acquire(blocking=False)
        handle = server._AdmissionHandle(gates)
        for _ in range(2000):
            handle.park()
            handle.resume()
        handle.release_all()

    return {
        "mask_200kb": (mask, 3),
        "search_parse_20k": (search_parse, 3),
        "symbol_index_60_files": (symbol_index, 2),
        "repo_map_render": (repo_map_render, 20),
        "admission_park_resume_2k": (admission, 2),
    }


def time_bench(fn, reps: int, rounds: int = ROUNDS) -> float:
    """Best per-op milliseconds over `rounds` rounds (min is noise-robust)."""
    fn()  # warmup: caches, lazy imports, allocator arenas
    best = float("inf")
    for _ in range(rounds):
        start = time.perf_counter()
        for _ in range(reps):
            fn()
        best = min(best, (time.perf_counter() - start) / reps)
    return best * 1000.0


def check_budgets(results: dict, budgets: dict) -> list:
    """Return [(name, ms, budget)] for benches over budget."""
    over = []
    for name, ms in results.items():
        budget = budgets.get(name)
        if budget is not None and ms > budget:
            over.append((name, ms, budget))
    return over


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="exit 1 if a bench exceeds its budget")
    args = parser.parse_args(argv)
    server = _load_server()
    benches = build_benches(server)
    results = {}
    print(f"{'bench':<28} {'best ms/op':>12} {'budget ms':>12}")
    for name, (fn, reps) in benches.items():
        ms = time_bench(fn, reps)
        results[name] = ms
        budget = BUDGETS_MS.get(name)
        print(f"{name:<28} {ms:>12.3f} "
              f"{budget if budget is not None else 'report-only':>12}")
    over = check_budgets(results, BUDGETS_MS)
    for name, ms, budget in over:
        print(f"PERF REGRESSION: {name} {ms:.3f} ms/op > budget "
              f"{budget} ms/op", file=sys.stderr)
    if args.check and over:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
