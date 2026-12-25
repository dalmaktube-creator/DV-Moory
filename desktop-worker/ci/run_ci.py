#!/usr/bin/env python3
"""One-job VM CI: run the suite once, return one structured result.

The controller sends ONE signed job; this script syncs nothing itself
(sync is the same job's first step), runs pytest with xdist, and prints a
single JSON line: pass/fail/total/duration plus failing test names and
their tracebacks. No follow-up jobs to read errors separately.
"""
from __future__ import annotations
import argparse, json, re, subprocess, sys, time

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cwd", default=".")
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--dist", default="loadfile")
    ap.add_argument("extra", nargs="*")
    a = ap.parse_args()
    cmd = [sys.executable, "-m", "pytest", "-q", "--tb=short", "-rf",
           "-n", str(a.workers), "--dist", a.dist, *a.extra]
    t0 = time.time()
    p = subprocess.run(cmd, cwd=a.cwd, capture_output=True, text=True)
    dur = round(time.time() - t0, 1)
    out = p.stdout + p.stderr
    m = re.search(r"(\d+) passed", out); passed = int(m.group(1)) if m else 0
    m = re.search(r"(\d+) failed", out); failed = int(m.group(1)) if m else 0
    m = re.search(r"(\d+) error", out); errors = int(m.group(1)) if m else 0
    m = re.search(r"(\d+) skipped", out); skipped = int(m.group(1)) if m else 0
    failing = re.findall(r"^(?:FAILED|ERROR) (\S+)", out, re.M)
    # Traceback sections between the FAILURES header and short summary.
    tb = ""
    if "FAILURES" in out:
        tb = out.split("FAILURES", 1)[1].split("short test summary", 1)[0]
    result = {"ok": p.returncode == 0, "passed": passed, "failed": failed,
              "errors": errors, "skipped": skipped,
              "total": passed + failed + errors + skipped,
              "duration_s": dur, "failing": failing[:50],
              "tracebacks": tb[-60000:]}
    print(json.dumps(result, ensure_ascii=False))
    return p.returncode

if __name__ == "__main__":
    raise SystemExit(main())
