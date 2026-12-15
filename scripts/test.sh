#!/usr/bin/env bash
set -Eeuo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
bash -n "$ROOT/install.sh" "$ROOT"/scripts/*.sh "$ROOT/scripts/moory" "$ROOT/scripts/moory-setup"
python3 -m py_compile "${ROOT}/src/moory/server.py"
# Auto-discover every test file: a hand-maintained list silently
# orphaned 8 files (95 tests, incl. update/health/transfer gates).
# tests/test_test_discovery.py guards this contract.
PYTHONPATH="$ROOT/src${PYTHONPATH:+:$PYTHONPATH}" \
  python3 -m unittest discover -s "$ROOT/tests" -p "test_*.py"
echo "All tests passed"
