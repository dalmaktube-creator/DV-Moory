#!/usr/bin/env bash
set -Eeuo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
bash -n "$ROOT/install.sh" "$ROOT"/scripts/*.sh "$ROOT/scripts/moory" "$ROOT/scripts/moory-setup"
python3 -m py_compile "${ROOT}/src/moory/server.py"
python3 "${ROOT}/tests/test_static_security.py"
python3 "${ROOT}/tests/test_runtime_security.py"
python3 "${ROOT}/tests/test_endpoint_ports.py"
python3 "${ROOT}/tests/test_menu_ui.py"
python3 "${ROOT}/tests/test_worker_efficiency.py"
python3 "${ROOT}/tests/test_research_improvements.py"
python3 "${ROOT}/tests/test_operation_authorization.py"
python3 "${ROOT}/tests/test_worker_key_disclosure.py"
python3 "${ROOT}/tests/test_phase0_security.py"
python3 "${ROOT}/tests/test_phase1a_infra.py"
python3 "${ROOT}/tests/test_diff_review.py"
PYTHONPATH="$ROOT/src" python3 -m unittest discover -s "$ROOT/tests" -p "test_symbol_tools.py"
PYTHONPATH="$ROOT/src${PYTHONPATH:+:$PYTHONPATH}" python3 -m unittest discover -s "$ROOT/tests" -p "test_laptop_lab_*.py"
echo "All tests passed"
