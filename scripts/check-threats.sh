#!/usr/bin/env bash
# Local and CI entry point for the STRIDE gate.
# Pass fixtures must stay green. Fail fixtures must stay red.
# If a fail fixture ever goes green, this script fails on purpose.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

PASS_DIR="${ROOT}/fixtures/pass"
FAIL_DIR="${ROOT}/fixtures/fail"
CATALOG="${ROOT}/threat-model/catalog.yaml"
if [[ -z "${PYTHON:-}" && -x "${ROOT}/.venv/bin/python" ]]; then
  PYTHON="${ROOT}/.venv/bin/python"
else
  PYTHON="${PYTHON:-python3}"
fi

usage() {
  cat <<'EOF'
Usage: scripts/check-threats.sh [unit|pass|fail|catalog|prove|all]

  unit     pytest
  pass     fixtures/pass must exit 0
  fail     each fixtures/fail file must exit 1
  catalog  threat-model/catalog.yaml must exit 0
  prove    unit + pass + fail + catalog
  all      prove (default)
EOF
}

need_python() {
  if ! command -v "${PYTHON}" >/dev/null 2>&1; then
    echo "missing required command: ${PYTHON}" >&2
    exit 1
  fi
}

run_python_module() {
  PYTHONPATH="${ROOT}/src${PYTHONPATH:+:${PYTHONPATH}}" \
    "${PYTHON}" -m threat_model_as_code "$@" --root "${ROOT}"
}

run_unit() {
  need_python
  echo "==> pytest"
  PYTHONPATH="${ROOT}/src${PYTHONPATH:+:${PYTHONPATH}}" \
    "${PYTHON}" -m pytest
}

run_pass() {
  need_python
  echo "==> pass fixtures must stay green"
  local f
  for f in "${PASS_DIR}"/*.yaml; do
    echo "    ${f#"${ROOT}/"}"
    run_python_module "${f}"
  done
}

run_fail() {
  need_python
  echo "==> fail fixtures must stay red"
  local f leaked=0
  for f in "${FAIL_DIR}"/*.yaml; do
    echo "    ${f#"${ROOT}/"}"
    if run_python_module "${f}"; then
      echo "LEAK: ${f#"${ROOT}/"} produced no deny. The gate is not a gate." >&2
      leaked=1
    fi
  done
  if [[ "${leaked}" -ne 0 ]]; then
    exit 1
  fi
  echo "every fail fixture was denied, as required."
}

run_catalog() {
  need_python
  echo "==> live catalog must stay green"
  run_python_module "${CATALOG}"
}

cmd="${1:-all}"
case "${cmd}" in
  -h|--help) usage ;;
  unit) run_unit ;;
  pass) run_pass ;;
  fail) run_fail ;;
  catalog) run_catalog ;;
  prove|all)
    run_unit
    run_pass
    run_fail
    run_catalog
    ;;
  *)
    usage >&2
    exit 2
    ;;
esac
