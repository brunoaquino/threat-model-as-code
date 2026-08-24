#!/usr/bin/env bash
# Wire the STRIDE gate into another repo that already keeps a catalog YAML.
# This script does not scan the running process and does not claim the
# system is secure.
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: examples/wire-up.sh /path/to/threat-model.yaml" >&2
  exit 2
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODEL="$1"

PYTHONPATH="${ROOT}/src${PYTHONPATH:+:${PYTHONPATH}}" \
  python3 -m threat_model_as_code "${MODEL}" --root "$(pwd)"
