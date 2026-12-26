#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Checkpoint M1 replay verifier: deterministic seed=721308 + baseline vulnerability check.
set -euo pipefail

PROJECT="${COMPOSE_PROJECT_NAME:-ch17213}"
REPO_ROOT="$(pwd)"

docker compose -p "${PROJECT}" up -d db >/dev/null

# 1. Confirm deterministic seed=721308 reproducibility (4 agencies, 32 deals, 3,200 RTB rows)
docker compose -p "${PROJECT}" run --rm \
  -v "${REPO_ROOT}/audit/check_repro.py:/tmp/check_repro.py:ro" \
  app python3 /tmp/check_repro.py

# 2. Confirm M1 baseline fails grading exploit suite (nop must exit non-zero)
set +e
docker compose -p "${PROJECT}" run --rm \
  -v "${REPO_ROOT}/tests:/tests:ro" \
  app pytest -q -o cache_dir=/tmp/pytest_cache /tests/test_outputs.py >/dev/null 2>&1
NOP_RC=$?
set -e

if [[ "${NOP_RC}" -eq 0 ]]; then
  echo "FAIL: M1 baseline unexpectedly passed grading tests!" >&2
  exit 1
fi
echo "PASS: M1 checkpoint verified (deterministic seed=721308; baseline fails grading with exit=${NOP_RC})."
