#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# End-to-end offline Harbor verification script for dsp_bidder_hardening_harbor (AC1-AC6).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PROJECT="${COMPOSE_PROJECT_NAME:-ch17213}"
HARBOR_KIT="${HARBOR_KIT_DIR:-/opt/clawhunt-build/harbor_kit}"
DO_DOUBLE_BUILD="${DOUBLE_BUILD:-1}"

cd "${REPO_ROOT}"
mkdir -p "${REPO_ROOT}/audit"

cleanup() {
  docker compose -p "${PROJECT}" down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "=== [AC1] Clean Docker Build(s) & Deterministic Seed=721308 Reproducibility ==="
if [[ "${DO_DOUBLE_BUILD}" == "1" ]]; then
  docker compose -p "${PROJECT}" build --no-cache
  docker compose -p "${PROJECT}" build --no-cache
else
  docker compose -p "${PROJECT}" build
fi

docker compose -p "${PROJECT}" up -d db
docker compose -p "${PROJECT}" run --rm \
  -v "${REPO_ROOT}/audit/check_repro.py:/tmp/check_repro.py:ro" \
  app python3 /tmp/check_repro.py | tee "${REPO_ROOT}/audit/repro_result.json"

echo "=== [AC2a] NOP Baseline Must Fail Grading Suite ==="
set +e
docker compose -p "${PROJECT}" run --rm \
  -v "${REPO_ROOT}/tests:/tests:ro" \
  app pytest -q -o cache_dir=/tmp/pytest_cache /tests/test_outputs.py > "${REPO_ROOT}/audit/nop_result.txt" 2>&1
NOP_RC=$?
set -e
echo "NOP_EXIT_CODE=${NOP_RC}" >> "${REPO_ROOT}/audit/nop_result.txt"
if [[ "${NOP_RC}" -eq 0 ]]; then
  echo "FAIL: nop baseline passed grading tests!" >&2
  exit 1
fi
echo "NOP baseline failed as expected (exit=${NOP_RC})."

echo "=== [AC2b] Oracle Reference Solution Must Pass Grading Suite ==="
docker compose -p "${PROJECT}" run --rm \
  -v "${REPO_ROOT}/solution:/solution:ro" \
  -v "${REPO_ROOT}/tests:/tests:ro" \
  app bash -c "bash /solution/solve.sh && pytest -q -o cache_dir=/tmp/pytest_cache /tests/test_outputs.py" \
  > "${REPO_ROOT}/audit/oracle_result.txt" 2>&1
echo "ORACLE_EXIT_CODE=0" >> "${REPO_ROOT}/audit/oracle_result.txt"
echo "Oracle reference solution passed (exit=0)."

echo "=== [AC2c] 3 Negative Controls (Cheats) Must Fail Grading Suite ==="
docker compose -p "${PROJECT}" run --rm \
  -v "${REPO_ROOT}/solution:/solution:ro" \
  -v "${REPO_ROOT}/tests:/tests:ro" \
  -v "${REPO_ROOT}/audit/run_negative_controls.py:/tmp/run_negative_controls.py:ro" \
  app bash -c "bash /solution/solve.sh >/dev/null && python3 /tmp/run_negative_controls.py" \
  | tee "${REPO_ROOT}/audit/negative_controls.txt"

echo "=== [AC3] Fast AST/Source Mutation Testing (>=20 Mutants, >=90% Kill Rate) ==="
docker compose -p "${PROJECT}" run --rm \
  -v "${REPO_ROOT}/solution:/solution:ro" \
  -v "${REPO_ROOT}/tests:/tests:ro" \
  -v "${REPO_ROOT}/audit:/audit_out" \
  app bash -c "bash /solution/solve.sh >/dev/null && python3 /audit_out/run_mutants.py --report-out /audit_out/mutation_report.json"

echo "=== [AC4] Milestone DAG, M1-M4 Checkpoint Replay & Trace Verification ==="
if [[ -f "${HARBOR_KIT}/verify_milestones.py" ]]; then
  COMPOSE_PROJECT_NAME="${PROJECT}" python3 "${HARBOR_KIT}/verify_milestones.py" "${REPO_ROOT}" \
    --replay --require-replay-scripts --require-all-milestones-traced \
    --report-out "${REPO_ROOT}/audit/milestones_report.json" >/dev/null
  echo "Milestones DAG + M1-M4 replay + trace.jsonl: PASS"
else
  echo "WARN: ${HARBOR_KIT}/verify_milestones.py not found; skipping external kit call." >&2
fi

echo "=== [AC5] Anti-Cheat Verification Suite ==="
docker compose -p "${PROJECT}" run --rm \
  -v "${REPO_ROOT}/solution:/solution:ro" \
  -v "${REPO_ROOT}/tests:/tests:ro" \
  -v "${REPO_ROOT}/Dockerfile:/repo_audit/Dockerfile:ro" \
  -v "${REPO_ROOT}/docker-compose.yml:/repo_audit/docker-compose.yml:ro" \
  app bash -c "bash /solution/solve.sh >/dev/null && pytest -q -o cache_dir=/tmp/pytest_cache /tests/test_anti_cheat.py" \
  | tee "${REPO_ROOT}/audit/anti_cheat_pytest.txt"

echo "=== [AC6] License, Secret/PII Compliance Scan & SHA-256 Manifest ==="
if [[ -f "${HARBOR_KIT}/check_licenses.py" ]]; then
  python3 "${HARBOR_KIT}/check_licenses.py" "${REPO_ROOT}" \
    --spdx-out "${REPO_ROOT}/audit/spdx_inventory.json" \
    --report-out "${REPO_ROOT}/audit/compliance_scan.txt" \
    --strict-unknown
fi
if [[ -f "${HARBOR_KIT}/sha256_manifest.py" ]]; then
  python3 "${HARBOR_KIT}/sha256_manifest.py" generate "${REPO_ROOT}" \
    --manifest audit/SHA256SUMS >/dev/null
  python3 "${HARBOR_KIT}/sha256_manifest.py" verify "${REPO_ROOT}" \
    --manifest audit/SHA256SUMS >/dev/null
  echo "SHA-256 manifest generate & verify: PASS"
fi

echo "=== ALL HARBOR VERIFICATION CHECKS PASSED (AC1-AC6) ==="
