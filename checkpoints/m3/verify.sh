#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Checkpoint M3 replay verifier: applies M2+M3 patches on isolated copy and verifies.
set -euo pipefail

PROJECT="${COMPOSE_PROJECT_NAME:-ch17213}"
REPO_ROOT="$(pwd)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

cp -R "${REPO_ROOT}/environment" "${TMP_DIR}/environment"
(
  cd "${TMP_DIR}"
  patch -p1 --silent < "${REPO_ROOT}/checkpoints/m2/m2_acl_sqli.patch"
  patch -p1 --silent < "${REPO_ROOT}/checkpoints/m3/m3_gpp_scrub.patch"
)
chmod -R a+rX "${TMP_DIR}"

docker compose -p "${PROJECT}" up -d db >/dev/null
docker compose -p "${PROJECT}" run --rm \
  -v "${TMP_DIR}/environment:/workspace/environment:ro" \
  -v "${REPO_ROOT}/tests:/tests:ro" \
  app pytest -q -o cache_dir=/tmp/pytest_cache \
    /tests/test_outputs.py::test_sqli_and_cross_agency_deal_listing_blocked \
    /tests/test_outputs.py::test_cross_agency_bola_read_write_spend_and_pacing_bounds \
    /tests/test_outputs.py::test_gpp_ccpa_consent_gating_and_opted_in_win_rate \
    /tests/test_outputs.py::test_salt_shredded_erasure_irreversibility_and_spend_conservation

echo "PASS: M3 checkpoint verified (GPP/CCPA gating + salt-shredded PII erasure passed)."
