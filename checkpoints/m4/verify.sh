#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Checkpoint M4 replay verifier: applies M2+M3+M4 patches on isolated copy and runs full suite.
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
  patch -p1 --silent < "${REPO_ROOT}/checkpoints/m4/m4_ssrf_audit.patch"
)
chmod -R a+rX "${TMP_DIR}"

docker compose -p "${PROJECT}" up -d db >/dev/null
docker compose -p "${PROJECT}" run --rm \
  -v "${TMP_DIR}/environment:/workspace/environment:ro" \
  -v "${REPO_ROOT}/tests:/tests:ro" \
  app pytest -q -o cache_dir=/tmp/pytest_cache /tests/test_outputs.py

echo "PASS: M4 checkpoint verified (full hardening & compliance suite passed)."
