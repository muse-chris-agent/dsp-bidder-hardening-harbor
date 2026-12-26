#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Reference solution applier for dsp_bidder_hardening_harbor (M1 -> M4).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PATCH_FILE="${SCRIPT_DIR}/reference.patch"
TARGET_ROOT="${HARBOR_WORKDIR:-/workspace}"

if [[ ! -f "${PATCH_FILE}" ]]; then
  echo "error: reference patch not found at ${PATCH_FILE}" >&2
  exit 1
fi

if [[ ! -d "${TARGET_ROOT}/environment/app" ]]; then
  TARGET_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
fi

cd "${TARGET_ROOT}"

if patch -p1 --reverse --dry-run --silent < "${PATCH_FILE}" >/dev/null 2>&1; then
  echo "Reference hardening patch is already applied in ${TARGET_ROOT}."
else
  patch -p1 < "${PATCH_FILE}"
  echo "Applied reference hardening patch to ${TARGET_ROOT}."
fi

# Install DB-level append-only audit guard if PostgreSQL is reachable.
if [[ -n "${DATABASE_URL:-}" ]]; then
  PYTHONPATH="${TARGET_ROOT}/environment" python3 - <<'PY'
from app import compliance_log
from app.db import get_engine

engine = get_engine()
with engine.begin() as conn:
    compliance_log.install_append_only_guard(conn)
print("Installed compliance_audit_log append-only guard.")
PY
fi

if command -v ruff >/dev/null 2>&1; then
  ruff check "${TARGET_ROOT}/environment"
fi
