"""Compliance audit log module (M1 vulnerable baseline).

Baseline intentionally lacks cryptographic SHA-256 chaining, append-only DB
protection, PII key redaction, and tamper detection in verify_chain.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.clock import VirtualClock, default_clock

GENESIS_PREV_HASH = "0" * 64
FORBIDDEN_AUDIT_KEYS: frozenset[str] = frozenset(
    {"email", "subject_email_plain", "device_id", "subject_device_id", "salt_hex"}
)


class AuditTamperError(RuntimeError):
    """Raised when compliance audit log integrity verification fails."""


def compute_entry_hash(
    seq: int,
    event_ts_iso: str,
    agency_id: str,
    actor: str,
    action: str,
    resource_id: str,
    payload_json: str,
    prev_hash: str,
) -> str:
    """Compute canonical SHA-256 entry hash for an audit log row."""
    preimage = (
        f"{seq}|{event_ts_iso}|{agency_id}|{actor}|{action}|"
        f"{resource_id}|{payload_json}|{prev_hash}"
    )
    return hashlib.sha256(preimage.encode("utf-8")).hexdigest()


def install_append_only_guard(conn: Connection) -> None:  # noqa: ARG001
    """M1 baseline no-op: does not protect compliance_audit_log against UPDATE/DELETE."""
    return None


def append_event(
    conn: Connection,
    agency_id: str,
    actor: str,
    action: str,
    resource_id: str,
    payload: dict[str, Any],
    clock: VirtualClock | None = None,
) -> dict[str, Any]:
    """M1 vulnerable baseline: writes unchained placeholder hashes without redaction."""
    clk = clock or default_clock()
    payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    row = conn.execute(
        text(
            """
            INSERT INTO compliance_audit_log (
                event_ts, agency_id, actor, action, resource_id, payload_json, prev_hash, entry_hash
            ) VALUES (
                :event_ts, :agency_id, :actor, :action, :resource_id, :payload_json, :prev_hash, :entry_hash
            )
            RETURNING seq, prev_hash, entry_hash
            """
        ),
        {
            "event_ts": clk.now(),
            "agency_id": agency_id,
            "actor": actor,
            "action": action,
            "resource_id": resource_id,
            "payload_json": payload_json,
            "prev_hash": GENESIS_PREV_HASH,
            "entry_hash": "unverified",
        },
    ).mappings().one()
    return {
        "seq": int(row["seq"]),
        "prev_hash": str(row["prev_hash"]),
        "entry_hash": str(row["entry_hash"]),
    }


def verify_chain(conn: Connection) -> dict[str, Any]:
    """M1 vulnerable baseline: blindly reports chain valid without verifying hashes."""
    count = conn.execute(text("SELECT COUNT(*) FROM compliance_audit_log")).scalar_one()
    return {
        "valid": True,
        "checked": int(count),
        "broken_seq": None,
        "reason": None,
    }
