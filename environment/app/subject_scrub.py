"""Subject PII tokenization and salt-shredded erasure module (M1 vulnerable baseline).

Baseline intentionally uses reversible base64 tokenization and soft-delete scrubbing
that leaves raw PII and per-subject salts recoverable.
"""

from __future__ import annotations

import base64
from typing import Any

from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.clock import VirtualClock
from app.db import q4


def tokenize_subject(salt_hex: str, email: str, device_id: str) -> str:  # noqa: ARG001
    """M1 vulnerable baseline: reversible base64 encoding instead of keyed HMAC-SHA256."""
    raw = f"{email.strip().lower()}|{device_id.strip()}".encode("utf-8")
    return "b64:" + base64.urlsafe_b64encode(raw).decode("ascii")


def scrub_subject(
    conn: Connection,
    caller_agency_id: str,  # noqa: ARG001
    subject_key: str,
    clock: VirtualClock | None = None,  # noqa: ARG001
) -> dict[str, Any]:
    """M1 vulnerable baseline: reversible soft-delete without ACL or salt shredding."""
    updated = conn.execute(
        text(
            """
            UPDATE rtb_events
            SET pii_scrubbed = TRUE
            WHERE subject_key = :subject_key
            """
        ),
        {"subject_key": subject_key},
    ).rowcount

    spend_row = conn.execute(
        text(
            """
            SELECT COALESCE(SUM(clearing_price_usd) FILTER (WHERE won), 0) AS total_spend
            FROM rtb_events
            WHERE subject_key = :subject_key
            """
        ),
        {"subject_key": subject_key},
    ).mappings().one()

    return {
        "subject_key": subject_key,
        "rows_scrubbed": int(updated or 0),
        "salt_shredded": False,
        "spend_preserved_usd": q4(spend_row["total_spend"]),
    }
