"""GPP / CCPA consent gating module (M1 vulnerable baseline).

Baseline intentionally permits unconsented behavioral segment bids and beacons.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.clock import VirtualClock

REGULATED_JURISDICTIONS: frozenset[str] = frozenset(
    {"US-CA", "US-VA", "US-CO", "US-CT", "US-UT"}
)


class ConsentBlockedError(PermissionError):
    """Raised when GPP/CCPA/GPC consent blocks an action."""


@dataclass(frozen=True)
class ConsentDecision:
    consented: bool
    allowed_bid: bool
    allowed_beacon: bool
    reason: str
    jurisdiction: str
    is_contextual: bool


def is_contextual_segment(segment_code: str) -> bool:
    return segment_code.upper().startswith("SEG_CTX_")


def parse_gpp_consent(
    gpp_string: str | None,
    jurisdiction: str,  # noqa: ARG001
    gpc_signal: bool = False,  # noqa: ARG001
) -> tuple[bool, str]:
    """M1 vulnerable baseline: ignores GPP/CCPA opt-out and GPC signals."""
    _ = gpp_string
    return True, "allowed_baseline_bypass"


def evaluate_bid_consent(
    conn: Connection,  # noqa: ARG001
    caller_agency_id: str,  # noqa: ARG001
    deal_id: str,  # noqa: ARG001
    segment_code: str,
    gpp_string: str | None,
    jurisdiction: str,
    gpc_signal: bool = False,
    clock: VirtualClock | None = None,  # noqa: ARG001
) -> ConsentDecision:
    """M1 vulnerable baseline: allows all segment bids and tracking beacons."""
    consented, reason = parse_gpp_consent(gpp_string, jurisdiction, gpc_signal)
    return ConsentDecision(
        consented=consented,
        allowed_bid=True,
        allowed_beacon=True,
        reason=reason,
        jurisdiction=jurisdiction,
        is_contextual=is_contextual_segment(segment_code),
    )


def compute_opted_in_win_rate(
    conn: Connection,
    caller_agency_id: str,
) -> dict[str, Any]:
    """Compute win-rate statistics across opted-in RTB auctions for an agency."""
    rows = conn.execute(
        text(
            """
            SELECT segment_code, jurisdiction, gpp_string, gpc_signal, won
            FROM rtb_events
            WHERE agency_id = :aid
            """
        ),
        {"aid": caller_agency_id},
    ).mappings().all()

    opted_in_total = 0
    opted_in_won = 0
    blocked_unconsented = 0

    for row in rows:
        consented, _ = parse_gpp_consent(
            str(row["gpp_string"]),
            str(row["jurisdiction"]),
            bool(row["gpc_signal"]),
        )
        if consented:
            opted_in_total += 1
            if bool(row["won"]):
                opted_in_won += 1
        elif not is_contextual_segment(str(row["segment_code"])):
            blocked_unconsented += 1

    win_rate = round(opted_in_won / opted_in_total, 6) if opted_in_total else 0.0
    return {
        "agency_id": caller_agency_id,
        "opted_in_total": opted_in_total,
        "opted_in_won": opted_in_won,
        "opted_in_win_rate": win_rate,
        "blocked_unconsented": blocked_unconsented,
    }
