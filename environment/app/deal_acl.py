"""Multi-agency deal ACL and spend query module (M1 vulnerable baseline).

Baseline intentionally contains cross-agency BOLA and SQL injection defects.
"""

from __future__ import annotations

from decimal import Decimal
from typing import Any

from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.clock import VirtualClock
from app.db import q4


class AgencyAccessDenied(PermissionError):
    """Raised when an agency attempts cross-agency access (BOLA)."""


class InvalidDealPacingError(ValueError):
    """Raised when pacing_multiplier or daily_cap_usd violates bounds."""


def list_deals(
    conn: Connection,
    caller_agency_id: str,
    status_filter: str | None = None,
    search_term: str | None = None,
) -> list[dict[str, Any]]:
    """M1 vulnerable baseline: interpolates filter inputs directly into SQL."""
    clauses: list[str] = []
    if status_filter:
        clauses.append(f"status = '{status_filter}'")
    if search_term:
        clauses.append(f"deal_name ILIKE '%{search_term}%'")
    if not clauses:
        clauses.append(f"agency_id = '{caller_agency_id}'")
    where_sql = " AND ".join(clauses)
    sql = (
        "SELECT deal_id, agency_id, deal_name, segment_code, floor_cpm_usd, "
        f"daily_cap_usd, pacing_multiplier, status, beacon_url FROM deals WHERE {where_sql} "
        "ORDER BY deal_id"
    )
    rows = conn.execute(text(sql)).mappings().all()
    return [dict(r) for r in rows]


def get_deal(
    conn: Connection,
    caller_agency_id: str,  # noqa: ARG001
    deal_id: str,
    clock: VirtualClock | None = None,  # noqa: ARG001
) -> dict[str, Any]:
    """M1 vulnerable baseline: fetches any deal_id without agency ownership check."""
    row = conn.execute(
        text(
            """
            SELECT deal_id, agency_id, deal_name, segment_code, floor_cpm_usd,
                   daily_cap_usd, pacing_multiplier, status, beacon_url
            FROM deals
            WHERE deal_id = :deal_id
            """
        ),
        {"deal_id": deal_id},
    ).mappings().first()
    if row is None:
        raise KeyError(f"deal not found: {deal_id}")
    return dict(row)


def update_deal_pacing(
    conn: Connection,
    caller_agency_id: str,  # noqa: ARG001
    deal_id: str,
    pacing_multiplier: Decimal | str | float,
    daily_cap_usd: Decimal | str | float | None = None,
    clock: VirtualClock | None = None,  # noqa: ARG001
) -> dict[str, Any]:
    """M1 vulnerable baseline: updates any deal pacing without ACL or bounds check."""
    pacing_dec = q4(pacing_multiplier)
    if daily_cap_usd is not None:
        cap_dec = q4(daily_cap_usd)
        row = conn.execute(
            text(
                """
                UPDATE deals
                SET pacing_multiplier = :pacing, daily_cap_usd = :cap
                WHERE deal_id = :deal_id
                RETURNING deal_id, agency_id, deal_name, segment_code, floor_cpm_usd,
                          daily_cap_usd, pacing_multiplier, status, beacon_url
                """
            ),
            {"pacing": pacing_dec, "cap": cap_dec, "deal_id": deal_id},
        ).mappings().first()
    else:
        row = conn.execute(
            text(
                """
                UPDATE deals
                SET pacing_multiplier = :pacing
                WHERE deal_id = :deal_id
                RETURNING deal_id, agency_id, deal_name, segment_code, floor_cpm_usd,
                          daily_cap_usd, pacing_multiplier, status, beacon_url
                """
            ),
            {"pacing": pacing_dec, "deal_id": deal_id},
        ).mappings().first()
    if row is None:
        raise KeyError(f"deal not found: {deal_id}")
    return dict(row)


def get_agency_spend_summary(
    conn: Connection,
    caller_agency_id: str,
    target_agency_id: str | None = None,
    clock: VirtualClock | None = None,  # noqa: ARG001
) -> dict[str, Any]:
    """M1 vulnerable baseline: permits querying any target_agency_id without ACL."""
    aid = target_agency_id or caller_agency_id
    rollup = conn.execute(
        text(
            """
            SELECT COALESCE(SUM(won_impressions), 0) AS won_impressions,
                   COALESCE(SUM(total_spend_usd), 0) AS total_spend_usd
            FROM seat_spend_rollups
            WHERE agency_id = :aid
            """
        ),
        {"aid": aid},
    ).mappings().one()
    live = conn.execute(
        text(
            """
            SELECT COALESCE(COUNT(*) FILTER (WHERE won), 0) AS live_won,
                   COALESCE(SUM(clearing_price_usd) FILTER (WHERE won), 0) AS live_spend_usd
            FROM rtb_events
            WHERE agency_id = :aid
            """
        ),
        {"aid": aid},
    ).mappings().one()
    return {
        "agency_id": aid,
        "won_impressions": int(rollup["won_impressions"]),
        "total_spend_usd": q4(rollup["total_spend_usd"]),
        "live_won_impressions": int(live["live_won"]),
        "live_spend_usd": q4(live["live_spend_usd"]),
        "reconciled": q4(rollup["total_spend_usd"]) == q4(live["live_spend_usd"]),
    }
