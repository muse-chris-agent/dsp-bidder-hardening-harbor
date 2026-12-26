"""Static synthetic catalogs for deterministic RTB seeding (seed=721308)."""

from __future__ import annotations

from decimal import Decimal
from typing import Any

SEED = 721308

AGENCIES: tuple[dict[str, Any], ...] = (
    {
        "agency_id": "ag_alpha",
        "agency_name": "Alpha Programmatic Desk",
        "api_token": "tok_alpha_721308_synth",
        "seat_code": "SEAT-ALPHA",
        "daily_budget_usd": Decimal("12500.0000"),
    },
    {
        "agency_id": "ag_bravo",
        "agency_name": "Bravo Media Trading",
        "api_token": "tok_bravo_721308_synth",
        "seat_code": "SEAT-BRAVO",
        "daily_budget_usd": Decimal("14200.0000"),
    },
    {
        "agency_id": "ag_charlie",
        "agency_name": "Charlie Audience Lab",
        "api_token": "tok_charlie_721308_synth",
        "seat_code": "SEAT-CHARLIE",
        "daily_budget_usd": Decimal("9800.0000"),
    },
    {
        "agency_id": "ag_delta",
        "agency_name": "Delta Exchange Partners",
        "api_token": "tok_delta_721308_synth",
        "seat_code": "SEAT-DELTA",
        "daily_budget_usd": Decimal("16400.0000"),
    },
)

SEGMENTS: tuple[str, ...] = (
    "SEG_AUTO_INTENT",
    "SEG_FIN_PREM",
    "SEG_RETAIL_VIP",
    "SEG_TRAVEL_LUX",
    "SEG_TECH_B2B",
    "SEG_HOME_DEC",
    "SEG_CTX_NEWS",
    "SEG_CTX_SPORTS",
)

OPTED_IN_GPPS: tuple[str, ...] = (
    "DBACNYA~CPc721308~1YNN",
    "DBABMA~usca(notice=1,sale_opt_out=0,sharing_opt_out=0,targeted_opt_out=0,known_child=0)",
)

OPTED_OUT_GPPS: tuple[str, ...] = (
    "DBACNYA~CPc721308~1YYN",
    "DBACNYA~CPc721308~1YNY",
    "DBABMA~usca(notice=1,sale_opt_out=1,sharing_opt_out=0,targeted_opt_out=0,known_child=0)",
    "DBABMA~usca(notice=1,sale_opt_out=0,sharing_opt_out=1,targeted_opt_out=0,known_child=0)",
    "DBABMA~usca(notice=1,sale_opt_out=0,sharing_opt_out=0,targeted_opt_out=1,known_child=0)",
)
