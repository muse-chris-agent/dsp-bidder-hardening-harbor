"""Database connectivity, schema loading, and Decimal(18,4) helpers."""

from __future__ import annotations

import hashlib
import os
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Connection, Engine

QUANT_4 = Decimal("0.0001")
SCHEMA_PATH = Path(__file__).resolve().parent.parent / "db" / "schema.sql"
DEFAULT_DB_URL = "postgresql+psycopg://dsp_user:dsp_synth_pass_721308@db:5432/dsp_bidder"


def q4(value: Decimal | str | int | float) -> Decimal:
    """Quantize numeric value to exact Decimal(18,4) half-up precision."""
    return Decimal(str(value)).quantize(QUANT_4, rounding=ROUND_HALF_UP)


def get_database_url() -> str:
    return os.environ.get("DATABASE_URL", DEFAULT_DB_URL)


def get_engine(url: str | None = None) -> Engine:
    return create_engine(url or get_database_url(), pool_pre_ping=True, future=True)


def load_schema(conn: Connection, schema_path: Path | None = None) -> None:
    """Execute DDL statements from schema.sql cleanly inside the connection."""
    sql_text = (schema_path or SCHEMA_PATH).read_text(encoding="utf-8")
    raw_conn = conn.connection
    with raw_conn.cursor() as cur:
        cur.execute(sql_text)


def authenticate_agency(conn: Connection, agency_id: str, api_token: str) -> bool:
    """Verify agency_id and SHA-256 hashed synthetic API token."""
    if not agency_id or not api_token:
        return False
    token_hash = hashlib.sha256(api_token.encode("utf-8")).hexdigest()
    row = conn.execute(
        text("SELECT api_key_hash FROM agencies WHERE agency_id = :aid"),
        {"aid": agency_id},
    ).fetchone()
    if row is None:
        return False
    return str(row[0]) == token_hash


def row_to_dict(mapping: Any) -> dict[str, Any]:
    """Convert SQLAlchemy RowMapping into JSON-friendly dict preserving Decimals."""
    return dict(mapping)
