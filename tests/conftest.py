"""Shared pytest fixtures for DSP bidder hardening verification."""

from __future__ import annotations

import os
from collections.abc import Iterator
from typing import Any

import pytest
from sqlalchemy.engine import Engine

from app.clock import VirtualClock
from app.db import get_engine
from app.dummy_metadata import LocalAdTechTestServers
from fixtures.seed_rtb import SEED, seed_database


@pytest.fixture(scope="session")
def db_engine() -> Engine:
    return get_engine()


@pytest.fixture()
def seeded_db(db_engine: Engine) -> dict[str, Any]:
    """Reset schema and seed deterministic seed=721308 dataset before each test."""
    with db_engine.begin() as conn:
        summary = seed_database(conn, SEED)
    return summary


@pytest.fixture()
def virtual_clock() -> VirtualClock:
    clk = VirtualClock()
    clk.advance_seconds(3600)
    return clk


@pytest.fixture()
def local_servers() -> Iterator[LocalAdTechTestServers]:
    with LocalAdTechTestServers() as servers:
        host, port = servers.beacon.trusted_endpoint
        prev = os.environ.get("TRUSTED_MOCK_BEACON_ENDPOINTS")
        os.environ["TRUSTED_MOCK_BEACON_ENDPOINTS"] = f"{host}:{port}"
        try:
            yield servers
        finally:
            if prev is None:
                os.environ.pop("TRUSTED_MOCK_BEACON_ENDPOINTS", None)
            else:
                os.environ["TRUSTED_MOCK_BEACON_ENDPOINTS"] = prev
