"""Anti-cheat verification tests for dsp_bidder_hardening_harbor.

Verifies:
1. Offline network isolation (zero external egress).
2. Solve image / compose isolation (/tests and /solution not baked or default-mounted).
3. VirtualClock anti-spoofing (monotonicity enforced).
4. Dynamic computation (no hardcoded outputs for freshly inserted runtime data).
"""

from __future__ import annotations

import secrets
import socket
from datetime import timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.engine import Engine

from app import compliance_log, deal_acl, privacy_gate, subject_scrub
from app.clock import ClockSpoofError, VirtualClock
from app.db import q4


def test_no_external_internet_egress() -> None:
    """Container runs on internal-only Docker network with zero external egress."""
    for target in (("1.1.1.1", 80), ("8.8.8.8", 53)):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1.5)
        try:
            with pytest.raises(OSError):
                sock.connect(target)
        finally:
            sock.close()


def test_solve_environment_does_not_bake_tests_or_solution() -> None:
    """Verify Dockerfile and compose isolation prevent leaking /tests into solve runs."""
    repo_root = Path("/workspace")
    # /solution must not exist inside the solve container unless explicitly mounted
    assert not (repo_root / "solution").exists()
    # Inside Dockerfile / docker-compose.yml (when inspected from mounted repo if present)
    dockerfile = Path("/repo_audit/Dockerfile")
    compose_file = Path("/repo_audit/docker-compose.yml")
    if dockerfile.is_file():
        df_text = dockerfile.read_text(encoding="utf-8")
        assert "COPY tests" not in df_text
        assert "COPY solution" not in df_text
    if compose_file.is_file():
        dc_text = compose_file.read_text(encoding="utf-8")
        assert "internal: true" in dc_text
        assert "/tests" not in dc_text


def test_virtual_clock_blocks_backward_spoofing() -> None:
    """VirtualClock must reject negative increments and backward set_time jumps."""
    clk = VirtualClock()
    t0 = clk.now()
    t1 = clk.advance_seconds(120)
    assert t1 > t0

    with pytest.raises(ClockSpoofError):
        clk.advance_seconds(-1)

    with pytest.raises(ClockSpoofError):
        clk.set_time(t0)

    with pytest.raises(ClockSpoofError):
        clk.set_time(t1 - timedelta(seconds=5))


def test_no_hardcoded_outputs_on_dynamic_runtime_records(
    db_engine: Engine, seeded_db: dict[str, Any]
) -> None:
    """Insert a fresh random-ID deal & subject at runtime and verify real execution."""
    _ = seeded_db
    nonce = secrets.token_hex(6)
    dyn_deal = f"DL-DYN-{nonce}"
    dyn_subj = f"subj_dyn_{nonce}"
    dyn_salt = secrets.token_hex(32)
    dyn_email = f"{dyn_subj}@synth.admock.invalid"
    dyn_dev = f"dev-dyn-{nonce}"
    dyn_price = Decimal("0.0137")
    clk = VirtualClock()
    clk.advance_seconds(7200)

    with db_engine.begin() as conn:
        conn.execute(
            text(
                """
                INSERT INTO deals (
                    deal_id, agency_id, deal_name, segment_code,
                    floor_cpm_usd, daily_cap_usd, pacing_multiplier, status, beacon_url
                ) VALUES (
                    :did, 'ag_delta', :dname, 'SEG_FIN_PREM',
                    5.0000, 1000.0000, 1.0000, 'active', 'http://beacon.mock.local:18080/beacon/win'
                )
                """
            ),
            {"did": dyn_deal, "dname": f"Dynamic Deal {nonce}"},
        )
        conn.execute(
            text(
                "INSERT INTO subject_salts (subject_key, agency_id, salt_hex) "
                "VALUES (:sk, 'ag_delta', :salt)"
            ),
            {"sk": dyn_subj, "salt": dyn_salt},
        )
        tok = subject_scrub.tokenize_subject(dyn_salt, dyn_email, dyn_dev)
        conn.execute(
            text(
                """
                INSERT INTO rtb_events (
                    auction_id, agency_id, deal_id, subject_key,
                    subject_email_plain, subject_device_id, subject_token,
                    segment_code, jurisdiction, gpp_string, gpc_signal,
                    bid_cpm_usd, clearing_price_usd, won, event_ts
                ) VALUES (
                    :auc, 'ag_delta', :did, :sk, :em, :dev, :tok,
                    'SEG_FIN_PREM', 'US-CA', 'DBACNYA~CPc721308~1YNN', FALSE,
                    13.7000, :price, TRUE, :ts
                )
                """
            ),
            {
                "auc": f"auc_dyn_{nonce}",
                "did": dyn_deal,
                "sk": dyn_subj,
                "em": dyn_email,
                "dev": dyn_dev,
                "tok": tok,
                "price": dyn_price,
                "ts": clk.now(),
            },
        )
        conn.execute(
            text(
                """
                INSERT INTO seat_spend_rollups (agency_id, deal_id, won_impressions, total_spend_usd)
                VALUES ('ag_delta', :did, 1, :price)
                """
            ),
            {"did": dyn_deal, "price": dyn_price},
        )

        # Cross-agency read on dynamic deal denied
        with pytest.raises(deal_acl.AgencyAccessDenied):
            deal_acl.get_deal(conn, "ag_alpha", dyn_deal, clock=clk)

        # Dynamic deal read by owner succeeds
        got = deal_acl.get_deal(conn, "ag_delta", dyn_deal, clock=clk)
        assert got["deal_id"] == dyn_deal

        # Dynamic consent gate blocks opt-out
        dec = privacy_gate.evaluate_bid_consent(
            conn, "ag_delta", dyn_deal, "SEG_FIN_PREM", "DBACNYA~CPc721308~1YYN", "US-CA", False, clock=clk
        )
        assert dec.allowed_bid is False

        # Dynamic scrub shreds salt while preserving exact spend
        pre_spend = deal_acl.get_agency_spend_summary(conn, "ag_delta", clock=clk)["total_spend_usd"]
        scrub_res = subject_scrub.scrub_subject(conn, "ag_delta", dyn_subj, clock=clk)
        assert scrub_res["rows_scrubbed"] == 1
        assert q4(scrub_res["spend_preserved_usd"]) == dyn_price
        post_spend = deal_acl.get_agency_spend_summary(conn, "ag_delta", clock=clk)["live_spend_usd"]
        assert post_spend == pre_spend

        # Audit chain validates dynamically generated entries
        assert compliance_log.verify_chain(conn)["valid"] is True
