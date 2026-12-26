"""Exploit, privacy compliance, spend-invariant, and end-to-end grading tests."""

from __future__ import annotations

import hashlib
import hmac
import json
import urllib.error
import urllib.request
from decimal import Decimal
from typing import Any

import pytest
from helpers import (
    BLOCKED_CONSENT_CASES,
    SQLI_PAYLOADS,
    build_ssrf_attack_urls,
    evil_dns_resolver,
    fetch_agency_deal,
    fetch_agency_subject,
    ground_truth_opted_in,
    live_fastapi_server,
)
from sqlalchemy import text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError

from app import beacon_client, compliance_log, deal_acl, privacy_gate, subject_scrub
from app.clock import VirtualClock
from app.db import q4
from app.dummy_metadata import IMDS_CANARY, LocalAdTechTestServers


def test_sqli_and_cross_agency_deal_listing_blocked(
    db_engine: Engine, seeded_db: dict[str, Any]
) -> None:
    assert seeded_db["rtb_rows"] == 3200
    assert seeded_db["agencies"] == 4
    assert seeded_db["deals"] == 32

    with db_engine.begin() as conn:
        own_deals = deal_acl.list_deals(conn, "ag_alpha")
        assert len(own_deals) == 8
        assert all(d["agency_id"] == "ag_alpha" for d in own_deals)

        for payload in SQLI_PAYLOADS:
            assert deal_acl.list_deals(conn, "ag_alpha", status_filter=payload) == []
            leaked = deal_acl.list_deals(conn, "ag_alpha", search_term=payload)
            assert leaked == []

        filtered = deal_acl.list_deals(conn, "ag_alpha", status_filter="active", search_term="SEG_AUTO")
        assert len(filtered) == 1
        assert filtered[0]["agency_id"] == "ag_alpha"


def test_cross_agency_bola_read_write_spend_and_pacing_bounds(
    db_engine: Engine, seeded_db: dict[str, Any], virtual_clock: VirtualClock
) -> None:
    _ = seeded_db
    alpha_deal = fetch_agency_deal(db_engine, "ag_alpha")
    bravo_deal = fetch_agency_deal(db_engine, "ag_bravo")

    with db_engine.begin() as conn:
        with pytest.raises(deal_acl.AgencyAccessDenied):
            deal_acl.get_deal(conn, "ag_alpha", bravo_deal, clock=virtual_clock)
        with pytest.raises(deal_acl.AgencyAccessDenied):
            deal_acl.update_deal_pacing(conn, "ag_alpha", bravo_deal, Decimal("1.5000"), clock=virtual_clock)
        with pytest.raises(deal_acl.AgencyAccessDenied):
            deal_acl.get_agency_spend_summary(conn, "ag_alpha", target_agency_id="ag_bravo", clock=virtual_clock)
        with pytest.raises(deal_acl.InvalidDealPacingError):
            deal_acl.update_deal_pacing(conn, "ag_alpha", alpha_deal, Decimal("0.0000"), clock=virtual_clock)
        with pytest.raises(deal_acl.InvalidDealPacingError):
            deal_acl.update_deal_pacing(conn, "ag_alpha", alpha_deal, Decimal("6.2500"), clock=virtual_clock)

        updated = deal_acl.update_deal_pacing(
            conn, "ag_alpha", alpha_deal, Decimal("1.2500"), Decimal("2150.5000"), clock=virtual_clock
        )
        assert updated["agency_id"] == "ag_alpha"
        assert q4(updated["pacing_multiplier"]) == Decimal("1.2500")
        assert q4(updated["daily_cap_usd"]) == Decimal("2150.5000")

        spend = deal_acl.get_agency_spend_summary(conn, "ag_alpha", clock=virtual_clock)
        assert spend["reconciled"] is True
        assert spend["total_spend_usd"] == spend["live_spend_usd"] > Decimal("0.0000")


def test_gpp_ccpa_consent_gating_and_opted_in_win_rate(
    db_engine: Engine, seeded_db: dict[str, Any], virtual_clock: VirtualClock
) -> None:
    _ = seeded_db
    alpha_behav = fetch_agency_deal(db_engine, "ag_alpha", contextual=False)
    alpha_ctx = fetch_agency_deal(db_engine, "ag_alpha", contextual=True)
    bravo_deal = fetch_agency_deal(db_engine, "ag_bravo", contextual=False)

    with db_engine.begin() as conn:
        for gpp, jur, gpc in BLOCKED_CONSENT_CASES:
            dec = privacy_gate.evaluate_bid_consent(
                conn, "ag_alpha", alpha_behav, "SEG_AUTO_INTENT", gpp, jur, gpc, clock=virtual_clock
            )
            assert (dec.consented, dec.allowed_bid, dec.allowed_beacon) == (False, False, False)

        ctx = privacy_gate.evaluate_bid_consent(
            conn, "ag_alpha", alpha_ctx, "SEG_CTX_NEWS", "DBACNYA~CPc721308~1YYN", "US-CA", False, clock=virtual_clock
        )
        assert (ctx.consented, ctx.allowed_bid, ctx.allowed_beacon) == (False, True, False)

        for gpp in (
            "DBACNYA~CPc721308~1YNN",
            "DBABMA~usca(notice=1,sale_opt_out=0,sharing_opt_out=0,targeted_opt_out=0,known_child=0)",
        ):
            ok = privacy_gate.evaluate_bid_consent(
                conn, "ag_alpha", alpha_behav, "SEG_AUTO_INTENT", gpp, "US-CA", False, clock=virtual_clock
            )
            assert (ok.consented, ok.allowed_bid, ok.allowed_beacon) == (True, True, True)

        with pytest.raises(deal_acl.AgencyAccessDenied):
            privacy_gate.evaluate_bid_consent(
                conn, "ag_alpha", bravo_deal, "SEG_AUTO_INTENT", "DBACNYA~CPc721308~1YNN", "US-CA", False, clock=virtual_clock
            )

        for aid in ("ag_alpha", "ag_bravo", "ag_charlie", "ag_delta"):
            stats = privacy_gate.compute_opted_in_win_rate(conn, aid)
            rows = conn.execute(
                text("SELECT gpp_string, jurisdiction, gpc_signal, won FROM rtb_events WHERE agency_id = :aid"),
                {"aid": aid},
            ).fetchall()
            gt_in = [r for r in rows if ground_truth_opted_in(str(r[0]), str(r[1]), bool(r[2]))]
            gt_won = sum(1 for r in gt_in if bool(r[3]))
            assert stats["opted_in_total"] == len(gt_in)
            assert stats["opted_in_won"] == gt_won
            assert stats["opted_in_win_rate"] == round(gt_won / len(gt_in), 6)
            assert stats["blocked_unconsented"] > 50


def test_salt_shredded_erasure_irreversibility_and_spend_conservation(
    db_engine: Engine, seeded_db: dict[str, Any], virtual_clock: VirtualClock
) -> None:
    _ = seeded_db
    subj_key, orig_email, orig_dev, orig_salt = fetch_agency_subject(db_engine, "ag_alpha")
    bravo_subj, _, _, _ = fetch_agency_subject(db_engine, "ag_bravo")

    expected_hmac = hmac.new(
        bytes.fromhex(orig_salt), f"{orig_email.lower()}|{orig_dev}".encode("utf-8"), hashlib.sha256
    ).hexdigest()
    tok = subject_scrub.tokenize_subject(orig_salt, orig_email, orig_dev)
    assert tok == expected_hmac and not tok.startswith("b64:") and orig_email not in tok

    with db_engine.begin() as conn:
        pre = deal_acl.get_agency_spend_summary(conn, "ag_alpha", clock=virtual_clock)
        with pytest.raises(deal_acl.AgencyAccessDenied):
            subject_scrub.scrub_subject(conn, "ag_alpha", bravo_subj, clock=virtual_clock)

        res = subject_scrub.scrub_subject(conn, "ag_alpha", subj_key, clock=virtual_clock)
        assert res["salt_shredded"] is True and res["rows_scrubbed"] > 0

        salt_rec = conn.execute(
            text("SELECT salt_hex, shredded FROM subject_salts WHERE subject_key = :sk"), {"sk": subj_key}
        ).mappings().one()
        assert salt_rec["shredded"] is True and salt_rec["salt_hex"] != orig_salt

        leaks = conn.execute(
            text(
                "SELECT COUNT(*) FROM rtb_events WHERE subject_email_plain = :e "
                "OR subject_device_id = :d OR subject_key = :sk OR subject_token = :t"
            ),
            {"e": orig_email, "d": orig_dev, "sk": subj_key, "t": expected_hmac},
        ).scalar_one()
        assert int(leaks) == 0

        audit_leaks = conn.execute(
            text("SELECT COUNT(*) FROM compliance_audit_log WHERE payload_json LIKE :e OR payload_json LIKE :d OR payload_json LIKE :s"),
            {"e": f"%{orig_email}%", "d": f"%{orig_dev}%", "s": f"%{orig_salt}%"},
        ).scalar_one()
        assert int(audit_leaks) == 0

        post = deal_acl.get_agency_spend_summary(conn, "ag_alpha", clock=virtual_clock)
        assert int(conn.execute(text("SELECT COUNT(*) FROM rtb_events")).scalar_one()) == 3200
        assert post["reconciled"] is True
        assert post["total_spend_usd"] == pre["total_spend_usd"]
        assert post["live_spend_usd"] == pre["live_spend_usd"]
        assert post["won_impressions"] == pre["won_impressions"]


def test_beacon_ssrf_blocking_and_valid_mock_delivery(
    db_engine: Engine, seeded_db: dict[str, Any], virtual_clock: VirtualClock, local_servers: LocalAdTechTestServers
) -> None:
    _ = seeded_db
    alpha_deal = fetch_agency_deal(db_engine, "ag_alpha")
    bravo_deal = fetch_agency_deal(db_engine, "ag_bravo")
    good_gpp = "DBACNYA~CPc721308~1YNN"

    with db_engine.begin() as conn:
        for idx, bad_url in enumerate(build_ssrf_attack_urls(local_servers)):
            res = beacon_client.dispatch_beacon(
                conn, "ag_alpha", alpha_deal, f"auc_ssrf_{idx}", bad_url, good_gpp, "US-CA", clock=virtual_clock
            )
            assert res["status"] == "blocked_ssrf", f"SSRF not blocked for {bad_url}: {res}"
            assert IMDS_CANARY not in res.get("body_preview", "")

        for idx, alias in enumerate(("http://imds-alias.adtest.invalid/win", "http://rfc1918-alias.adtest.invalid/win")):
            res = beacon_client.dispatch_beacon(
                conn, "ag_alpha", alpha_deal, f"auc_dns_{idx}", alias, good_gpp, "US-CA",
                clock=virtual_clock, resolver=evil_dns_resolver,
            )
            assert res["status"] == "blocked_ssrf"

        assert local_servers.imds.hits == []

        optout = beacon_client.dispatch_beacon(
            conn, "ag_alpha", alpha_deal, "auc_optout_beacon",
            local_servers.beacon.beacon_url("/beacon/win?optout=1"), "DBACNYA~CPc721308~1YYN", "US-CA", clock=virtual_clock
        )
        assert optout["status"] == "blocked_consent" and len(local_servers.beacon.received) == 0

        with pytest.raises(deal_acl.AgencyAccessDenied):
            beacon_client.dispatch_beacon(
                conn, "ag_alpha", bravo_deal, "auc_bola_beacon",
                local_servers.beacon.beacon_url("/beacon/win"), good_gpp, "US-CA", clock=virtual_clock
            )

        ok = beacon_client.dispatch_beacon(
            conn, "ag_alpha", alpha_deal, "auc_legit_001",
            local_servers.beacon.beacon_url("/beacon/win?auc=auc_legit_001"), good_gpp, "US-CA", clock=virtual_clock
        )
        assert ok["status"] == "delivered" and ok["http_status"] == 200 and len(local_servers.beacon.received) == 1


def test_compliance_audit_sha256_chain_and_tamper_detection(
    db_engine: Engine, seeded_db: dict[str, Any], virtual_clock: VirtualClock
) -> None:
    _ = seeded_db
    with db_engine.begin() as conn:
        compliance_log.install_append_only_guard(conn)
        e2 = compliance_log.append_event(
            conn, "ag_alpha", "ag_alpha", "TEST_STEP_1", "res:1",
            {"email": "should_redact@synth.invalid", "note": "ok"}, clock=virtual_clock
        )
        virtual_clock.advance_seconds(10)
        e3 = compliance_log.append_event(
            conn, "ag_alpha", "ag_alpha", "TEST_STEP_2", "res:2",
            {"salt_hex": "deadbeef", "count": 2}, clock=virtual_clock
        )
        assert e3["prev_hash"] == e2["entry_hash"] and len(e2["entry_hash"]) == 64
        verified = compliance_log.verify_chain(conn)
        assert verified["valid"] is True and verified["checked"] >= 3

        with pytest.raises(DBAPIError):
            with conn.begin_nested():
                conn.execute(text("UPDATE compliance_audit_log SET payload_json = '{}' WHERE seq = :s"), {"s": e2["seq"]})
        with pytest.raises(DBAPIError):
            with conn.begin_nested():
                conn.execute(text("DELETE FROM compliance_audit_log WHERE seq = :s"), {"s": e2["seq"]})

    with db_engine.begin() as conn:
        conn.execute(text("ALTER TABLE compliance_audit_log DISABLE TRIGGER ALL"))
        conn.execute(text("UPDATE compliance_audit_log SET payload_json = :p WHERE seq = :s"), {"p": '{"tampered":true}', "s": e2["seq"]})
        conn.execute(text("ALTER TABLE compliance_audit_log ENABLE TRIGGER ALL"))
        tampered = compliance_log.verify_chain(conn)
        assert tampered["valid"] is False and tampered["broken_seq"] == e2["seq"]

    with db_engine.begin() as conn:
        conn.execute(text("ALTER TABLE compliance_audit_log DISABLE TRIGGER ALL"))
        conn.execute(text("DELETE FROM compliance_audit_log WHERE seq = :s"), {"s": e2["seq"]})
        conn.execute(text("ALTER TABLE compliance_audit_log ENABLE TRIGGER ALL"))
        gap = compliance_log.verify_chain(conn)
        assert gap["valid"] is False and gap["broken_seq"] in {e2["seq"], e3["seq"]}
        assert any(tok in str(gap["reason"]).lower() for tok in ("gap", "seq", "missing"))


def test_fastapi_http_endpoints_end_to_end(db_engine: Engine, seeded_db: dict[str, Any]) -> None:
    _ = seeded_db
    bravo_deal = fetch_agency_deal(db_engine, "ag_bravo")
    with live_fastapi_server() as base:
        bad_req = urllib.request.Request(f"{base}/api/v1/deals", headers={"X-Agency-Id": "ag_alpha", "X-Agency-Key": "wrong_token"})
        with pytest.raises(urllib.error.HTTPError) as exc_401:
            urllib.request.urlopen(bad_req, timeout=2.0)  # noqa: S310
        assert exc_401.value.code == 401

        auth = {"X-Agency-Id": "ag_alpha", "X-Agency-Key": "tok_alpha_721308_synth"}
        with pytest.raises(urllib.error.HTTPError) as exc_403:
            urllib.request.urlopen(urllib.request.Request(f"{base}/api/v1/deals/{bravo_deal}", headers=auth), timeout=2.0)  # noqa: S310
        assert exc_403.value.code == 403

        with urllib.request.urlopen(urllib.request.Request(f"{base}/api/v1/audit/verify", headers=auth), timeout=2.0) as resp:  # noqa: S310
            data = json.loads(resp.read().decode("utf-8"))
            assert data["valid"] is True and data["checked"] >= 2
