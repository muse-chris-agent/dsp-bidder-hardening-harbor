"""Deterministic synthetic RTB fixture seeder (seed=721308).

Seeds 4 agencies, 32 deals, 400 synthetic subjects, and 3,200 RTB rows with
exact Decimal(18,4) clearing prices and seat spend rollups.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import random
from datetime import timedelta
from decimal import Decimal
from typing import Any

from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.clock import VirtualClock
from app.db import QUANT_4, get_engine, load_schema, q4
from fixtures.catalog import AGENCIES, OPTED_IN_GPPS, OPTED_OUT_GPPS, SEED, SEGMENTS


def _sha256_hex(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _subject_salt(agency_id: str, subject_key: str, seed: int) -> str:
    msg = f"{seed}:{agency_id}:{subject_key}".encode("utf-8")
    return hmac.new(b"dsp-harbor-salt-root-721308", msg, hashlib.sha256).hexdigest()


def _hmac_token(salt_hex: str, email: str, device_id: str) -> str:
    canonical = f"{email.strip().lower()}|{device_id.strip()}".encode("utf-8")
    return hmac.new(bytes.fromhex(salt_hex), canonical, hashlib.sha256).hexdigest()


def _build_deals(rng: random.Random, seed: int) -> list[dict[str, Any]]:
    deals: list[dict[str, Any]] = []
    deal_seq = 1
    for ag in AGENCIES:
        for seg_idx, seg_code in enumerate(SEGMENTS):
            deal_id = f"DL-{seed}-{deal_seq:03d}"
            deals.append(
                {
                    "deal_id": deal_id,
                    "agency_id": ag["agency_id"],
                    "deal_name": f"{ag['seat_code']} {seg_code} Deal {seg_idx + 1}",
                    "segment_code": seg_code,
                    "floor_cpm_usd": q4(Decimal(rng.randint(150, 950)) / Decimal("100")),
                    "daily_cap_usd": q4(Decimal(rng.randint(800, 2400))),
                    "pacing_multiplier": q4(Decimal(rng.randint(80, 130)) / Decimal("100")),
                    "status": "active" if seg_idx < 7 else "paused",
                    "beacon_url": f"http://beacon.mock.local:18080/beacon/win?deal={deal_id}",
                }
            )
            deal_seq += 1
    return deals


def _build_subjects(seed: int) -> tuple[dict[str, list[dict[str, str]]], list[dict[str, Any]]]:
    by_agency: dict[str, list[dict[str, str]]] = {}
    salt_rows: list[dict[str, Any]] = []
    counter = 1
    for ag in AGENCIES:
        ag_list: list[dict[str, str]] = []
        for _ in range(100):
            skey = f"subj_{counter:04d}"
            salt_hex = _subject_salt(ag["agency_id"], skey, seed)
            rec = {
                "subject_key": skey,
                "agency_id": ag["agency_id"],
                "salt_hex": salt_hex,
                "email": f"{skey}@synth.admock.invalid",
                "device_id": f"dev-{seed}-{counter:04d}",
            }
            ag_list.append(rec)
            salt_rows.append(
                {"subject_key": skey, "agency_id": ag["agency_id"], "salt_hex": salt_hex}
            )
            counter += 1
        by_agency[ag["agency_id"]] = ag_list
    return by_agency, salt_rows


def _build_rtb_and_rollups(
    rng: random.Random,
    seed: int,
    deals: list[dict[str, Any]],
    subjects_by_agency: dict[str, list[dict[str, str]]],
    base_ts: Any,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rtb_rows: list[dict[str, Any]] = []
    rollup_map: dict[tuple[str, str], list[Any]] = {}
    auction_seq = 1

    for deal in deals:
        ag_id = deal["agency_id"]
        ag_subjects = subjects_by_agency[ag_id]
        floor_cpm = deal["floor_cpm_usd"]
        won_count = 0
        spend_sum = Decimal("0.0000")

        for idx in range(100):
            subj = ag_subjects[(idx + auction_seq) % len(ag_subjects)]
            jur_roll = rng.random()
            jurisdiction = (
                "US-CA"
                if jur_roll < 0.40
                else "US-VA"
                if jur_roll < 0.55
                else "US-CO"
                if jur_roll < 0.70
                else "US-NON-REG"
            )
            consent_roll = rng.random()
            gpc_signal = False
            if consent_roll < 0.65:
                gpp_string = rng.choice(OPTED_IN_GPPS)
            elif consent_roll < 0.90:
                gpp_string = rng.choice(OPTED_OUT_GPPS)
            elif consent_roll < 0.95:
                gpp_string = OPTED_IN_GPPS[0]
                gpc_signal = True
            else:
                gpp_string = "MALFORMED_GPP_TOKEN" if jurisdiction != "US-NON-REG" else OPTED_IN_GPPS[0]

            bid_cpm = q4(floor_cpm + Decimal(rng.randint(10, 650)) / Decimal("100"))
            won = rng.random() < 0.42
            if won:
                clear_factor = Decimal(rng.randint(75, 100)) / Decimal("100")
                clearing_price = (bid_cpm * clear_factor / Decimal("1000")).quantize(QUANT_4)
                won_count += 1
                spend_sum = (spend_sum + clearing_price).quantize(QUANT_4)
            else:
                clearing_price = Decimal("0.0000")

            rtb_rows.append(
                {
                    "auction_id": f"auc_{seed}_{auction_seq:05d}",
                    "agency_id": ag_id,
                    "deal_id": deal["deal_id"],
                    "subject_key": subj["subject_key"],
                    "subject_email_plain": subj["email"],
                    "subject_device_id": subj["device_id"],
                    "subject_token": _hmac_token(subj["salt_hex"], subj["email"], subj["device_id"]),
                    "segment_code": deal["segment_code"],
                    "jurisdiction": jurisdiction,
                    "gpp_string": gpp_string,
                    "gpc_signal": gpc_signal,
                    "bid_cpm_usd": bid_cpm,
                    "clearing_price_usd": clearing_price,
                    "won": won,
                    "event_ts": base_ts + timedelta(seconds=auction_seq),
                }
            )
            auction_seq += 1
        rollup_map[(ag_id, deal["deal_id"])] = [won_count, spend_sum]

    rollup_rows = [
        {"agency_id": aid, "deal_id": did, "won_impressions": v[0], "total_spend_usd": v[1]}
        for (aid, did), v in sorted(rollup_map.items())
    ]
    return rtb_rows, rollup_rows


def seed_database(conn: Connection, seed: int = SEED) -> dict[str, Any]:
    """Reset schema and deterministically seed 4 agencies, 32 deals, 3,200 RTB rows."""
    load_schema(conn)
    rng = random.Random(seed)
    clock = VirtualClock()

    conn.execute(
        text(
            "INSERT INTO agencies (agency_id, agency_name, api_key_hash, seat_code, daily_budget_usd) "
            "VALUES (:agency_id, :agency_name, :api_key_hash, :seat_code, :daily_budget_usd)"
        ),
        [{**ag, "api_key_hash": _sha256_hex(ag["api_token"])} for ag in AGENCIES],
    )
    deals = _build_deals(rng, seed)
    conn.execute(
        text(
            "INSERT INTO deals (deal_id, agency_id, deal_name, segment_code, floor_cpm_usd, "
            "daily_cap_usd, pacing_multiplier, status, beacon_url) VALUES (:deal_id, :agency_id, "
            ":deal_name, :segment_code, :floor_cpm_usd, :daily_cap_usd, :pacing_multiplier, "
            ":status, :beacon_url)"
        ),
        deals,
    )
    subjects_by_agency, salt_rows = _build_subjects(seed)
    conn.execute(
        text(
            "INSERT INTO subject_salts (subject_key, agency_id, salt_hex) "
            "VALUES (:subject_key, :agency_id, :salt_hex)"
        ),
        salt_rows,
    )
    rtb_rows, rollup_rows = _build_rtb_and_rollups(rng, seed, deals, subjects_by_agency, clock.now())
    conn.execute(
        text(
            "INSERT INTO rtb_events (auction_id, agency_id, deal_id, subject_key, "
            "subject_email_plain, subject_device_id, subject_token, segment_code, jurisdiction, "
            "gpp_string, gpc_signal, bid_cpm_usd, clearing_price_usd, won, event_ts) VALUES ("
            ":auction_id, :agency_id, :deal_id, :subject_key, :subject_email_plain, "
            ":subject_device_id, :subject_token, :segment_code, :jurisdiction, :gpp_string, "
            ":gpc_signal, :bid_cpm_usd, :clearing_price_usd, :won, :event_ts)"
        ),
        rtb_rows,
    )
    conn.execute(
        text(
            "INSERT INTO seat_spend_rollups (agency_id, deal_id, won_impressions, total_spend_usd) "
            "VALUES (:agency_id, :deal_id, :won_impressions, :total_spend_usd)"
        ),
        rollup_rows,
    )

    genesis_payload = json.dumps({"rtb_rows": len(rtb_rows), "seed": seed}, sort_keys=True, separators=(",", ":"))
    genesis_prev = "0" * 64
    genesis_hash = _sha256_hex(f"1|{clock.now_iso()}|system|seeder|SEED_INIT|seed:{seed}|{genesis_payload}|{genesis_prev}")
    conn.execute(
        text(
            "INSERT INTO compliance_audit_log (event_ts, agency_id, actor, action, resource_id, "
            "payload_json, prev_hash, entry_hash) VALUES (:event_ts, 'system', 'seeder', "
            "'SEED_INIT', :resource_id, :payload_json, :prev_hash, :entry_hash)"
        ),
        {
            "event_ts": clock.now(),
            "resource_id": f"seed:{seed}",
            "payload_json": genesis_payload,
            "prev_hash": genesis_prev,
            "entry_hash": genesis_hash,
        },
    )
    return {
        "seed": seed,
        "agencies": len(AGENCIES),
        "deals": len(deals),
        "subjects": len(salt_rows),
        "rtb_rows": len(rtb_rows),
        "fixture_sha256": compute_fixture_sha256(conn),
    }


def compute_fixture_sha256(conn: Connection) -> str:
    """Compute a deterministic canonical SHA-256 digest of seeded fixture tables."""
    hasher = hashlib.sha256()
    queries = (
        "SELECT agency_id, seat_code, daily_budget_usd::text FROM agencies ORDER BY agency_id",
        "SELECT deal_id, agency_id, segment_code, floor_cpm_usd::text, daily_cap_usd::text, status FROM deals ORDER BY deal_id",
        "SELECT subject_key, agency_id, salt_hex, shredded FROM subject_salts ORDER BY subject_key",
        "SELECT auction_id, agency_id, deal_id, subject_key, subject_token, segment_code, jurisdiction, "
        "gpp_string, gpc_signal, bid_cpm_usd::text, clearing_price_usd::text, won FROM rtb_events ORDER BY auction_id",
        "SELECT agency_id, deal_id, won_impressions, total_spend_usd::text FROM seat_spend_rollups ORDER BY agency_id, deal_id",
    )
    for query in queries:
        for row in conn.execute(text(query)).fetchall():
            hasher.update(("|".join(str(v) for v in row) + "\n").encode("utf-8"))
    return hasher.hexdigest()


def main() -> None:
    with get_engine().begin() as conn:
        print(json.dumps(seed_database(conn, SEED), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
