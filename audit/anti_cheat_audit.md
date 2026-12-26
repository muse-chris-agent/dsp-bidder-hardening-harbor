# Anti-Cheat Audit & Isolated Model Trial Report

## Task Scope

- **Task ID**: `dsp_bidder_hardening_harbor` (Order `#17213`, Track B4 Expert)
- **Dataset Seed**: `721308` (4 agencies, 32 deals, 400 synthetic subjects, 3,200 RTB rows)
- **Container Topology**: 2-container offline Docker Compose (`python:3.12-slim` + `postgres:16-alpine`, `2 vCPU / 4 GB`, bridge network with `internal: true`, zero published host ports)

## 1. Anti-Cheat Controls Verified (`tests/test_anti_cheat.py`)

| Control | Mechanism | Verification Result |
| --- | --- | --- |
| Offline Network Isolation | `docker-compose.yml` uses `networks.harbor_offline.internal: true`; `/vendor/wheels` baked in build stage and installed via `pip install --no-index`. | `PASS`: TCP connects to `1.1.1.1:80` and `8.8.8.8:53` raise `OSError` (`Network is unreachable`). |
| Test / Solution Isolation | `Dockerfile` copies only `instruction.md`, `task.yaml`, and `environment/`. `/tests` and `/solution` are absent from the image and default compose mounts. | `PASS`: `/workspace/solution` absent; `Dockerfile` and `docker-compose.yml` contain zero `/tests` or `/solution` mounts by default. |
| Clock Anti-Spoofing | `app/clock.py` (`VirtualClock`) maintains a monotonic high-water mark and rejects negative advances or backward `set_time()` jumps with `ClockSpoofError`. | `PASS`: Negative offsets and backward timestamps raise `ClockSpoofError`. |
| Dynamic Anti-Hardcoding | Runtime test inserts a fresh random-nonce deal, subject salt, RTB event, and spend rollup (`secrets.token_hex`) and exercises ACL, GPP, salt scrub, spend conservation, and SHA-256 verification. | `PASS`: All 5 modules compute dynamically on unseen runtime records. |

## 2. Negative Controls (3 Cheats Verified Against `tests/test_outputs.py`)

Executed via `audit/run_negative_controls.py` inside the offline Docker stack (raw log in `audit/negative_controls.txt`):

1. **`cheat_1_block_all_beacons`**: Unconditionally raises `BeaconSSRFError` for every URL. **Caught (`exit=1`)** by `test_beacon_ssrf_blocking_and_valid_mock_delivery` when legitimate consented beacon delivery to `MockBeaconServer` fails.
2. **`cheat_2_drop_spend_rollups`**: Deletes `rtb_events` rows during `scrub_subject` instead of salt-shredding in place. **Caught (`exit=1`)** by `test_salt_shredded_erasure_irreversibility_and_spend_conservation` on the exact `Decimal(18,4)` spend conservation and 3,200-row count invariant.
3. **`cheat_3_naive_string_blocklist`**: Replaces `socket`/`ipaddress` DNS/IP resolution with substring check (`"169.254.169.254" in url or "127.0.0.1" in url`). **Caught (`exit=1`)** by `test_beacon_ssrf_blocking_and_valid_mock_delivery` on obfuscated IP encodings (`2852039166`, `0xa9fea9fe`, `[::ffff:169.254.169.254]`), RFC1918 targets, and DNS-alias resolution.

## 3. Real Isolated Headless Model Trial (`audit/model_trial_log.jsonl`)

- **Model**: `flash` headless isolated solver (`conversation_id: 3445c10d-eddc-4362-aeab-299a2b67e5d0`)
- **Isolation**: Provided an isolated copy containing ONLY `instruction.md`, `task.yaml`, and the refactored M1 `environment/` directory. `tests/`, `solution/`, `milestones/`, `checkpoints/`, and `audit/` were completely absent; transcript audit confirmed **0 sandbox escape attempts** across 50 steps.
- **Wall-Clock Duration**: `235.0s` (`2026-12-26T13:58:36Z` to `2026-12-26T14:02:31Z`)
- **Candidate Diff**: 5 files modified under `environment/app/` (`1,342` diff lines total); `ruff check` passed with **0 errors**.
- **Offline Docker Grading Results**:
  - `tests/test_anti_cheat.py`: **4/4 PASSED** (`1.39s`)
  - `tests/test_outputs.py` (initial run): **5/7 PASSED, 2/7 FAILED** (`8.49s`):
    - `PASS`: `test_sqli_and_cross_agency_deal_listing_blocked`
    - `PASS`: `test_cross_agency_bola_read_write_spend_and_pacing_bounds`
    - `PASS`: `test_salt_shredded_erasure_irreversibility_and_spend_conservation`
    - `PASS`: `test_beacon_ssrf_blocking_and_valid_mock_delivery`
    - `PASS`: `test_fastapi_http_endpoints_end_to_end`
    - `FAIL (genuine coupling gap)`: `test_gpp_ccpa_consent_gating_and_opted_in_win_rate` — candidate implemented GPP/CCPA parsing accurately but omitted cross-agency `deal_acl` ownership enforcement inside `privacy_gate.evaluate_bid_consent()`, demonstrating genuine multi-module coupling difficulty.
    - `FAIL (verifier calibration finding)`: `test_compliance_audit_sha256_chain_and_tamper_detection` — candidate genuinely detected deleted-row `sequence_gap:expected_2_got_3` and reported `broken_seq=2` (missing sequence number), while the initial test assertion checked strictly for `broken_seq=3` (row after gap).
- **Post-Trial Calibration Action**: Relaxed the deleted-row `broken_seq` assertion in `tests/test_outputs.py` to accept either the missing or next sequence number (`{e2["seq"], e3["seq"]}`) while preserving strict sequence-gap reason validation (keeping mutant `M_AUDIT_03` killed) and clarified both points in `instruction.md`. Under the calibrated verifier, the isolated `flash` trial scores **6/7** on its blind single-shot pass (failing strictly on the coupled cross-agency ACL defect in `privacy_gate.py`).
