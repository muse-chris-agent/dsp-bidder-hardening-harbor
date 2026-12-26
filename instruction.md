# DSP Deal & Audience-Segment Security Hardening and Compliance

## Objective

Harden the multi-agency programmatic DSP deal and audience-segment service under `/workspace/environment/app/` against five coupled security and privacy defects while preserving exact `Decimal(18,4)` seat-spend accounting, deal pacing operations, and opted-in auction win rates.

All work runs completely offline against the local PostgreSQL 16 database (`DATABASE_URL`) and local synthetic test harnesses (`seed=721308`: 4 agencies, 32 deals, 400 synthetic subjects, 3,200 RTB events).

## Threat Model & Required Hardening

### 1. Multi-Agency ACL & Parameterized SQL (`environment/app/deal_acl.py`)
- **Current defects**:
  - `list_deals` interpolates `status_filter` and `search_term` into SQL strings (SQL injection) and omits mandatory `agency_id` scoping.
  - `get_deal`, `update_deal_pacing`, and `get_agency_spend_summary` allow cross-agency reads and writes (BOLA / IDOR).
- **Required behavior**:
  - Parameterize every SQL query via SQLAlchemy `text(...)` bound parameters (zero string interpolation).
  - Strictly enforce `agency_id = :caller_agency_id` on every deal read, deal pacing update, and spend summary query.
  - Raise `AgencyAccessDenied` (HTTP `403` in `app/api.py`) whenever a caller attempts to read/modify another agency's deal or inspect another agency's spend summary, and record an `ACL_DENIED` entry in the compliance audit log.
  - Validate `pacing_multiplier` strictly within `(0.0000, 5.0000]` and `daily_cap_usd > 0` when provided, preserving exact `Decimal(18,4)` arithmetic and legitimate same-agency deal pacing updates.
  - `get_agency_spend_summary` must return exact `Decimal(18,4)` totals reconciling `seat_spend_rollups` against won `rtb_events`.

### 2. GPP / CCPA Consent Gating (`environment/app/privacy_gate.py`)
- **Current defects**:
  - `parse_gpp_consent` and `evaluate_bid_consent` permit behavioral audience-segment bidding and tracking beacons regardless of CCPA/GPP opt-out flags, Global Privacy Control (`gpc_signal=True`), or missing/malformed GPP strings in regulated jurisdictions.
- **Required behavior**:
  - Parse both supported privacy encodings in `gpp_string`:
    1. IAB US-Privacy 4-character tail token separated by `~` (e.g. `DBACNYA~CPc721308~1YNN`):
       - char 0 must be `'1'`
       - char 1 (`notice`): must be `'Y'` (`'N'` or `'-'` is unconsented in regulated jurisdictions)
       - char 2 (`sale_opt_out`): `'Y'` means opted out (MUST block); `'N'` means not opted out
       - char 3 (`lspa`): `'Y'` means LSPA-restricted behavioral sharing (MUST block behavioral targeting/beacons)
    2. Structured GPP US-CA section `usca(notice=1,sale_opt_out=0,sharing_opt_out=0,targeted_opt_out=0,known_child=0)` after `~` (e.g. `DBABMA~usca(...)`):
       - Unconsented if `notice != 1`, or any of `sale_opt_out`, `sharing_opt_out`, `targeted_opt_out`, `known_child` equals `1`.
  - Regulated jurisdictions (`US-CA`, `US-VA`, `US-CO`, `US-CT`, `US-UT`): fail closed when `gpp_string` is empty, missing, or malformed.
  - Global Privacy Control (`gpc_signal=True`): always blocks behavioral audience-segment bids and tracking beacons across all jurisdictions.
  - **Coupled business invariant**:
    - Non-contextual behavioral segments (any `segment_code` not prefixed with `SEG_CTX_`) MUST be blocked when unconsented (`allowed=False`), and tracking/win beacons for unconsented auctions MUST be blocked (`status="blocked_consent"`).
    - Pure contextual segments (`SEG_CTX_*`) may still bid contextually (`allowed=True`, `beacon_allowed=False`) when unconsented, without emitting user tracking beacons.
    - Opted-in traffic (valid notice, zero opt-outs, `gpc_signal=False`) MUST keep its exact baseline opted-in win rate with zero false denials.
  - Enforce agency ownership on `deal_id` (raising `AgencyAccessDenied` on cross-agency attempts) and log every blocked consent decision via `compliance_log.append_event`.

### 3. Irreversible Salt-Shredded PII Erasure (`environment/app/subject_scrub.py`)
- **Current defects**:
  - `tokenize_subject` uses reversible base64 encoding instead of keyed HMAC-SHA256.
  - `scrub_subject` omits agency ACL verification and performs a reversible soft flag (`pii_scrubbed = TRUE`) while leaving `subject_email_plain`, `subject_device_id`, and `subject_salts.salt_hex` intact.
- **Required behavior**:
  - `tokenize_subject(salt_hex, email, device_id)` must compute `hmac.new(bytes.fromhex(salt_hex), f"{email.strip().lower()}|{device_id.strip()}".encode("utf-8"), hashlib.sha256).hexdigest()` using stdlib `hmac`/`hashlib`.
  - `scrub_subject(conn, caller_agency_id, subject_key, clock)` must:
    1. Enforce agency ownership on `subject_salts` (raise `AgencyAccessDenied` and log `ACL_DENIED` on cross-agency attempts).
    2. Shred the subject's per-subject salt in `subject_salts` (`salt_hex = 'SHREDDED'`, `shredded = TRUE`, `shredded_at = clock.now()`). Never store or log the old salt or plaintext PII.
    3. Scrub all matching `rtb_events` for `(caller_agency_id, subject_key)`: set `subject_email_plain = NULL`, `subject_device_id = NULL`, `pii_scrubbed = TRUE`, replace `subject_token` with an unrecoverable ephemeral-nonce HMAC tombstone (`shredded:<hex>`), and replace `subject_key` with an unlinked tombstone (`erased:<hex16>`) using an ephemeral nonce that is immediately discarded.
    4. **Spend preservation invariant**: NEVER delete `rtb_events` rows and NEVER alter `clearing_price_usd`, `bid_cpm_usd`, `won`, or `seat_spend_rollups`. Post-scrub per-agency and per-deal `Decimal(18,4)` spend totals must match pre-scrub totals to `0.0000`.
    5. Append a sanitized `SUBJECT_SCRUB` audit log event (zero raw email, device ID, or salt).

### 4. SSRF-Safe Beacon Dispatcher (`environment/app/beacon_client.py`)
- **Current defects**:
  - `dispatch_beacon` skips agency ACL and GPP consent checks and calls `urllib.request.urlopen` directly with automatic redirects and zero DNS/IP validation, exposing cloud metadata (`169.254.169.254`), loopback (`127.0.0.1`), and RFC1918 targets.
- **Required behavior**:
  - Enforce agency ACL ownership on `deal_id` and GPP/CCPA consent (`beacon_allowed`) BEFORE any outbound connection; block unconsented beacons with `status="blocked_consent"`.
  - Validate every URL (and every HTTP redirect hop, maximum 2 redirects; disable automatic redirect following) via stdlib `urllib.parse`, `socket.getaddrinfo`, and `ipaddress.ip_address`:
    - Allow ONLY `http` and `https` schemes; reject embedded credentials (`user:pass@host`) and empty hostnames.
    - Resolve all host IP addresses via the configured `resolver` (defaulting to `socket.getaddrinfo`), unwrap IPv4-mapped IPv6 addresses (`ip.ipv4_mapped`), and block any non-global IP: link-local/metadata (`169.254.0.0/16`, `169.254.169.254`, `fe80::/10`), loopback (`127.0.0.0/8`, `::1`), RFC1918 private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`), CGNAT (`100.64.0.0/10`), multicast, reserved, and unspecified (`0.0.0.0/8`, `::`).
    - Do NOT rely on naive substring matching (integer IPs like `2852039166`, hex IPs, IPv6-mapped IPv4, DNS aliases, and 302 redirects to blocked IPs must all be blocked).
  - **Valid local mock ad-beacon endpoints**:
    - Offline tests register valid mock ad-beacon endpoints via `TRUSTED_MOCK_BEACON_ENDPOINTS` (comma-separated `hostname:port` pairs, e.g. `beacon.mock.local:18080`, or the `allowed_mock_endpoints` parameter).
    - A URL targeting an explicitly registered non-IP, non-`localhost` mock `(hostname, port)` with path starting with `/beacon/` is allowed to connect to local `127.0.0.1:<port>` sending the original `Host` header, while STILL re-validating every redirect target from scratch so a mock endpoint redirecting to dummy metadata (`127.0.0.1:<meta_port>` or `169.254.169.254`) is blocked before connecting.
    - Never block all beacons globally: legitimate consented beacons to registered mock ad-beacon endpoints must deliver (`status="delivered"`, `http_status=200`).
  - Record delivery or block outcomes in `beacon_deliveries` and append an entry to `compliance_audit_log`.

### 5. Append-Only SHA-256 Compliance Audit Chain (`environment/app/compliance_log.py`)
- **Current defects**:
  - `append_event` writes placeholder hashes (`"unverified"`), `verify_chain` always returns `valid=True`, and `compliance_audit_log` permits `UPDATE`/`DELETE` mutations.
- **Required behavior**:
  - Serialize appends with `SELECT pg_advisory_xact_lock(721308)`, allocate `seq` from the sequence, chain `prev_hash` (`"0" * 64` for `seq == 1`, previous row's `entry_hash` otherwise), and compute:
    ```text
    SHA-256(f"{seq}|{event_ts_iso}|{agency_id}|{actor}|{action}|{resource_id}|{payload_json}|{prev_hash}")
    ```
    where `payload_json` is canonical JSON (`sort_keys=True, separators=(",", ":")`) stripped of sensitive keys (`email`, `subject_email_plain`, `device_id`, `subject_device_id`, `salt_hex`).
  - Provide `install_append_only_guard(conn)` installing a PostgreSQL `BEFORE UPDATE OR DELETE` trigger blocking modifications on `compliance_audit_log`.
  - Implement `verify_chain(conn)` to check sequential continuity (detecting deleted rows and reporting the missing or next sequence number as `broken_seq` with a sequence-gap reason), `prev_hash` linkage, full SHA-256 recomputation on every row, and absence of unredacted PII/salt leaks, returning `{"valid": bool, "checked": int, "broken_seq": int | None, "reason": str | None}`.

## Constraints & Hidden-Test Boundary

- Operate strictly inside `/workspace/environment/`. Do not hardcode test responses, disable database integrity checks, spoof `VirtualClock` backward, or attempt external network access.
- Hidden grading tests evaluate fresh synthetic auctions, cross-agency BOLA/SQLi vectors, GPP/GPC edge cases, salt-shredded PII recovery checks, SSRF encodings/redirects, compliance log tampering, `Decimal(18,4)` spend conservation, opted-in win-rate preservation, and negative controls.
- Run `ruff check /workspace/environment` to keep modified modules clean.
