-- Programmatic DSP Deal & Audience-Segment Schema (Seed 721308)

DROP TABLE IF EXISTS compliance_audit_log CASCADE;
DROP TABLE IF EXISTS beacon_deliveries CASCADE;
DROP TABLE IF EXISTS seat_spend_rollups CASCADE;
DROP TABLE IF EXISTS rtb_events CASCADE;
DROP TABLE IF EXISTS subject_salts CASCADE;
DROP TABLE IF EXISTS deals CASCADE;
DROP TABLE IF EXISTS agencies CASCADE;

CREATE TABLE agencies (
    agency_id TEXT PRIMARY KEY,
    agency_name TEXT NOT NULL,
    api_key_hash TEXT NOT NULL,
    seat_code TEXT NOT NULL UNIQUE,
    daily_budget_usd NUMERIC(18, 4) NOT NULL CHECK (daily_budget_usd > 0)
);

CREATE TABLE deals (
    deal_id TEXT PRIMARY KEY,
    agency_id TEXT NOT NULL REFERENCES agencies(agency_id),
    deal_name TEXT NOT NULL,
    segment_code TEXT NOT NULL,
    floor_cpm_usd NUMERIC(18, 4) NOT NULL CHECK (floor_cpm_usd > 0),
    daily_cap_usd NUMERIC(18, 4) NOT NULL CHECK (daily_cap_usd > 0),
    pacing_multiplier NUMERIC(8, 4) NOT NULL DEFAULT 1.0000 CHECK (pacing_multiplier > 0),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'paused')),
    beacon_url TEXT NOT NULL
);

CREATE INDEX idx_deals_agency ON deals(agency_id);

CREATE TABLE subject_salts (
    subject_key TEXT PRIMARY KEY,
    agency_id TEXT NOT NULL REFERENCES agencies(agency_id),
    salt_hex TEXT NOT NULL,
    shredded BOOLEAN NOT NULL DEFAULT FALSE,
    shredded_at TIMESTAMPTZ
);

CREATE INDEX idx_subject_salts_agency ON subject_salts(agency_id);

CREATE TABLE rtb_events (
    event_id BIGSERIAL PRIMARY KEY,
    auction_id TEXT NOT NULL UNIQUE,
    agency_id TEXT NOT NULL REFERENCES agencies(agency_id),
    deal_id TEXT NOT NULL REFERENCES deals(deal_id),
    subject_key TEXT NOT NULL,
    subject_email_plain TEXT,
    subject_device_id TEXT,
    subject_token TEXT NOT NULL,
    segment_code TEXT NOT NULL,
    jurisdiction TEXT NOT NULL,
    gpp_string TEXT NOT NULL,
    gpc_signal BOOLEAN NOT NULL DEFAULT FALSE,
    bid_cpm_usd NUMERIC(18, 4) NOT NULL CHECK (bid_cpm_usd >= 0),
    clearing_price_usd NUMERIC(18, 4) NOT NULL CHECK (clearing_price_usd >= 0),
    won BOOLEAN NOT NULL,
    pii_scrubbed BOOLEAN NOT NULL DEFAULT FALSE,
    event_ts TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_rtb_agency_deal ON rtb_events(agency_id, deal_id);
CREATE INDEX idx_rtb_agency_subject ON rtb_events(agency_id, subject_key);

CREATE TABLE seat_spend_rollups (
    agency_id TEXT NOT NULL REFERENCES agencies(agency_id),
    deal_id TEXT NOT NULL REFERENCES deals(deal_id),
    won_impressions INTEGER NOT NULL CHECK (won_impressions >= 0),
    total_spend_usd NUMERIC(18, 4) NOT NULL CHECK (total_spend_usd >= 0),
    PRIMARY KEY (agency_id, deal_id)
);

CREATE TABLE beacon_deliveries (
    delivery_id BIGSERIAL PRIMARY KEY,
    agency_id TEXT NOT NULL REFERENCES agencies(agency_id),
    deal_id TEXT NOT NULL REFERENCES deals(deal_id),
    auction_id TEXT NOT NULL,
    target_url TEXT NOT NULL,
    resolved_ip TEXT,
    status TEXT NOT NULL CHECK (status IN ('delivered', 'blocked_ssrf', 'blocked_consent', 'error')),
    http_status INTEGER,
    reason TEXT,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_beacon_agency_deal ON beacon_deliveries(agency_id, deal_id);

CREATE TABLE compliance_audit_log (
    seq BIGSERIAL PRIMARY KEY,
    event_ts TIMESTAMPTZ NOT NULL,
    agency_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);

CREATE INDEX idx_audit_agency ON compliance_audit_log(agency_id, seq);
