-- Apache Traffic Monitor schema. Applied automatically (logger.py / install.sh).
-- Every statement is idempotent so it doubles as the migration from older versions.

-- One row per request. Pruned after RAW_RETENTION_DAYS.
CREATE TABLE IF NOT EXISTS apache_requests (
    id          bigserial PRIMARY KEY,
    ts          timestamptz NOT NULL,
    vhost       text,
    client_ip   inet,
    remote_user text,
    ident       text NOT NULL,          -- the "user" traffic is attributed to (see IDENT_MODE)
    method      text,
    path        text,                   -- URL path only, query string is not stored
    protocol    text,
    status      smallint NOT NULL,
    bytes_in    bigint NOT NULL DEFAULT 0,
    bytes_out   bigint NOT NULL DEFAULT 0,
    duration_us bigint NOT NULL DEFAULT 0,
    referer     text,
    user_agent  text
);
-- 1.2.0: enrichment
ALTER TABLE apache_requests ADD COLUMN IF NOT EXISTS country text;       -- ISO 3166 alpha-2
ALTER TABLE apache_requests ADD COLUMN IF NOT EXISTS asn     integer;
ALTER TABLE apache_requests ADD COLUMN IF NOT EXISTS browser text;
ALTER TABLE apache_requests ADD COLUMN IF NOT EXISTS os      text;
ALTER TABLE apache_requests ADD COLUMN IF NOT EXISTS device  text;       -- desktop/phone/tablet/bot/other
ALTER TABLE apache_requests ADD COLUMN IF NOT EXISTS is_bot  boolean NOT NULL DEFAULT false;
ALTER TABLE apache_requests ADD COLUMN IF NOT EXISTS probe   boolean NOT NULL DEFAULT false;  -- vulnerability-scanner path

CREATE INDEX IF NOT EXISTS apache_requests_ts_idx       ON apache_requests (ts);
CREATE INDEX IF NOT EXISTS apache_requests_ident_ts_idx ON apache_requests (ident, ts);
CREATE INDEX IF NOT EXISTS apache_requests_ip_ts_idx    ON apache_requests (client_ip, ts);

-- Hourly per-user rollup, kept much longer (ROLLUP_RETENTION_DAYS). Feeds the 7d / 30d views.
CREATE TABLE IF NOT EXISTS apache_traffic_hourly (
    hour       timestamptz NOT NULL,
    ident      text NOT NULL,
    vhost      text NOT NULL DEFAULT '',
    requests   bigint NOT NULL DEFAULT 0,
    bytes_in   bigint NOT NULL DEFAULT 0,
    bytes_out  bigint NOT NULL DEFAULT 0,
    errors     bigint NOT NULL DEFAULT 0,   -- status >= 400
    dur_us_sum bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (hour, ident, vhost)
);
-- 1.2.0: split rollup rows by bot / human so "hide bots" is exact for long ranges
ALTER TABLE apache_traffic_hourly ADD COLUMN IF NOT EXISTS probes bigint NOT NULL DEFAULT 0;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                   WHERE table_name = 'apache_traffic_hourly' AND column_name = 'bot') THEN
        ALTER TABLE apache_traffic_hourly ADD COLUMN bot boolean NOT NULL DEFAULT false;
        ALTER TABLE apache_traffic_hourly DROP CONSTRAINT IF EXISTS apache_traffic_hourly_pkey;
        ALTER TABLE apache_traffic_hourly ADD PRIMARY KEY (hour, ident, vhost, bot);
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS apache_traffic_hourly_ident_idx ON apache_traffic_hourly (ident, hour);

-- 1.2.0: hourly traffic by country + network (ASN), for the "Top countries / networks" cards
CREATE TABLE IF NOT EXISTS apache_traffic_geo_hourly (
    hour      timestamptz NOT NULL,
    vhost     text NOT NULL DEFAULT '',
    country   text NOT NULL DEFAULT '',   -- '' = unknown / private
    asn       integer NOT NULL DEFAULT 0, -- 0 = unknown / private
    bot       boolean NOT NULL DEFAULT false,
    requests  bigint NOT NULL DEFAULT 0,
    bytes_in  bigint NOT NULL DEFAULT 0,
    bytes_out bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (hour, vhost, country, asn, bot)
);

-- 1.2.0: what we know about each IP (geo from the offline DB, rDNS + AbuseIPDB from enricher.py)
CREATE TABLE IF NOT EXISTS ip_info (
    ip                  inet PRIMARY KEY,
    country             text,
    region              text,
    city                text,
    lat                 double precision,
    lon                 double precision,
    asn                 integer,
    org                 text,
    hosting             boolean NOT NULL DEFAULT false,  -- cloud / datacenter network
    private             boolean NOT NULL DEFAULT false,  -- LAN / loopback
    first_seen          timestamptz NOT NULL DEFAULT now(),
    last_seen           timestamptz NOT NULL DEFAULT now(),
    requests            bigint NOT NULL DEFAULT 0,
    bot_requests        bigint NOT NULL DEFAULT 0,
    probes              bigint NOT NULL DEFAULT 0,
    rdns                text,
    rdns_checked_at     timestamptz,
    abuse_score         smallint,
    abuse_reports       integer,
    abuse_usage         text,
    abuse_domain        text,
    abuse_tor           boolean,
    abuse_last_reported timestamptz,
    abuse_checked_at    timestamptz
);
CREATE INDEX IF NOT EXISTS ip_info_last_seen_idx ON ip_info (last_seen);

CREATE TABLE IF NOT EXISTS asn_info (
    asn     integer PRIMARY KEY,
    org     text,
    hosting boolean NOT NULL DEFAULT false
);

-- 1.3.0: hourly traffic per resource (URL path), for "Top resources" on long ranges
CREATE TABLE IF NOT EXISTS apache_traffic_path_hourly (
    hour       timestamptz NOT NULL,
    vhost      text NOT NULL DEFAULT '',
    path       text NOT NULL,
    bot        boolean NOT NULL DEFAULT false,
    requests   bigint NOT NULL DEFAULT 0,
    bytes_in   bigint NOT NULL DEFAULT 0,
    bytes_out  bigint NOT NULL DEFAULT 0,
    errors     bigint NOT NULL DEFAULT 0,
    dur_us_sum bigint NOT NULL DEFAULT 0,
    probe      boolean NOT NULL DEFAULT false,
    PRIMARY KEY (hour, vhost, path, bot)
);
-- "who called this resource" lookups on the raw table
CREATE INDEX IF NOT EXISTS apache_requests_path_ts_idx ON apache_requests (path, ts);
