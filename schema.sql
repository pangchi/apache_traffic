-- Apache Traffic Monitor schema (applied automatically by logger.py on connect).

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
CREATE INDEX IF NOT EXISTS apache_requests_ts_idx       ON apache_requests (ts);
CREATE INDEX IF NOT EXISTS apache_requests_ident_ts_idx ON apache_requests (ident, ts);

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
CREATE INDEX IF NOT EXISTS apache_traffic_hourly_ident_idx ON apache_traffic_hourly (ident, hour);
