# Changelog

## 1.1.0 — 2026-12-05

- **`install.sh`**: one-command installer for Raspberry Pi OS (also works on Debian and Ubuntu).
  - Installs packages, creates the local PostgreSQL DB and user with a random password, builds the venv (compiles psycopg2 if no wheel), writes the config, creates the schema, hooks Apache in after a config test, and enables the dashboard service with a health check.
  - Re-run to upgrade. The existing config and passwords are kept.
  - `--lan` / `--listen` / `--port` options. When the dashboard is exposed beyond localhost, an admin login is generated automatically.
  - `--no-local-db --dsn …` for an external PostgreSQL server.
  - `--uninstall` (keeps data) and `--uninstall --purge`. Uninstall never starts a stopped Apache.
- README: quick-install section.

## 1.0.1 — 2026-12-04

- Dashboard default port changed from 8050 to **5999**.
- systemd service now reads `DASH_HOST` / `DASH_PORT` from `config.env`, so the port is set in one place.

## 1.0.0 — 2026-12-03

First release.

- `logger.py`: Apache piped logger that writes every request to PostgreSQL (`apache_requests`) and keeps an hourly per-user rollup (`apache_traffic_hourly`).
  - Attributes traffic to the authenticated user, the client IP, or the user with IP as fallback (`IDENT_MODE`).
  - Threaded reader/writer so a slow or unreachable database never blocks Apache.
  - Spool file for DB outages and queue overflow, replayed automatically.
  - Tables created automatically. Hourly pruning by retention settings.
  - Query strings are not stored.
- `dashboard.py`: Flask dashboard with KPIs, a stacked bandwidth chart of the top 5 users, a sortable and filterable user table, and a per-user drill-down (traffic chart, status codes, top paths, source IPs, last 50 requests). Ranges are 1h, 24h, 7d and 30d, with a vhost filter, 30 s auto-refresh and optional HTTP Basic login.
- Chart.js 4.4.4 bundled locally (works without internet).
- Apache `GlobalLog` snippet, example config, systemd unit for the dashboard.
- Tested on Apache 2.4.58 with PostgreSQL 16: per-user attribution, byte counts, DB-outage spool and replay, and graceful restart with no lost lines.
