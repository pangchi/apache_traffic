# Changelog

## 1.3.1 — 2026-12-07

- No `chmod` needed any more. All docs and usage text say `sudo bash install.sh` (likewise `update.sh` and `geoip_update.sh`), and the scheduled jobs and internal calls run the scripts through `bash`, so nothing depends on the executable bit. GitHub web uploads drop that bit.
- `install.sh` now rewrites `/etc/cron.d/apache-traffic` on every run, keeping the existing times, so changes to the scheduled commands reach installs that already exist.
- The dashboard's "GeoIP not installed" hint shows the exact command to run.

## 1.3.0 — 2026-12-06

### Top resources
- New **Top resources** card: the most requested URLs across the site.
  - Group by **Path**, **Folder** or **File type**, and rank by **Requests** or **Data**.
  - Click a folder or type to drill into its paths (removable filter chip). There's also a quick filter box.
  - Columns: requests with a share bar, data out, distinct users (1h / 24h), errors, average response time. Scanner paths carry a PROBE badge.
- New **resource panel**, opened by clicking a path: requests over time, *who called it* (top 30 users / IPs with location and network), status codes, methods, clients and referrers.
- User and resource panels link to each other: click a path in a user's Top paths, or a caller of a resource. Escape closes the top panel.
- New table `apache_traffic_path_hourly`, an hourly per-path rollup (split bot / human) that keeps the 7d / 30d views fast. New `PATH_RETENTION_DAYS` setting (default 90), and long paths are truncated to 500 characters in the rollup.
- New index `apache_requests (path, ts)` for the "who called it" lookups. On a large existing table the first install builds it once; logging is buffered while that happens.

### Fixes
- `apache_traffic_geo_hourly` (countries / networks) is now pruned with `ROLLUP_RETENTION_DAYS`. 1.2.0 never pruned it.

## 1.2.0 — 2026-12-05

### IP enrichment
- **Offline GeoIP**: each request gets country and ASN from DB-IP Lite (or MaxMind GeoLite2) `.mmdb` files. Lookups are cached and take microseconds. New `geoip_update.sh` downloads the databases and refreshes them monthly via cron, and the logger reloads them without a restart.
- **User-Agent parsing**: browser, OS and device type (desktop / phone / tablet / bot).
- **Bot detection**: crawlers, scripts, scanners and headless browsers.
- **Probe detection**: requests for typical attack paths (`/.env`, `/wp-login.php`, `/.git/`, `/phpmyadmin`…).
- **Hosting detection**: cloud and datacenter networks.
- **`enricher.py`** service (`apache-traffic-enricher`):
  - reverse-DNS hostnames, refreshed weekly
  - optional AbuseIPDB reputation (`ABUSEIPDB_KEY`), capped at a daily budget and cached, with probing, hosting and bot IPs checked first; it backs off on HTTP 429 and on key errors
- New tables `ip_info`, `asn_info` and `apache_traffic_geo_hourly`. New columns on `apache_requests`: `country`, `asn`, `browser`, `os`, `device`, `is_bot`, `probe`. The hourly rollup is now split by bot / human and counts probes. Migrations run automatically, and existing data is kept.

### Dashboard
- Location (with flag) and network columns in the users table, plus BOT, PROBE, ABUSE, TOR and HOSTING badges. The filter box also searches place, network and hostname.
- *Top countries* and *Top networks* cards, and *Bot traffic* and *Scanner probes* KPIs.
- *Hide bots* toggle (remembered per browser), exact for every time range.
- Drill-down: a "Who is this" card per IP (location, network, hostname, AbuseIPDB score and link, usage type, first seen), devices and browsers, and PROBE marks on paths and recent requests.
- DB-IP attribution in the footer (required by its CC BY 4.0 license).

### Auto-update
- **`update.sh`**: nightly via cron, it fetches `UPDATE_REPO` (default `github.com/pangchi/apache_traffic`, `main`) and installs it only when its `VERSION` is higher. It backs up the running code first and **rolls back automatically** if the install, import check or health check fails. Also available as `--check` and `--force`. Logs go to `/var/log/apache-traffic/update.log`.

### install.sh
- New options `--abuseipdb-key`, `--no-auto-update` / `--auto-update`, `--repo`, `--branch`, and `--update` (used by update.sh).
- Settings added in new versions are appended to an existing `config.env`.
- `apt` only runs when packages are missing, which makes re-runs and updates fast.
- Python modules are import-checked before Apache is reloaded.
- The health check now verifies the expected version.
- Adds cron jobs, logrotate, and a log directory at `/var/log/apache-traffic/`.
- `--uninstall --purge` also removes GeoIP data, backups and logs.

### Notes
- When upgrading from 1.1.x, requests logged in the second or two while Apache swaps loggers may be dropped (the old logger can't write to the migrated rollup table).
- README: `mod_remoteip` example for a proxy or tunnel on the same Pi (fixes every user showing as `::1`).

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
