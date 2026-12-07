# Apache Traffic Monitor

Per-user Apache traffic logging into PostgreSQL, plus a web dashboard.

- **logger.py** is an Apache *piped logger*. Apache sends it one line per request, and it batch-inserts them into PostgreSQL. It also keeps an hourly per-user rollup.
  Each request is also tagged with country, ISP (ASN), browser, OS and device, plus bot and scanner-probe flags. The lookups use an offline database, with no network calls.
- **enricher.py** is a background service. It adds the reverse-DNS hostname and, optionally, an [AbuseIPDB](https://www.abuseipdb.com) reputation score for each IP.
- **dashboard.py** is a Flask dashboard. It shows:
  - bandwidth per user over time
  - top countries and top networks
  - top resources: which URLs, folders or file types are requested most, by count or by data, and who called each one
  - a sortable user table with location, network and BOT / PROBE / ABUSE / TOR / HOSTING badges
  - a per-user drill-down with IP details, devices, traffic chart, status codes, top paths and recent requests
- **update.sh** installs new versions from GitHub nightly and rolls back automatically if one fails.

```
Apache ──(line per request)──▶ logger.py ──▶ PostgreSQL ◀── dashboard.py ◀── browser
                                  │  ▲            ▲
             offline GeoIP lookup ┘  │            └── enricher.py (rDNS, AbuseIPDB)
                    DB down? ──▶ spool file ─▶ replayed automatically
```

## What "user" means

Each request is attributed to an **ident**, which `IDENT_MODE` controls:

| IDENT_MODE | ident |
|---|---|
| `user_or_ip` (default) | Authenticated username (`%u`) if the request was logged in, otherwise the client IP |
| `user` | Username only. Anonymous traffic is grouped as `(anonymous)` |
| `ip` | Client IP only |

`%u` is filled by any Apache auth module (Basic/Digest, LDAP, mod_auth_openidc, Kerberos and so on). Note that failed logins (401) are counted against the username that was *attempted*.

If Apache sits behind a reverse proxy or load balancer, enable **mod_remoteip**. Otherwise every request shows the proxy's IP:

```apache
# proxy on another machine
RemoteIPHeader X-Forwarded-For
RemoteIPTrustedProxy 10.0.0.1
# proxy / tunnel on the same Pi (nginx, cloudflared, Tailscale Funnel...) - all users show as ::1 otherwise
RemoteIPInternalProxy 127.0.0.1 ::1
# Cloudflare Tunnel: use the header Cloudflare sets
#RemoteIPHeader CF-Connecting-IP
```

Enable it with `a2enmod remoteip`. The logger records Apache's client IP (`%a`), so location, ISP and abuse lookups then work on the real visitor.

## Quick install (Raspberry Pi OS / Debian / Ubuntu)

```bash
git clone https://github.com/pangchi/apache_traffic && cd apache_traffic
sudo bash install.sh            # dashboard on http://127.0.0.1:5999 (Pi only)
sudo bash install.sh --lan      # dashboard on http://<pi-ip>:5999 with a generated admin login
```

Always run the scripts with `bash`, as above. That works whether or not the files are marked executable (GitHub web uploads and some zip tools drop that flag), so no `chmod` is ever needed. The scheduled jobs call them the same way.

`install.sh` does the following:

- installs Apache, PostgreSQL and Python venv packages
- creates the `apache_traffic` database and a DB user with a random password
- copies the app to `/opt/apache-traffic` and builds a virtualenv. It falls back to compiling psycopg2 if no wheel exists for your CPU.
- writes `/etc/apache-traffic/config.env` (mode 640)
- creates the schema, enables the `traffic-log` Apache conf (after a config test) and reloads Apache
- downloads the GeoIP databases (DB-IP Lite, about 130 MB)
- installs and starts the `apache-traffic-dashboard` and `apache-traffic-enricher` systemd services, then runs a health check
- schedules the nightly auto-update and the monthly GeoIP refresh (`/etc/cron.d/apache-traffic`)
- prints the dashboard URL and any generated login

Re-running it upgrades in place. Code is updated, database migrations are applied, and the existing `config.env` (DB password, login) is kept. Settings added in newer versions are appended to `config.env` with their defaults.

| Option | Effect |
|---|---|
| `--lan` | listen on all interfaces (`0.0.0.0`). Generates an `admin` login if none is set |
| `--listen ADDR` | listen on a specific address |
| `--port N` | dashboard port (default 5999) |
| `--abuseipdb-key KEY` | enable AbuseIPDB reputation checks |
| `--no-auto-update` / `--auto-update` | turn nightly updates from GitHub off or on |
| `--repo URL` / `--branch B` | where updates come from (default `https://github.com/pangchi/apache_traffic`, `main`) |
| `--no-local-db --dsn "host=… dbname=… user=… password=…"` | use an existing PostgreSQL server instead of installing one on the Pi |
| `--uninstall` | remove the app, Apache hook, services and scheduled jobs. Keeps the DB, config and GeoIP data |
| `--uninstall --purge` | also drop the database, DB user, config, spool, GeoIP data, backups, logs and service user |

On a Pi, keep `RAW_RETENTION_DAYS` modest if the site is busy. Per-request rows are the bulk of the database, and the hourly rollup stays small.

## Manual install (Debian/Ubuntu, Apache ≥ 2.4.19, PostgreSQL ≥ 10)

`install.sh` is the recommended way. The manual steps below cover the logger and dashboard. For enrichment, also run `geoip_update.sh` and `enricher.py`, which `install.sh` sets up as a service.

```bash
# 1. Database
sudo -u postgres psql -c "CREATE USER apache_traffic PASSWORD 'CHANGE_ME';" \
                      -c "CREATE DATABASE apache_traffic OWNER apache_traffic;"
# (tables are created automatically on first connect; or run: psql ... -f schema.sql)

# 2. Code + virtualenv
sudo mkdir -p /opt/apache-traffic /etc/apache-traffic
sudo cp -r * /opt/apache-traffic/
sudo python3 -m venv /opt/apache-traffic/venv
sudo /opt/apache-traffic/venv/bin/pip install -r /opt/apache-traffic/requirements.txt

# 3. Config (edit PG_DSN password)
sudo cp config.env.example /etc/apache-traffic/config.env
sudo chmod 640 /etc/apache-traffic/config.env

# 4. Apache
sudo a2enmod logio          # "does not exist" = it's compiled in already, fine
sudo cp apache/traffic-log.conf /etc/apache2/conf-available/
sudo a2enconf traffic-log
sudo apache2ctl configtest && sudo systemctl reload apache2
```

RHEL/Rocky: put `traffic-log.conf` in `/etc/httpd/conf.d/`. mod_logio is already loaded there.

Check that it works:

```bash
curl -s localhost/ >/dev/null; sleep 3
psql -h localhost -U apache_traffic apache_traffic -c "SELECT ident, count(*) FROM apache_requests GROUP BY 1"
grep apache-traffic /var/log/apache2/error.log   # logger messages go to Apache's ErrorLog
```

On Apache older than 2.4.19 (no `GlobalLog`), use `CustomLog` with the same arguments inside every `<VirtualHost>`. A vhost's own `CustomLog` overrides any server-level `CustomLog`, but it does not override `GlobalLog`.

Your normal `access.log` keeps working alongside this.

## Dashboard

```bash
# quick test
cd /opt/apache-traffic && sudo venv/bin/python dashboard.py /etc/apache-traffic/config.env
# → http://127.0.0.1:5999

# as a service
sudo useradd --system --no-create-home apache-traffic
sudo chgrp apache-traffic /etc/apache-traffic/config.env
sudo cp systemd/apache-traffic-dashboard.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now apache-traffic-dashboard
```

The dashboard listens on 127.0.0.1 only by default. Expose it in one of these ways:

- set `DASH_HOST=0.0.0.0` together with `DASH_USER` / `DASH_PASS` (HTTP Basic login), **or**
- reverse-proxy it through Apache with your own auth:

```apache
<Location /traffic/>
    ProxyPass        http://127.0.0.1:5999/
    ProxyPassReverse http://127.0.0.1:5999/
    AuthType Basic
    AuthName "Traffic"
    AuthUserFile /etc/apache2/.htpasswd
    Require user admin
</Location>
```

(Enable proxy with `a2enmod proxy proxy_http`. The page uses relative URLs, so it works under any sub-path. Keep the trailing slash: `/traffic/`.)

Chart.js is bundled in `static/`, so the dashboard works on a LAN with no internet access.

### Views

| Range | Chart buckets | Source |
|---|---|---|
| 1h | 1 min | raw requests |
| 24h | 15 min | raw requests |
| 7d | 1 h | hourly rollup |
| 30d | 6 h | hourly rollup |

The per-user drill-down tables (status codes, top paths, IPs, recent requests) always come from raw rows, so they cover at most `RAW_RETENTION_DAYS`.

## Top resources

The **Top resources** card ranks what's being requested across the whole site:

- **Path / Folder / File type** groups by exact URL path, by top-level folder (`/images/`, `/docs/`…), or by extension (`.jpg`, `.pdf`, with pages that have no extension shown as one group). Click a folder or type to see the paths inside it. The chip at the top clears that filter.
- **Requests / Data** ranks by number of requests or by bytes sent. Ranking by data shows what is eating your bandwidth.
- Click a path to see **who called it**:
  - requests over time
  - the top 30 users / IPs with location and network
  - status codes and methods
  - clients (browser / device)
  - **referrers**, i.e. which pages or sites link to it
- The **Users** column (distinct users per path) shows for 1h / 24h. The 7d / 30d views read from the hourly per-path rollup, which doesn't keep users.
- *Hide bots* applies here too. Paths that scanners probe carry a PROBE badge.
- Click any path in a user's *Top paths* to jump to that resource, and any caller to jump to that user.

Note: Apache logs a directory request by the file it actually served, so `/` appears as `/index.html`. Query strings are never stored, so `/page?id=1` and `/page?id=2` count as one resource.

## IP enrichment

| What | Source | Where it shows |
|---|---|---|
| Country, region, city | DB-IP Lite city database, offline | users table, Top countries, IP details |
| ISP / organisation (ASN) | DB-IP Lite ASN database, offline | users table, Top networks, IP details |
| **HOSTING** badge | ASN organisation looks like a cloud or datacenter provider (AWS, DigitalOcean, Hetzner…) | usually a bot or scanner, not a person |
| Browser, OS, device | parsed from the User-Agent | IP details, recent requests |
| **BOT** badge | User-Agent is a crawler, script, scanner or headless browser (Googlebot, curl, python, zgrab…) | users table. *Hide bots* filters them out everywhere |
| **PROBE** badge | request for a typical attack path (`/.env`, `/wp-login.php`, `/.git/`, `/phpmyadmin`…) | users table, paths, *Scanner probes* KPI |
| Hostname | reverse DNS (enricher service), refreshed weekly | IP details, filter box |
| **ABUSE n%** / **TOR** badges | AbuseIPDB (enricher service, optional) | users table, IP details |

**GeoIP data.** `geoip_update.sh` downloads [DB-IP Lite](https://db-ip.com/db/lite.php) (free, CC BY 4.0, about 130 MB) to `/var/lib/apache-traffic/geoip/`. Cron refreshes it monthly (run it by hand with `sudo bash /opt/apache-traffic/geoip_update.sh`), and the logger reloads the files within a minute without a restart. MaxMind GeoLite2 `.mmdb` files also work: point `GEOIP_CITY_DB` / `GEOIP_ASN_DB` at them. The dashboard footer carries the attribution DB-IP's license requires.

**Accuracy.** Country is reliable. City is approximate and often wrong for mobile networks. VPNs, iCloud Private Relay and carrier NAT (many users behind one IP) all hide the real location. An IP identifies a network, not a person.

**Probe detection** flags paths only. If your site really is WordPress or phpMyAdmin, those paths will be flagged too.

**AbuseIPDB** is a community database of IPs reported for attacks.
- Get a free API key at <https://www.abuseipdb.com/account/api>, then either run `sudo bash install.sh --abuseipdb-key KEY` or set `ABUSEIPDB_KEY` in `config.env` and `sudo systemctl restart apache-traffic-enricher`.
- The free plan allows 1,000 checks a day. The enricher stays under `ABUSEIPDB_DAILY_LIMIT` (900), caches each result for `ABUSEIPDB_CACHE_HOURS` (72 h), and checks probing, hosting and bot IPs first.
- Each IP looked up is sent to AbuseIPDB. Without a key, nothing leaves the Pi except reverse-DNS queries, which you can turn off with `RDNS_ENABLED=0`.

## Auto-update

Each night (a random time between 02:00 and 04:59), cron runs `update.sh --cron`:

1. It fetches `UPDATE_REPO` / `UPDATE_BRANCH` (default `https://github.com/pangchi/apache_traffic`, `main`) into `/var/lib/apache-traffic/src`.
2. It compares `VERSION` in `dashboard.py` with the installed one. **Only a higher version is installed.** Commits without a version bump are ignored, and a locally newer install is never downgraded.
3. It backs up the running code to `/var/lib/apache-traffic/backups/` (keeps the last 5), then runs `install.sh --update`. That step installs dependencies, applies DB migrations, restarts the services, reloads Apache and checks that the new version answers its health check.
4. If any step fails, the backup is reinstalled automatically.

```bash
sudo bash /opt/apache-traffic/update.sh --check   # installed vs available
sudo bash /opt/apache-traffic/update.sh           # update now
sudo bash /opt/apache-traffic/update.sh --force   # reinstall what's on GitHub
tail /var/log/apache-traffic/update.log
```

To release a new version, bump `VERSION` in `dashboard.py` (and `logger.py` / `enricher.py`), add a CHANGELOG entry, and push to `main`. The repo must be public, or the Pi needs git credentials for it. To turn updates off, set `AUTO_UPDATE=0` in `config.env` or run `sudo bash install.sh --no-auto-update`.

## Configuration (`/etc/apache-traffic/config.env`)

| Key | Default | Meaning |
|---|---|---|
| `PG_DSN` | `dbname=apache_traffic user=apache_traffic host=localhost` | libpq connection string or `postgresql://` URL |
| `IDENT_MODE` | `user_or_ip` | see above |
| `BATCH_SIZE` | 500 | rows per insert |
| `FLUSH_INTERVAL` | 2 | max seconds before a partial batch is written |
| `QUEUE_MAX` | 100000 | in-memory buffer. Past this, lines go to the spool file |
| `SPOOL_FILE` | `/var/spool/apache-traffic/spool.log` | overflow / DB-down buffer, replayed automatically |
| `SPOOL_MAX_MB` | 500 | beyond this, lines are dropped (and counted in the error log) |
| `RAW_RETENTION_DAYS` | 30 | per-request rows. 0 = keep forever |
| `ROLLUP_RETENTION_DAYS` | 400 | hourly per-user and per-country/network totals. 0 = keep forever |
| `PATH_RETENTION_DAYS` | 90 | hourly per-resource totals (Top resources). 0 = keep forever |
| `DASH_HOST` / `DASH_PORT` | 127.0.0.1 / 5999 | dashboard bind address and port (used by both `python dashboard.py` and the systemd service) |
| `DASH_USER` / `DASH_PASS` | empty | set both to require a login |
| `DASH_TITLE` | Apache Traffic | page title |
| `GEOIP_CITY_DB` / `GEOIP_ASN_DB` | `/var/lib/apache-traffic/geoip/dbip-{city,asn}-lite.mmdb` | offline GeoIP databases (DB-IP Lite or MaxMind GeoLite2) |
| `RDNS_ENABLED` | 1 | reverse-DNS lookups by the enricher |
| `ABUSEIPDB_KEY` | empty | AbuseIPDB API key. Empty = off |
| `ABUSEIPDB_DAILY_LIMIT` | 900 | max checks per UTC day (free plan: 1,000) |
| `ABUSEIPDB_CACHE_HOURS` | 72 | re-check an IP after this long |
| `ABUSEIPDB_MAX_AGE_DAYS` | 90 | only count reports newer than this |
| `AUTO_UPDATE` | 1 | nightly update from GitHub |
| `UPDATE_REPO` / `UPDATE_BRANCH` | `https://github.com/pangchi/apache_traffic` / `main` | update source |
| `INSTALL_LOCAL_DB` | 1 | set by install.sh: PostgreSQL runs on this machine |

Environment variables with the same names override the file. `APACHE_TRAFFIC_CONFIG` sets the file path.

## How it stays out of Apache's way

- The main thread only reads stdin and queues lines. Parsing and inserts happen in a writer thread, so a slow database never blocks Apache workers.
- If PostgreSQL is down, lines are appended to the spool file. Reconnects back off up to 60 s. Once connected, the spool is replayed.
- Apache restarts the piped logger on `graceful` and `restart`. Lines still queued at shutdown are written or spooled first.
- Old rows are pruned hourly according to the retention settings.
- GeoIP and User-Agent lookups are local and cached (microseconds each). Anything that needs the network (rDNS, AbuseIPDB) runs in the separate enricher service.

## Privacy notes

- Query strings are **not** stored (`%U` = path only), so tokens in URLs stay out of the database.
- Each raw row stores the client IP, username and user agent. Shorten `RAW_RETENTION_DAYS` if that matters. The hourly rollup keeps only ident + totals.
- `ip_info` keeps one row per IP seen (location, ISP, hostname, abuse score, counters). It isn't pruned automatically. Clear it with `DELETE FROM ip_info WHERE last_seen < now() - interval '90 days';` if needed.
- With `ABUSEIPDB_KEY` set, visitor IPs are sent to AbuseIPDB. rDNS queries go to your normal DNS resolver.
- The logger runs as root (Apache starts piped loggers before dropping privileges), so keep `config.env` at mode 640.

## Useful SQL

```sql
-- Top users this month
SELECT ident, pg_size_pretty(sum(bytes_out + bytes_in)) total, sum(requests) req
FROM apache_traffic_hourly WHERE hour >= date_trunc('month', now())
GROUP BY ident ORDER BY sum(bytes_out + bytes_in) DESC LIMIT 20;

-- Daily totals for one user
SELECT date_trunc('day', hour) day, pg_size_pretty(sum(bytes_out)) out
FROM apache_traffic_hourly WHERE ident = 'alice' GROUP BY 1 ORDER BY 1;
```

```sql
-- Most requested resources this week (humans only)
SELECT path, sum(requests) req, pg_size_pretty(sum(bytes_out)) out
FROM apache_traffic_path_hourly WHERE hour >= now() - interval '7 days' AND NOT bot
GROUP BY path ORDER BY req DESC LIMIT 20;

-- Who is probing the site
SELECT host(ip), country, org, probes, abuse_score, rdns FROM ip_info
WHERE probes > 0 ORDER BY probes DESC LIMIT 20;
```

## Files

| File | Purpose |
|---|---|
| `logger.py` | piped logger (Apache → PostgreSQL), with per-request enrichment |
| `enrich.py` | offline GeoIP, User-Agent, bot / probe / hosting detection |
| `enricher.py` | background service: reverse DNS + AbuseIPDB |
| `dashboard.py`, `templates/index.html`, `static/` | dashboard |
| `config.py` | shared config loader |
| `schema.sql` | tables, indexes and migrations (auto-applied) |
| `apache/traffic-log.conf` | LogFormat + GlobalLog snippet |
| `systemd/*.service` | dashboard and enricher services (install.sh writes these for you) |
| `config.env.example` | config template |
| `install.sh` | installer / upgrader / uninstaller |
| `update.sh` | auto-updater with rollback |
| `geoip_update.sh` | downloads / refreshes the DB-IP Lite databases |
