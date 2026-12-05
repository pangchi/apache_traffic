# Apache Traffic Monitor

Per-user Apache traffic logging into PostgreSQL, plus a web dashboard.

- **logger.py** is an Apache *piped logger*. Apache sends it one line per request, and it batch-inserts them into PostgreSQL. It also keeps an hourly per-user rollup.
- **dashboard.py** is a Flask dashboard. It shows bandwidth per user over time, a sortable user table, and a per-user drill-down (traffic chart, status codes, top paths, source IPs, recent requests).

```
Apache ──(tab-separated line per request)──▶ logger.py ──▶ PostgreSQL ◀── dashboard.py ◀── browser
                                               │  DB down?
                                               └─▶ spool file ─▶ replayed automatically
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
RemoteIPHeader X-Forwarded-For
RemoteIPTrustedProxy 10.0.0.1
```

## Quick install (Raspberry Pi OS / Debian / Ubuntu)

```bash
unzip apache-traffic.zip && cd apache-traffic
sudo ./install.sh            # dashboard on http://127.0.0.1:5999 (Pi only)
sudo ./install.sh --lan      # dashboard on http://<pi-ip>:5999 with a generated admin login
```

`install.sh` does the following:

- installs Apache, PostgreSQL and Python venv packages
- creates the `apache_traffic` database and a DB user with a random password
- copies the app to `/opt/apache-traffic` and builds a virtualenv. It falls back to compiling psycopg2 if no wheel exists for your CPU.
- writes `/etc/apache-traffic/config.env` (mode 640)
- creates the schema, enables the `traffic-log` Apache conf (after a config test) and reloads Apache
- installs and starts the `apache-traffic-dashboard` systemd service, then runs a health check
- prints the dashboard URL and any generated login

Re-running it upgrades in place. Code and packages are updated, while the existing `config.env` (DB password, login) is kept.

| Option | Effect |
|---|---|
| `--lan` | listen on all interfaces (`0.0.0.0`). Generates an `admin` login if none is set |
| `--listen ADDR` | listen on a specific address |
| `--port N` | dashboard port (default 5999) |
| `--no-local-db --dsn "host=… dbname=… user=… password=…"` | use an existing PostgreSQL server instead of installing one on the Pi |
| `--uninstall` | remove the app, Apache hook and service. Keeps the DB and config |
| `--uninstall --purge` | also drop the database, DB user, config, spool and service user |

On a Pi, keep `RAW_RETENTION_DAYS` modest if the site is busy. Per-request rows are the bulk of the database, and the hourly rollup stays small.

## Manual install (Debian/Ubuntu, Apache ≥ 2.4.19, PostgreSQL ≥ 10)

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
| `ROLLUP_RETENTION_DAYS` | 400 | hourly per-user totals. 0 = keep forever |
| `DASH_HOST` / `DASH_PORT` | 127.0.0.1 / 5999 | dashboard bind address and port (used by both `python dashboard.py` and the systemd service) |
| `DASH_USER` / `DASH_PASS` | empty | set both to require a login |
| `DASH_TITLE` | Apache Traffic | page title |

Environment variables with the same names override the file. `APACHE_TRAFFIC_CONFIG` sets the file path.

## How it stays out of Apache's way

- The main thread only reads stdin and queues lines. Parsing and inserts happen in a writer thread, so a slow database never blocks Apache workers.
- If PostgreSQL is down, lines are appended to the spool file. Reconnects back off up to 60 s. Once connected, the spool is replayed.
- Apache restarts the piped logger on `graceful` and `restart`. Lines still queued at shutdown are written or spooled first.
- Old rows are pruned hourly according to the retention settings.

## Privacy notes

- Query strings are **not** stored (`%U` = path only), so tokens in URLs stay out of the database.
- Each raw row stores the client IP, username and user agent. Shorten `RAW_RETENTION_DAYS` if that matters. The hourly rollup keeps only ident + totals.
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

## Files

| File | Purpose |
|---|---|
| `logger.py` | piped logger (Apache → PostgreSQL) |
| `dashboard.py`, `templates/index.html`, `static/` | dashboard |
| `config.py` | shared config loader |
| `schema.sql` | tables and indexes (auto-applied) |
| `apache/traffic-log.conf` | LogFormat + GlobalLog snippet |
| `systemd/apache-traffic-dashboard.service` | dashboard service (gunicorn) |
| `config.env.example` | config template |
| `install.sh` | installer / upgrader / uninstaller |
