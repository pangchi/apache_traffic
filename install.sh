#!/usr/bin/env bash
# Apache Traffic Monitor - installer for Raspberry Pi OS (also any Debian/Ubuntu).
#
#   sudo bash install.sh                     install / upgrade (dashboard on 127.0.0.1:5999)
#   sudo bash install.sh --lan               dashboard reachable on the LAN, login generated
#   sudo bash install.sh --port 6000         different dashboard port
#   sudo bash install.sh --abuseipdb-key KEY enable AbuseIPDB reputation checks
#   sudo bash install.sh --no-auto-update    don't install new versions from GitHub automatically
#   sudo bash install.sh --repo URL [--branch B]   update source (default github.com/pangchi/apache_traffic, main)
#   sudo bash install.sh --no-local-db --dsn "host=10.0.0.5 dbname=apache_traffic user=... password=..."
#   sudo bash install.sh --uninstall         remove app, Apache hook and services (keeps DB + config)
#   sudo bash install.sh --uninstall --purge also drop the database, DB user, config, GeoIP data and logs
#
# Safe to re-run: code is updated, the existing config.env (and passwords) are kept.
# --update is used by update.sh: non-interactive, and fails if the new version is unhealthy.
set -euo pipefail

APP_DIR=/opt/apache-traffic
CONF_DIR=/etc/apache-traffic
CONF=$CONF_DIR/config.env
SPOOL_DIR=/var/spool/apache-traffic
STATE_DIR=/var/lib/apache-traffic
LOG_DIR=/var/log/apache-traffic
SVC=apache-traffic-dashboard
ENR=apache-traffic-enricher
SVC_USER=apache-traffic
DB_NAME=apache_traffic
DB_USER=apache_traffic
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

PORT=5999
LISTEN=127.0.0.1
LOCAL_DB=""
DSN=""
UNINSTALL=0
PURGE=0
UPDATE=0
PORT_SET=0
LISTEN_SET=0
ABUSE_KEY=""
AUTO_UPDATE=""
REPO=""
BRANCH=""

c_ok()   { printf '\033[32m✔\033[0m %s\n' "$*"; }
c_info() { printf '\033[36m•\033[0m %s\n' "$*"; }
c_warn() { printf '\033[33m!\033[0m %s\n' "$*"; }
die()    { printf '\033[31m✘ %s\033[0m\n' "$*" >&2; exit 1; }
randpw() { tr -dc 'A-Za-z0-9' </dev/urandom | head -c "${1:-24}" || true; }
has_systemd() { [ -d /run/systemd/system ]; }

usage() { sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit 0; }

while [ $# -gt 0 ]; do
  case "$1" in
    --port)           PORT="${2:?}"; PORT_SET=1; shift 2 ;;
    --lan)            LISTEN=0.0.0.0; LISTEN_SET=1; shift ;;
    --listen)         LISTEN="${2:?}"; LISTEN_SET=1; shift 2 ;;
    --no-local-db)    LOCAL_DB=0; shift ;;
    --dsn)            DSN="${2:?}"; shift 2 ;;
    --abuseipdb-key)  ABUSE_KEY="${2:?}"; shift 2 ;;
    --no-auto-update) AUTO_UPDATE=0; shift ;;
    --auto-update)    AUTO_UPDATE=1; shift ;;
    --repo)           REPO="${2:?}"; shift 2 ;;
    --branch)         BRANCH="${2:?}"; shift 2 ;;
    --update)         UPDATE=1; shift ;;
    --uninstall)      UNINSTALL=1; shift ;;
    --purge)          PURGE=1; shift ;;
    -h|--help)        usage ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
done

[ "$(id -u)" -eq 0 ] || die "run with sudo: sudo bash install.sh $*"
[[ "$PORT" =~ ^[0-9]+$ ]] && [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || die "bad port: $PORT"

# Set KEY=VALUE in config.env (add if missing)
set_conf() {
  local key=$1 val=$2 esc
  esc=$(printf '%s' "$val" | sed 's/[&|\\]/\\&/g')
  if grep -q "^${key}=" "$CONF"; then
    sed -i "s|^${key}=.*|${key}=${esc}|" "$CONF"
  else
    echo "${key}=${val}" >>"$CONF"
  fi
}
get_conf() { grep -m1 "^$1=" "$CONF" 2>/dev/null | cut -d= -f2- || true; }

stop_bg() { pkill -f "$APP_DIR/venv/bin/$1" 2>/dev/null || true; }

# ------------------------------------------------------------------ uninstall
if [ "$UNINSTALL" -eq 1 ]; then
  c_info "Uninstalling Apache Traffic Monitor"
  if has_systemd; then
    for s in $SVC $ENR; do
      systemctl disable --now "$s" 2>/dev/null || true
      rm -f /etc/systemd/system/$s.service
    done
    systemctl daemon-reload
  else
    stop_bg gunicorn; stop_bg "python $APP_DIR/enricher.py"
    pkill -f "$APP_DIR/enricher.py" 2>/dev/null || true
  fi
  rm -f /etc/cron.d/apache-traffic /etc/logrotate.d/apache-traffic
  a2disconf -q traffic-log 2>/dev/null || true
  rm -f /etc/apache2/conf-available/traffic-log.conf
  # reload Apache only if it is running - never start it during uninstall
  if has_systemd; then
    systemctl is-active --quiet apache2 && systemctl reload apache2 || true
  elif pgrep -x apache2 >/dev/null; then
    apache2ctl graceful 2>/dev/null || true
  fi
  rm -rf "$APP_DIR"
  c_ok "Removed app, Apache hook, services and scheduled jobs"
  if [ "$PURGE" -eq 1 ]; then
    if command -v psql >/dev/null && runuser -u postgres -- psql -tAc "SELECT 1" >/dev/null 2>&1; then
      runuser -u postgres -- psql -qc "DROP DATABASE IF EXISTS $DB_NAME;" -c "DROP ROLE IF EXISTS $DB_USER;" || true
      c_ok "Dropped database $DB_NAME and role $DB_USER"
    fi
    rm -rf "$CONF_DIR" "$SPOOL_DIR" "$STATE_DIR" "$LOG_DIR"
    userdel "$SVC_USER" 2>/dev/null || true
    c_ok "Removed config, spool, GeoIP data, backups, logs and service user"
  else
    c_info "Kept database '$DB_NAME', $CONF and $STATE_DIR (use --uninstall --purge to delete them)"
  fi
  exit 0
fi

# ------------------------------------------------------------------ checks
for f in logger.py dashboard.py enricher.py enrich.py config.py schema.sql requirements.txt \
         templates/index.html static/chart.umd.min.js apache/traffic-log.conf config.env.example \
         update.sh geoip_update.sh; do
  [ -e "$SRC_DIR/$f" ] || die "missing $f - run install.sh from the unpacked apache-traffic folder"
done

# Local DB or not: flag > saved setting > default (local)
if [ -z "$LOCAL_DB" ]; then
  LOCAL_DB=$(get_conf INSTALL_LOCAL_DB); LOCAL_DB=${LOCAL_DB:-1}
fi
[ "$LOCAL_DB" -eq 1 ] || [ -n "$DSN" ] || [ -f "$CONF" ] || die "--no-local-db needs --dsn \"...\" on first install"

if [ -r /proc/device-tree/model ]; then
  c_info "Device: $(tr -d '\0' </proc/device-tree/model)"
fi

# ------------------------------------------------------------------ packages
PKGS="apache2 apache2-utils curl git cron python3 python3-venv python3-pip"
[ "$LOCAL_DB" -eq 1 ] && PKGS="$PKGS postgresql"
MISSING=""
for p in $PKGS; do dpkg -s "$p" >/dev/null 2>&1 || MISSING="$MISSING $p"; done
if [ -n "$MISSING" ]; then
  c_info "Installing packages:$MISSING"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  # shellcheck disable=SC2086
  apt-get install -y -qq $MISSING >/dev/null
fi
c_ok "Packages present"

APACHE_VER=$(apache2 -v 2>/dev/null | sed -n 's|.*Apache/\([0-9.]*\).*|\1|p')
if [ -n "$APACHE_VER" ] && [ "$(printf '%s\n2.4.19\n' "$APACHE_VER" | sort -V | head -1)" != "2.4.19" ]; then
  die "Apache $APACHE_VER is older than 2.4.19 (no GlobalLog). See README for the CustomLog alternative."
fi

# ------------------------------------------------------------------ app files
c_info "Installing app to $APP_DIR"
mkdir -p "$APP_DIR" "$CONF_DIR" "$SPOOL_DIR" "$STATE_DIR/geoip" "$LOG_DIR"
for f in logger.py dashboard.py enricher.py enrich.py config.py schema.sql requirements.txt \
         templates static apache systemd README.md CHANGELOG.md LICENSE config.env.example \
         install.sh update.sh geoip_update.sh; do
  if [ -e "$SRC_DIR/$f" ] && [ "$(realpath "$SRC_DIR/$f")" != "$(realpath -m "$APP_DIR/$f")" ]; then
    rm -rf "${APP_DIR:?}/$f"
    cp -r "$SRC_DIR/$f" "$APP_DIR/"
  fi
done
chmod 755 "$APP_DIR"/{logger.py,dashboard.py,enricher.py,install.sh,update.sh,geoip_update.sh}
find "$APP_DIR" -name __pycache__ -prune -exec rm -rf {} +

if [ ! -x "$APP_DIR/venv/bin/python" ]; then
  python3 -m venv "$APP_DIR/venv"
fi
"$APP_DIR/venv/bin/pip" install -q --upgrade pip >/dev/null 2>&1 || true
if ! "$APP_DIR/venv/bin/pip" install -q -r "$APP_DIR/requirements.txt"; then
  # No prebuilt wheel for this CPU: build from source.
  c_warn "prebuilt wheels not available - building psycopg2/maxminddb from source"
  apt-get install -y -qq libpq-dev python3-dev build-essential >/dev/null
  "$APP_DIR/venv/bin/pip" install -q psycopg2 'Flask>=3.0' 'gunicorn>=21' 'maxminddb>=2.0'
fi
( cd "$APP_DIR" && "$APP_DIR/venv/bin/python" -c "import psycopg2, flask, gunicorn, maxminddb, logger, enricher, enrich, dashboard" ) \
  || die "Python modules failed to import"
c_ok "Python virtualenv ready"

# ------------------------------------------------------------------ config
NEW_CONF=0
if [ ! -f "$CONF" ]; then
  cp "$APP_DIR/config.env.example" "$CONF"
  NEW_CONF=1
else
  # add settings introduced by newer versions (with their defaults) to an existing config
  ADDED=""
  while IFS= read -r line; do
    key=${line%%=*}
    grep -q "^${key}=" "$CONF" || ADDED="$ADDED$line"$'\n'
  done < <(grep -E '^[A-Z_]+=' "$APP_DIR/config.env.example")
  if [ -n "$ADDED" ]; then
    printf '\n# ---- added by install.sh %s (see config.env.example for docs)\n%s' "$(date +%F)" "$ADDED" >>"$CONF"
    c_ok "Added new settings to $CONF: $(echo "$ADDED" | cut -d= -f1 | xargs)"
  fi
fi
chmod 640 "$CONF"
set_conf INSTALL_LOCAL_DB "$LOCAL_DB"

if [ "$LOCAL_DB" -eq 1 ]; then
  c_info "Configuring local PostgreSQL"
  if has_systemd; then systemctl enable --now postgresql >/dev/null 2>&1 || true
  else service postgresql start >/dev/null 2>&1 || true; fi
  for _ in $(seq 1 20); do runuser -u postgres -- psql -tAc "SELECT 1" >/dev/null 2>&1 && break; sleep 1; done
  runuser -u postgres -- psql -tAc "SELECT 1" >/dev/null 2>&1 || die "PostgreSQL is not running"

  ROLE_EXISTS=$(runuser -u postgres -- psql -tAc "SELECT 1 FROM pg_roles WHERE rolname='$DB_USER'")
  CUR_DSN=$(get_conf PG_DSN)
  if [ "$NEW_CONF" -eq 1 ] || [ -z "$ROLE_EXISTS" ] || [[ "$CUR_DSN" == *CHANGE_ME* ]]; then
    DB_PASS=$(randpw 24)
    if [ -z "$ROLE_EXISTS" ]; then
      runuser -u postgres -- psql -qc "CREATE ROLE $DB_USER LOGIN PASSWORD '$DB_PASS';"
    else
      runuser -u postgres -- psql -qc "ALTER ROLE $DB_USER WITH LOGIN PASSWORD '$DB_PASS';"
    fi
    set_conf PG_DSN "dbname=$DB_NAME user=$DB_USER password=$DB_PASS host=localhost"
    c_ok "Database user $DB_USER ready (password stored in $CONF)"
  fi
  if [ -z "$(runuser -u postgres -- psql -tAc "SELECT 1 FROM pg_database WHERE datname='$DB_NAME'")" ]; then
    runuser -u postgres -- psql -qc "CREATE DATABASE $DB_NAME OWNER $DB_USER;"
    c_ok "Database $DB_NAME created"
  fi
fi
[ -n "$DSN" ] && set_conf PG_DSN "$DSN"

# Port / listen: apply when given, or on first install
if [ "$PORT_SET" -eq 1 ] || [ "$NEW_CONF" -eq 1 ]; then set_conf DASH_PORT "$PORT"; fi
if [ "$LISTEN_SET" -eq 1 ] || [ "$NEW_CONF" -eq 1 ]; then set_conf DASH_HOST "$LISTEN"; fi
LISTEN=$(get_conf DASH_HOST); PORT=$(get_conf DASH_PORT)
[ -n "$ABUSE_KEY" ] && set_conf ABUSEIPDB_KEY "$ABUSE_KEY"
[ -n "$AUTO_UPDATE" ] && set_conf AUTO_UPDATE "$AUTO_UPDATE"
[ -n "$REPO" ] && set_conf UPDATE_REPO "$REPO"
[ -n "$BRANCH" ] && set_conf UPDATE_BRANCH "$BRANCH"

# Exposed on the network without a login? Generate one.
GEN_LOGIN=""
if [ "$LISTEN" != "127.0.0.1" ] && [ "$LISTEN" != "localhost" ] && [ -z "$(get_conf DASH_USER)" ]; then
  GEN_LOGIN=$(randpw 16)
  set_conf DASH_USER admin
  set_conf DASH_PASS "$GEN_LOGIN"
fi

# Schema + migrations (the logger also applies it on connect)
if "$APP_DIR/venv/bin/python" - "$(get_conf PG_DSN)" "$APP_DIR/schema.sql" <<'EOF'
import sys, psycopg2
c = psycopg2.connect(sys.argv[1], connect_timeout=5)
c.cursor().execute(open(sys.argv[2]).read()); c.commit()
EOF
then c_ok "Database schema ready"
else
  [ "$UPDATE" -eq 1 ] && die "database not reachable / schema migration failed"
  c_warn "Could not reach the database with PG_DSN in $CONF - fix it, then re-run"
fi

# ------------------------------------------------------------------ GeoIP databases (first time)
if [ ! -f "$(get_conf GEOIP_CITY_DB)" ] || [ ! -f "$(get_conf GEOIP_ASN_DB)" ]; then
  c_info "Downloading GeoIP databases (DB-IP Lite, ~130 MB)…"
  if bash "$APP_DIR/geoip_update.sh" >>"$LOG_DIR/geoip.log" 2>&1; then c_ok "GeoIP databases installed"
  else c_warn "GeoIP download failed - location/ISP stays empty until 'sudo bash $APP_DIR/geoip_update.sh' succeeds (see $LOG_DIR/geoip.log)"; fi
fi

# ------------------------------------------------------------------ services
id "$SVC_USER" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$SVC_USER"
chgrp "$SVC_USER" "$CONF"

cat >/etc/systemd/system/$SVC.service <<EOF
[Unit]
Description=Apache Traffic Monitor dashboard
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
User=$SVC_USER
Group=$SVC_USER
WorkingDirectory=$APP_DIR
Environment=APACHE_TRAFFIC_CONFIG=$CONF
EnvironmentFile=$CONF
ExecStart=$APP_DIR/venv/bin/gunicorn -w 2 --timeout 60 -b \${DASH_HOST}:\${DASH_PORT} dashboard:app
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

cat >/etc/systemd/system/$ENR.service <<EOF
[Unit]
Description=Apache Traffic Monitor IP enricher (reverse DNS, AbuseIPDB)
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
User=$SVC_USER
Group=$SVC_USER
WorkingDirectory=$APP_DIR
ExecStart=$APP_DIR/venv/bin/python $APP_DIR/enricher.py $CONF
Restart=always
RestartSec=30
Nice=10

[Install]
WantedBy=multi-user.target
EOF

if has_systemd; then
  systemctl daemon-reload
  systemctl enable $SVC $ENR >/dev/null 2>&1
  systemctl restart $SVC $ENR
  c_ok "Services $SVC and $ENR running"
else
  c_warn "systemd not running - starting dashboard and enricher in the background for now"
  stop_bg gunicorn
  pkill -f "$APP_DIR/enricher.py" 2>/dev/null || true
  ( cd "$APP_DIR" && runuser -u "$SVC_USER" -- env APACHE_TRAFFIC_CONFIG="$CONF" \
      "$APP_DIR/venv/bin/gunicorn" -w 2 -b "$LISTEN:$PORT" --daemon dashboard:app )
  ( cd "$APP_DIR" && setsid runuser -u "$SVC_USER" -- "$APP_DIR/venv/bin/python" "$APP_DIR/enricher.py" "$CONF" \
      </dev/null >>"$LOG_DIR/enricher.log" 2>&1 & ) >/dev/null 2>&1
fi

# ------------------------------------------------------------------ scheduled jobs
# keep the times of an existing schedule, otherwise pick random ones
M1=""; H1=""; M2=""
if [ -f /etc/cron.d/apache-traffic ]; then
  read -r M1 H1 _ < <(grep -m1 'update.sh --cron' /etc/cron.d/apache-traffic) || true
  read -r M2 _ < <(grep -m1 'geoip_update.sh' /etc/cron.d/apache-traffic) || true
fi
[[ "$M1" =~ ^[0-9]+$ ]] || M1=$((RANDOM % 60))
[[ "$H1" =~ ^[0-9]+$ ]] || H1=$((2 + RANDOM % 3))
[[ "$M2" =~ ^[0-9]+$ ]] || M2=$((RANDOM % 60))
cat >/etc/cron.d/apache-traffic <<EOF
# Apache Traffic Monitor (written by install.sh)
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
# Auto-update from GitHub nightly (set AUTO_UPDATE=0 in $CONF to disable)
$M1 $H1 * * * root bash $APP_DIR/update.sh --cron >>$LOG_DIR/update.log 2>&1
# Refresh GeoIP databases (DB-IP Lite is published monthly)
$M2 5 2,9,16,23 * * root bash $APP_DIR/geoip_update.sh >>$LOG_DIR/geoip.log 2>&1
EOF
chmod 644 /etc/cron.d/apache-traffic
cat >/etc/logrotate.d/apache-traffic <<EOF
$LOG_DIR/*.log {
    monthly
    rotate 6
    compress
    missingok
    notifempty
    copytruncate
}
EOF
has_systemd && systemctl enable --now cron >/dev/null 2>&1 || true
c_ok "Scheduled: auto-update ($(sed -n 's|^\([0-9]*\) \([0-9]*\) .*/update.sh --cron.*|\2:\1|p' /etc/cron.d/apache-traffic | awk -F: '{printf "%02d:%02d", $1, $2}') daily, $( [ "$(get_conf AUTO_UPDATE)" = 0 ] && echo disabled || echo enabled)), GeoIP refresh"

# ------------------------------------------------------------------ Apache hook
c_info "Hooking into Apache"
a2enmod -q logio >/dev/null 2>&1 || true   # built in on Debian/RPi OS; harmless if it "does not exist"
cp "$APP_DIR/apache/traffic-log.conf" /etc/apache2/conf-available/traffic-log.conf
a2enconf -q traffic-log >/dev/null
if ! apache2ctl configtest >/dev/null 2>&1; then
  a2disconf -q traffic-log >/dev/null
  apache2ctl configtest || true
  die "Apache config test failed - traffic-log disabled again, Apache untouched"
fi
# graceful reload restarts the piped logger with the new code
if has_systemd; then
  systemctl enable apache2 >/dev/null 2>&1 || true
  if systemctl is-active --quiet apache2; then systemctl reload apache2; else systemctl start apache2; fi
else
  if pgrep -x apache2 >/dev/null; then apache2ctl graceful 2>/dev/null; else apache2ctl start; fi
fi
c_ok "Apache is logging to PostgreSQL"

# ------------------------------------------------------------------ verify
VER=$(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$APP_DIR/dashboard.py")
ok=0
for _ in $(seq 1 20); do
  if curl -fsS "http://127.0.0.1:$PORT/healthz" 2>/dev/null | grep -q "\"version\":\"$VER\""; then ok=1; break; fi
  sleep 1
done
if [ "$ok" -eq 1 ]; then
  c_ok "Dashboard health check passed (v$VER)"
elif [ "$UPDATE" -eq 1 ]; then
  die "Dashboard v$VER failed its health check"
else
  c_warn "Dashboard not answering yet - check: journalctl -u $SVC -n 50"
fi

[ "$UPDATE" -eq 1 ] && exit 0

IP=$(hostname -I 2>/dev/null | awk '{print $1}')
echo
echo "──────────────────────────────────────────────"
echo " Apache Traffic Monitor $VER installed"
echo "──────────────────────────────────────────────"
if [ "$LISTEN" = "127.0.0.1" ] || [ "$LISTEN" = "localhost" ]; then
  echo " Dashboard : http://127.0.0.1:$PORT   (this Pi only - re-run with --lan to expose)"
else
  echo " Dashboard : http://${IP:-<pi-ip>}:$PORT"
fi
if [ -n "$GEN_LOGIN" ]; then
  echo " Login     : admin / $GEN_LOGIN   (change in $CONF)"
elif [ -n "$(get_conf DASH_USER)" ]; then
  echo " Login     : $(get_conf DASH_USER) / (see DASH_PASS in $CONF)"
fi
echo " AbuseIPDB : $( [ -n "$(get_conf ABUSEIPDB_KEY)" ] && echo on || echo "off (add ABUSEIPDB_KEY to $CONF, or --abuseipdb-key)")"
echo " Updates   : $( [ "$(get_conf AUTO_UPDATE)" = 0 ] && echo off || echo "nightly from $(get_conf UPDATE_REPO)")"
echo " Config    : $CONF"
echo " Logs      : grep apache-traffic /var/log/apache2/error.log ; $LOG_DIR/"
echo "             journalctl -u $SVC -u $ENR"
echo "──────────────────────────────────────────────"
