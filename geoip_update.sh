#!/usr/bin/env bash
# Download / refresh the free DB-IP Lite databases (city + ASN, CC BY 4.0, published monthly).
# Run by cron a few times a month; only downloads when a newer month is available.
#
#   sudo bash /opt/apache-traffic/geoip_update.sh            # update if needed
#   sudo bash /opt/apache-traffic/geoip_update.sh --force    # re-download now
#
# The logger notices the new files within a minute - no restart needed.
set -euo pipefail

CONF=/etc/apache-traffic/config.env
APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="$APP_DIR/venv/bin/python"
FORCE=0
[ "${1:-}" = "--force" ] && FORCE=1

get() { grep -m1 "^$1=" "$CONF" 2>/dev/null | cut -d= -f2- || true; }
log() { echo "$(date '+%F %T') geoip: $*"; }

CITY_DB=$(get GEOIP_CITY_DB); CITY_DB=${CITY_DB:-/var/lib/apache-traffic/geoip/dbip-city-lite.mmdb}
ASN_DB=$(get GEOIP_ASN_DB);   ASN_DB=${ASN_DB:-/var/lib/apache-traffic/geoip/dbip-asn-lite.mmdb}

THIS_MONTH=$(date -u +%Y-%m)
LAST_MONTH=$(date -u -d "$(date -u +%Y-%m-15) -1 month" +%Y-%m)

validate() {  # $1 = mmdb file
  [ -x "$PY" ] || return 0
  "$PY" - "$1" <<'EOF'
import sys, maxminddb
r = maxminddb.open_database(sys.argv[1])
assert r.metadata().node_count > 1000
assert r.get("8.8.8.8") is not None
EOF
}

fetch() {  # $1 = kind (city|asn)  $2 = destination
  local kind=$1 dest=$2 month url tmp
  if [ "$FORCE" -eq 0 ] && [ -f "$dest" ] && [ "$(cat "$dest.month" 2>/dev/null)" = "$THIS_MONTH" ]; then
    log "$kind: already on $THIS_MONTH"
    return 0
  fi
  mkdir -p "$(dirname "$dest")"
  tmp=$(mktemp -d)
  for month in "$THIS_MONTH" "$LAST_MONTH"; do
    [ "$FORCE" -eq 0 ] && [ -f "$dest" ] && [ "$(cat "$dest.month" 2>/dev/null)" = "$month" ] && {
      log "$kind: $THIS_MONTH not published yet, keeping $month"; rm -rf "$tmp"; return 0; }
    url="https://download.db-ip.com/free/dbip-${kind}-lite-${month}.mmdb.gz"
    if curl -fsSL --retry 2 --max-time 600 -o "$tmp/db.gz" "$url" \
       && gunzip -c "$tmp/db.gz" >"$tmp/db.mmdb" && validate "$tmp/db.mmdb"; then
      chmod 644 "$tmp/db.mmdb"
      mv -f "$tmp/db.mmdb" "$dest"
      echo "$month" >"$dest.month"
      log "$kind: installed $month ($(du -h "$dest" | cut -f1))"
      rm -rf "$tmp"
      return 0
    fi
  done
  rm -rf "$tmp"
  log "$kind: download failed (no internet, or DB-IP unreachable) - keeping existing file"
  return 1
}

rc=0
fetch city "$CITY_DB" || rc=1
fetch asn "$ASN_DB" || rc=1
exit $rc
