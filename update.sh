#!/usr/bin/env bash
# Apache Traffic Monitor - auto-updater.
#
# Fetches UPDATE_REPO (branch UPDATE_BRANCH) and, if its VERSION is higher than the
# installed one, installs it with install.sh --update. If the install or its health
# check fails, the previous version is restored automatically.
#
#   sudo bash /opt/apache-traffic/update.sh           # update now if a newer version exists
#   sudo bash /opt/apache-traffic/update.sh --check   # only report installed vs available
#   sudo bash /opt/apache-traffic/update.sh --force   # reinstall what's on GitHub even if not newer
#   (cron runs it nightly with --cron, which respects AUTO_UPDATE=0)
#
# Only a VERSION bump triggers an update (in dashboard.py) - commits without one are ignored,
# and a locally newer install is never downgraded.
set -euo pipefail

CONF=/etc/apache-traffic/config.env
APP_DIR=/opt/apache-traffic
STATE_DIR=/var/lib/apache-traffic
SRC=$STATE_DIR/src
BACKUPS=$STATE_DIR/backups
MODE=${1:-}

get() { grep -m1 "^$1=" "$CONF" 2>/dev/null | cut -d= -f2- || true; }
log() { echo "$(date '+%F %T') update: $*"; }
ver_of() { sed -n 's/^VERSION = "\(.*\)"/\1/p' "$1/dashboard.py" 2>/dev/null | head -1; }
newer() { [ -n "$2" ] && [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -1)" = "$2" ]; }

[ "$(id -u)" -eq 0 ] || { echo "run with sudo: sudo bash $APP_DIR/update.sh" >&2; exit 1; }
mkdir -p "$STATE_DIR"
exec 9>"$STATE_DIR/update.lock"
flock -n 9 || { log "another update is running"; exit 0; }

if [ "$MODE" = "--cron" ]; then
  case "$(get AUTO_UPDATE)" in 0|no|false|off) exit 0 ;; esac
  sleep $((RANDOM % 300))   # spread load if many installs share a repo
fi

REPO=$(get UPDATE_REPO);   REPO=${REPO:-https://github.com/pangchi/apache_traffic}
BRANCH=$(get UPDATE_BRANCH); BRANCH=${BRANCH:-main}

# ---- fetch the latest code (shallow)
if [ -d "$SRC/.git" ] && [ "$(git -C "$SRC" remote get-url origin 2>/dev/null)" = "$REPO" ]; then
  git -C "$SRC" fetch -q --depth 1 origin "$BRANCH"
  git -C "$SRC" reset -q --hard FETCH_HEAD
  git -C "$SRC" clean -qfdx
else
  rm -rf "$SRC"
  git clone -q --depth 1 --branch "$BRANCH" "$REPO" "$SRC"
fi

CUR=$(ver_of "$APP_DIR"); NEW=$(ver_of "$SRC")
COMMIT=$(git -C "$SRC" rev-parse --short HEAD)
[ -n "$NEW" ] && [ -f "$SRC/install.sh" ] || { log "$REPO@$BRANCH does not look like Apache Traffic Monitor - skipping"; exit 1; }

if [ "$MODE" = "--check" ]; then
  echo "installed: ${CUR:-none}"
  echo "available: $NEW ($REPO@$BRANCH $COMMIT)"
  newer "$CUR" "$NEW" && { echo "update available"; exit 10; }
  echo "up to date"; exit 0
fi

if ! newer "$CUR" "$NEW" && [ "$MODE" != "--force" ]; then
  [ "$MODE" = "--cron" ] || log "up to date ($CUR; GitHub has $NEW @ $COMMIT)"
  exit 0
fi

# ---- back up the running version (code only; config + database are untouched by updates)
mkdir -p "$BACKUPS"
BK="$BACKUPS/apache-traffic-${CUR:-unknown}-$(date +%Y%m%d%H%M%S).tgz"
tar -C "$APP_DIR" --exclude=./venv --exclude=__pycache__ -czf "$BK" .
ls -1t "$BACKUPS"/*.tgz 2>/dev/null | tail -n +6 | xargs -r rm -f   # keep the last 5

log "updating ${CUR:-?} -> $NEW ($REPO@$BRANCH $COMMIT)"
if bash "$SRC/install.sh" --update 9>&-; then
  log "updated to $NEW"
  exit 0
fi

log "update to $NEW FAILED - rolling back to ${CUR:-previous}"
TMP=$(mktemp -d)
tar -C "$TMP" -xzf "$BK"
if [ -f "$TMP/install.sh" ] && bash "$TMP/install.sh" --update 9>&-; then
  log "rolled back to ${CUR:-previous}"
else
  log "ROLLBACK FAILED - restore manually from $BK"
fi
rm -rf "$TMP"
exit 1
