#!/usr/bin/env python3
"""Apache piped logger -> PostgreSQL.

Apache starts this from a GlobalLog/CustomLog "|..." directive and writes one
tab-separated line per request to its stdin (format in apache/traffic-log.conf).

Design goal: never block Apache. The main thread only reads stdin and queues
raw lines; a writer thread parses them and batch-inserts into PostgreSQL.
If the database is down (or the queue is full) lines go to a spool file and
are replayed automatically once the database is reachable again.

Usage: logger.py [/path/to/config.env]
"""
import ipaddress
import logging
import os
import queue
import signal
import sys
import threading
import time
from collections import defaultdict
from datetime import datetime, timezone

import psycopg2
from psycopg2.extras import execute_values

from config import load_config
from enrich import GeoDB, classify_ua, is_probe

VERSION = "1.3.1"
NFIELDS = 13
MAXLEN = 2000  # truncate long paths / user agents / referers

log = logging.getLogger("apache-traffic")

INSERT_RAW = """
INSERT INTO apache_requests
  (ts, vhost, client_ip, remote_user, ident, method, path, protocol,
   status, bytes_in, bytes_out, duration_us, referer, user_agent,
   country, asn, browser, os, device, is_bot, probe)
VALUES %s
"""

UPSERT_HOURLY = """
INSERT INTO apache_traffic_hourly
  (hour, ident, vhost, bot, requests, bytes_in, bytes_out, errors, dur_us_sum, probes)
VALUES %s
ON CONFLICT (hour, ident, vhost, bot) DO UPDATE SET
  requests   = apache_traffic_hourly.requests   + EXCLUDED.requests,
  bytes_in   = apache_traffic_hourly.bytes_in   + EXCLUDED.bytes_in,
  bytes_out  = apache_traffic_hourly.bytes_out  + EXCLUDED.bytes_out,
  errors     = apache_traffic_hourly.errors     + EXCLUDED.errors,
  dur_us_sum = apache_traffic_hourly.dur_us_sum + EXCLUDED.dur_us_sum,
  probes     = apache_traffic_hourly.probes     + EXCLUDED.probes
"""

UPSERT_GEO = """
INSERT INTO apache_traffic_geo_hourly
  (hour, vhost, country, asn, bot, requests, bytes_in, bytes_out)
VALUES %s
ON CONFLICT (hour, vhost, country, asn, bot) DO UPDATE SET
  requests  = apache_traffic_geo_hourly.requests  + EXCLUDED.requests,
  bytes_in  = apache_traffic_geo_hourly.bytes_in  + EXCLUDED.bytes_in,
  bytes_out = apache_traffic_geo_hourly.bytes_out + EXCLUDED.bytes_out
"""

UPSERT_PATH = """
INSERT INTO apache_traffic_path_hourly
  (hour, vhost, path, bot, requests, bytes_in, bytes_out, errors, dur_us_sum, probe)
VALUES %s
ON CONFLICT (hour, vhost, path, bot) DO UPDATE SET
  requests   = apache_traffic_path_hourly.requests   + EXCLUDED.requests,
  bytes_in   = apache_traffic_path_hourly.bytes_in   + EXCLUDED.bytes_in,
  bytes_out  = apache_traffic_path_hourly.bytes_out  + EXCLUDED.bytes_out,
  errors     = apache_traffic_path_hourly.errors     + EXCLUDED.errors,
  dur_us_sum = apache_traffic_path_hourly.dur_us_sum + EXCLUDED.dur_us_sum,
  probe      = apache_traffic_path_hourly.probe OR EXCLUDED.probe
"""

UPSERT_IP = """
INSERT INTO ip_info
  (ip, country, region, city, lat, lon, asn, org, hosting, private,
   first_seen, last_seen, requests, bot_requests, probes)
VALUES %s
ON CONFLICT (ip) DO UPDATE SET
  country      = coalesce(EXCLUDED.country, ip_info.country),
  region       = coalesce(EXCLUDED.region,  ip_info.region),
  city         = coalesce(EXCLUDED.city,    ip_info.city),
  lat          = coalesce(EXCLUDED.lat,     ip_info.lat),
  lon          = coalesce(EXCLUDED.lon,     ip_info.lon),
  asn          = coalesce(EXCLUDED.asn,     ip_info.asn),
  org          = coalesce(EXCLUDED.org,     ip_info.org),
  hosting      = EXCLUDED.hosting OR ip_info.hosting,
  private      = EXCLUDED.private,
  first_seen   = least(ip_info.first_seen, EXCLUDED.first_seen),
  last_seen    = greatest(ip_info.last_seen, EXCLUDED.last_seen),
  requests     = ip_info.requests     + EXCLUDED.requests,
  bot_requests = ip_info.bot_requests + EXCLUDED.bot_requests,
  probes       = ip_info.probes       + EXCLUDED.probes
"""

UPSERT_ASN = """
INSERT INTO asn_info (asn, org, hosting) VALUES %s
ON CONFLICT (asn) DO UPDATE SET org = EXCLUDED.org, hosting = EXCLUDED.hosting
"""

# row tuple indexes
R_TS, R_VHOST, R_IP, R_USER, R_IDENT = 0, 1, 2, 3, 4
R_PATH, R_STATUS, R_IN, R_OUT, R_DUR, R_UA = 6, 8, 9, 10, 11, 13
R_COUNTRY, R_ASN, R_BOT, R_PROBE = 14, 15, 19, 20


# --------------------------------------------------------------------------- parsing

def _dash(v):
    return None if v in ("-", "") else v[:MAXLEN]


def _int(v):
    try:
        return int(v)
    except ValueError:
        return 0


def _ip(v):
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        return None


def parse_line(line, ident_mode="user_or_ip", geo=None):
    """Return (row tuple for apache_requests, geo dict) or None if the line is malformed."""
    parts = line.rstrip("\r\n").split("\t")
    if len(parts) != NFIELDS:
        return None
    ms, vhost, ip, user, method, path, proto, status, b_in, b_out, dur, ref, ua = parts
    try:
        ts = datetime.fromtimestamp(int(ms) / 1000, tz=timezone.utc)
        status = int(status)
    except ValueError:
        return None
    ip = _ip(ip)
    user = _dash(user)
    if ident_mode == "ip":
        ident = ip
    elif ident_mode == "user":
        ident = user or "(anonymous)"
    else:
        ident = user or ip
    path = _dash(path)
    ua = _dash(ua)
    g = geo.get(ip) if (geo is not None and ip) else None
    browser, os_, device, bot = classify_ua(ua)
    row = (ts, _dash(vhost), ip, user, ident or "(unknown)", _dash(method), path,
           _dash(proto), status, _int(b_in), _int(b_out), _int(dur), _dash(ref), ua,
           g["country"] if g else None, g["asn"] if g else None,
           browser, os_, device, bot, is_probe(path))
    return row, g


def _hour(ts):
    return ts.replace(minute=0, second=0, microsecond=0)


def rollup(rows):
    """Aggregate parsed rows into hourly (hour, ident, vhost, bot) buckets."""
    agg = defaultdict(lambda: [0, 0, 0, 0, 0, 0])
    for r in rows:
        a = agg[(_hour(r[R_TS]), r[R_IDENT], r[R_VHOST] or "", r[R_BOT])]
        a[0] += 1
        a[1] += r[R_IN]
        a[2] += r[R_OUT]
        a[3] += 1 if r[R_STATUS] >= 400 else 0
        a[4] += r[R_DUR]
        a[5] += 1 if r[R_PROBE] else 0
    return [(*k, *v) for k, v in agg.items()]


def rollup_geo(rows):
    """Aggregate into hourly (hour, vhost, country, asn, bot) buckets."""
    agg = defaultdict(lambda: [0, 0, 0])
    for r in rows:
        a = agg[(_hour(r[R_TS]), r[R_VHOST] or "", r[R_COUNTRY] or "", r[R_ASN] or 0, r[R_BOT])]
        a[0] += 1
        a[1] += r[R_IN]
        a[2] += r[R_OUT]
    return [(*k, *v) for k, v in agg.items()]


PATH_MAX = 500  # longer paths are truncated in the rollup to bound its size


def rollup_paths(rows):
    """Aggregate into hourly (hour, vhost, path, bot) buckets."""
    agg = defaultdict(lambda: [0, 0, 0, 0, 0, False])
    for r in rows:
        a = agg[(_hour(r[R_TS]), r[R_VHOST] or "", (r[R_PATH] or "(none)")[:PATH_MAX], r[R_BOT])]
        a[0] += 1
        a[1] += r[R_IN]
        a[2] += r[R_OUT]
        a[3] += 1 if r[R_STATUS] >= 400 else 0
        a[4] += r[R_DUR]
        a[5] = a[5] or r[R_PROBE]
    return sorted((*k, *v) for k, v in agg.items())


def rollup_ips(rows, geos):
    """Per-IP upsert rows for ip_info, plus (asn, org, hosting) rows for asn_info."""
    ips, asns = {}, {}
    for r, g in zip(rows, geos):
        ip = r[R_IP]
        if not ip:
            continue
        e = ips.get(ip)
        if e is None:
            g = g or {}
            e = ips[ip] = [ip, g.get("country"), g.get("region"), g.get("city"), g.get("lat"), g.get("lon"),
                           g.get("asn"), g.get("org"), bool(g.get("hosting")), bool(g.get("private")),
                           r[R_TS], r[R_TS], 0, 0, 0]
            if g.get("asn"):
                asns[g["asn"]] = (g["asn"], g.get("org"), bool(g.get("hosting")))
        e[10] = min(e[10], r[R_TS])
        e[11] = max(e[11], r[R_TS])
        e[12] += 1
        e[13] += 1 if r[R_BOT] else 0
        e[14] += 1 if r[R_PROBE] else 0
    return [tuple(v) for v in ips.values()], list(asns.values())


# --------------------------------------------------------------------------- spool

class Spool:
    """Append-only overflow file for lines that could not be written to the DB."""

    def __init__(self, path, max_mb):
        self.path = path
        self.replay_path = path + ".replay"
        self.max_bytes = int(float(max_mb) * 1024 * 1024)
        self.lock = threading.Lock()
        self.dropped = 0

    def write(self, lines):
        with self.lock:
            try:
                os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
                size = os.path.getsize(self.path) if os.path.exists(self.path) else 0
                if size >= self.max_bytes:
                    self.dropped += len(lines)
                    if self.dropped == len(lines) or self.dropped % 10000 < len(lines):
                        log.error("spool full (%s), dropped %d lines so far", self.path, self.dropped)
                    return
                with open(self.path, "a", encoding="utf-8") as f:
                    f.write("".join(l + "\n" for l in lines))
            except OSError as e:
                self.dropped += len(lines)
                log.error("cannot write spool %s: %s", self.path, e)

    def take(self):
        """Move the spool aside for replay; return the replay file path or None."""
        with self.lock:
            if os.path.exists(self.replay_path):
                return self.replay_path  # left over from an interrupted replay
            if os.path.exists(self.path) and os.path.getsize(self.path) > 0:
                os.replace(self.path, self.replay_path)
                return self.replay_path
        return None


# --------------------------------------------------------------------------- writer

class Writer(threading.Thread):
    def __init__(self, cfg, q, stop, spool):
        super().__init__(name="writer", daemon=True)
        self.cfg = cfg
        self.q = q
        self.stop = stop
        self.spool = spool
        self.mode = cfg["IDENT_MODE"]
        self.batch_size = int(cfg["BATCH_SIZE"])
        self.interval = float(cfg["FLUSH_INTERVAL"])
        self.conn = None
        self.backoff = 1.0
        self.next_try = 0.0
        self.last_prune = 0.0
        self.last_spool_check = 0.0
        self.geo = GeoDB(cfg["GEOIP_CITY_DB"], cfg["GEOIP_ASN_DB"])
        self.schema_sql = open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                            "schema.sql"), encoding="utf-8").read()

    # -- connection
    def connect(self):
        if self.conn is not None and not self.conn.closed:
            return True
        if time.monotonic() < self.next_try:
            return False
        try:
            self.conn = psycopg2.connect(self.cfg["PG_DSN"], connect_timeout=5,
                                         application_name="apache-traffic-logger")
            self.ensure_schema()
            log.info("connected to PostgreSQL")
            self.backoff = 1.0
            return True
        except psycopg2.Error as e:
            log.warning("PostgreSQL unavailable (%s); retry in %.0fs", str(e).strip(), self.backoff)
            self.conn = None
            self.next_try = time.monotonic() + self.backoff
            self.backoff = min(self.backoff * 2, 60)
            return False

    def ensure_schema(self):
        try:
            with self.conn.cursor() as cur:
                cur.execute(self.schema_sql)
            self.conn.commit()
        except psycopg2.Error as e:
            self.conn.rollback()
            log.info("schema not applied (%s) - assuming it already exists", str(e).strip())

    def drop_conn(self):
        try:
            if self.conn is not None:
                self.conn.close()
        except psycopg2.Error:
            pass
        self.conn = None
        self.next_try = time.monotonic() + self.backoff

    # -- writing
    def flush(self, lines):
        """Write raw lines to the DB. Returns True on success; spools on DB failure."""
        parsed = [p for p in (parse_line(l, self.mode, self.geo) for l in lines) if p]
        rows = [p[0] for p in parsed]
        geos = [p[1] for p in parsed]
        if len(rows) != len(lines):
            log.warning("skipped %d malformed line(s) - check the LogFormat", len(lines) - len(rows))
        if not rows:
            return True
        if not self.connect():
            self.spool.write(lines)
            return False
        try:
            with self.conn.cursor() as cur:
                execute_values(cur, INSERT_RAW, rows, page_size=1000)
                execute_values(cur, UPSERT_HOURLY, rollup(rows), page_size=1000)
                execute_values(cur, UPSERT_GEO, rollup_geo(rows), page_size=1000)
                execute_values(cur, UPSERT_PATH, rollup_paths(rows), page_size=1000)
                ip_rows, asn_rows = rollup_ips(rows, geos)
                # sorted keys -> consistent lock order between concurrent loggers (one per vhost/CustomLog)
                ip_rows.sort(key=lambda x: x[0])
                execute_values(cur, UPSERT_IP, ip_rows, page_size=1000)
                if asn_rows:
                    asn_rows.sort()
                    execute_values(cur, UPSERT_ASN, asn_rows, page_size=1000)
            self.conn.commit()
            return True
        except (psycopg2.OperationalError, psycopg2.InterfaceError) as e:
            log.warning("lost PostgreSQL connection (%s); spooling", str(e).strip())
            self.drop_conn()
            self.spool.write(lines)
            return False
        except psycopg2.Error as e:
            # A data error would fail forever on replay, so don't spool it.
            log.error("dropped batch of %d rows: %s", len(rows), str(e).strip())
            try:
                self.conn.rollback()
            except psycopg2.Error:
                self.drop_conn()
            return False

    def replay_spool(self):
        path = self.spool.take()
        if not path:
            return
        log.info("replaying spool %s", path)
        n = 0
        with open(path, encoding="utf-8", errors="replace") as f:
            chunk = []
            for line in f:
                line = line.rstrip("\n")
                if line:
                    chunk.append(line)
                if len(chunk) >= self.batch_size:
                    self.flush(chunk)  # failures are re-spooled by flush()
                    n += len(chunk)
                    chunk = []
            if chunk:
                self.flush(chunk)
                n += len(chunk)
        os.remove(path)
        log.info("replayed %d spooled line(s)", n)

    def prune(self):
        raw_days = int(self.cfg["RAW_RETENTION_DAYS"])
        roll_days = int(self.cfg["ROLLUP_RETENTION_DAYS"])
        try:
            with self.conn.cursor() as cur:
                if raw_days > 0:
                    cur.execute("DELETE FROM apache_requests WHERE ts < now() - make_interval(days => %s)",
                                (raw_days,))
                if roll_days > 0:
                    cur.execute("DELETE FROM apache_traffic_hourly WHERE hour < now() - make_interval(days => %s)",
                                (roll_days,))
                    cur.execute("DELETE FROM apache_traffic_geo_hourly WHERE hour < now() - make_interval(days => %s)",
                                (roll_days,))
                path_days = int(self.cfg["PATH_RETENTION_DAYS"])
                if path_days > 0:
                    cur.execute("DELETE FROM apache_traffic_path_hourly WHERE hour < now() - make_interval(days => %s)",
                                (path_days,))
            self.conn.commit()
        except psycopg2.Error as e:
            log.warning("prune failed: %s", str(e).strip())
            self.drop_conn()

    def maintenance(self):
        now = time.monotonic()
        if now - self.last_spool_check > 10:
            self.last_spool_check = now
            if (os.path.exists(self.spool.path) or os.path.exists(self.spool.replay_path)) and self.connect():
                self.replay_spool()
        if now - self.last_prune > 3600 and self.connect():
            self.last_prune = now
            self.prune()

    def run(self):
        batch = []
        last = time.monotonic()
        while True:
            try:
                batch.append(self.q.get(timeout=0.5))
                while len(batch) < self.batch_size:
                    batch.append(self.q.get_nowait())
            except queue.Empty:
                pass
            done = self.stop.is_set() and self.q.empty()
            if batch and (len(batch) >= self.batch_size or done
                          or time.monotonic() - last >= self.interval):
                self.flush(batch)
                batch = []
                last = time.monotonic()
            if done:
                break
            self.maintenance()
        if self.conn is not None:
            self.conn.close()


# --------------------------------------------------------------------------- main

class _Stop(Exception):
    pass


def _on_signal(signum, frame):
    raise _Stop()


def main():
    cfg = load_config(sys.argv[1] if len(sys.argv) > 1 else None)
    # stderr of a piped logger ends up in Apache's ErrorLog
    logging.basicConfig(stream=sys.stderr, level=logging.INFO,
                        format="[apache-traffic] %(levelname)s %(message)s")
    log.info("logger %s starting (ident mode: %s)", VERSION, cfg["IDENT_MODE"])

    q = queue.Queue(maxsize=int(cfg["QUEUE_MAX"]))
    stop = threading.Event()
    spool = Spool(cfg["SPOOL_FILE"], cfg["SPOOL_MAX_MB"])
    writer = Writer(cfg, q, stop, spool)
    writer.start()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)
    fd = sys.stdin.fileno()
    pending = b""
    try:
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break  # Apache closed the pipe
            pending += chunk
            *lines, pending = pending.split(b"\n")
            for raw in lines:
                if not raw:
                    continue
                line = raw.decode("utf-8", "replace")
                try:
                    q.put_nowait(line)
                except queue.Full:
                    spool.write([line])
    except _Stop:
        pass
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        if pending.strip():
            try:
                q.put_nowait(pending.decode("utf-8", "replace"))
            except queue.Full:
                spool.write([pending.decode("utf-8", "replace")])
        stop.set()
        writer.join(timeout=15)
        if writer.is_alive():
            # DB too slow to drain in time: keep what's left for next start
            rest = []
            while True:
                try:
                    rest.append(q.get_nowait())
                except queue.Empty:
                    break
            if rest:
                spool.write(rest)
        log.info("logger stopped")


if __name__ == "__main__":
    main()
