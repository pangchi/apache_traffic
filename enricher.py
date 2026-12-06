#!/usr/bin/env python3
"""Background IP enricher (systemd: apache-traffic-enricher).

Fills ip_info with things that need the network, so the Apache logger never waits on them:
  - reverse DNS hostname (RDNS_ENABLED=1), refreshed every 7 days
  - AbuseIPDB reputation (only if ABUSEIPDB_KEY is set), cached ABUSEIPDB_CACHE_HOURS,
    capped at ABUSEIPDB_DAILY_LIMIT checks per UTC day; IPs that probed for
    vulnerabilities or come from hosting networks are checked first.

Usage: enricher.py [/path/to/config.env] [--once]
"""
import json
import logging
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timezone

import psycopg2

from config import load_config

VERSION = "1.3.0"
log = logging.getLogger("apache-traffic-enricher")

ABUSE_URL = "https://api.abuseipdb.com/api/v2/check"
RDNS_BATCH = 64
RDNS_TIMEOUT = 4.0
ABUSE_BATCH = 20
LOOP_SECONDS = 30


def _rdns(ip):
    try:
        return socket.gethostbyaddr(ip)[0][:253]
    except (socket.herror, socket.gaierror, OSError, UnicodeError):
        return None


class Enricher:
    def __init__(self, cfg):
        self.cfg = cfg
        self.conn = None
        self.pool = ThreadPoolExecutor(max_workers=16)
        self.abuse_key = cfg["ABUSEIPDB_KEY"].strip()
        self.abuse_limit = int(cfg["ABUSEIPDB_DAILY_LIMIT"])
        self.abuse_cache_h = int(cfg["ABUSEIPDB_CACHE_HOURS"])
        self.abuse_max_age = int(cfg["ABUSEIPDB_MAX_AGE_DAYS"])
        self.abuse_blocked_until = 0.0
        self.rdns = cfg["RDNS_ENABLED"].strip() not in ("0", "false", "no", "")

    def db(self):
        if self.conn is None or self.conn.closed:
            self.conn = psycopg2.connect(self.cfg["PG_DSN"], connect_timeout=5,
                                         application_name="apache-traffic-enricher")
        return self.conn

    def query(self, sql, params=None, fetch=True):
        conn = self.db()
        try:
            with conn.cursor() as cur:
                cur.execute(sql, params or ())
                rows = cur.fetchall() if fetch else None
            conn.commit()
            return rows
        except psycopg2.Error:
            conn.rollback()
            raise

    # ------------------------------------------------------------------ reverse DNS
    def do_rdns(self):
        rows = self.query("""SELECT host(ip) FROM ip_info
                             WHERE NOT private AND (rdns_checked_at IS NULL
                                   OR rdns_checked_at < now() - interval '7 days')
                             ORDER BY rdns_checked_at NULLS FIRST, last_seen DESC LIMIT %s""",
                          (RDNS_BATCH,))
        if not rows:
            return 0
        futs = {ip: self.pool.submit(_rdns, ip) for (ip,) in rows}
        wait(futs.values(), timeout=RDNS_TIMEOUT)
        done = 0
        for ip, f in futs.items():
            # unanswered lookups are recorded as "no hostname" and retried in 7 days
            name = f.result() if f.done() else None
            self.query("UPDATE ip_info SET rdns = %s, rdns_checked_at = now() WHERE ip = %s",
                       (name, ip), fetch=False)
            done += 1
        return done

    # ------------------------------------------------------------------ AbuseIPDB
    def abuse_used_today(self):
        return self.query("""SELECT count(*) FROM ip_info
                             WHERE abuse_checked_at >= date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'""")[0][0]

    def abuse_check(self, ip):
        url = ABUSE_URL + "?" + urllib.parse.urlencode(
            {"ipAddress": ip, "maxAgeInDays": self.abuse_max_age})
        req = urllib.request.Request(url, headers={
            "Key": self.abuse_key, "Accept": "application/json",
            "User-Agent": f"apache-traffic-monitor/{VERSION}"})
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.load(r)["data"]

    def do_abuse(self):
        if not self.abuse_key or time.time() < self.abuse_blocked_until:
            return 0
        budget = self.abuse_limit - self.abuse_used_today()
        if budget <= 0:
            return 0
        rows = self.query("""SELECT host(ip) FROM ip_info
                             WHERE NOT private AND (abuse_checked_at IS NULL
                                   OR abuse_checked_at < now() - make_interval(hours => %s))
                             ORDER BY (probes > 0) DESC, hosting DESC, (bot_requests > 0) DESC,
                                      abuse_checked_at NULLS FIRST, last_seen DESC
                             LIMIT %s""", (self.abuse_cache_h, min(budget, ABUSE_BATCH)))
        n = 0
        for (ip,) in rows:
            try:
                d = self.abuse_check(ip)
            except urllib.error.HTTPError as e:
                if e.code == 429:
                    wait_s = int(e.headers.get("Retry-After") or 3600)
                    self.abuse_blocked_until = time.time() + wait_s
                    log.warning("AbuseIPDB daily limit reached - pausing %d min", wait_s // 60)
                elif e.code in (401, 403):
                    self.abuse_blocked_until = time.time() + 6 * 3600
                    log.error("AbuseIPDB rejected the API key (HTTP %d) - check ABUSEIPDB_KEY", e.code)
                else:
                    log.warning("AbuseIPDB HTTP %d for %s", e.code, ip)
                break
            except (urllib.error.URLError, OSError, ValueError, KeyError) as e:
                log.warning("AbuseIPDB lookup failed (%s) - will retry later", e)
                self.abuse_blocked_until = time.time() + 300
                break
            last = d.get("lastReportedAt")
            self.query("""UPDATE ip_info SET abuse_score = %s, abuse_reports = %s, abuse_usage = %s,
                                 abuse_domain = %s, abuse_tor = %s, abuse_last_reported = %s,
                                 abuse_checked_at = now()
                          WHERE ip = %s""",
                       (d.get("abuseConfidenceScore"), d.get("totalReports"), d.get("usageType"),
                        d.get("domain"), d.get("isTor"), last, ip), fetch=False)
            n += 1
            time.sleep(0.25)  # stay well under the per-second limit
        return n

    # ------------------------------------------------------------------ loop
    def run_once(self):
        r = self.do_rdns() if self.rdns else 0
        a = self.do_abuse()
        if r or a:
            log.info("enriched: %d rDNS, %d AbuseIPDB", r, a)
        return r + a

    def run(self):
        log.info("enricher %s starting (rDNS: %s, AbuseIPDB: %s)", VERSION,
                 "on" if self.rdns else "off", "on" if self.abuse_key else "off (no key)")
        while True:
            try:
                busy = self.run_once()
            except psycopg2.Error as e:
                log.warning("database error: %s", str(e).strip())
                self.conn = None
                busy = 0
            time.sleep(2 if busy else LOOP_SECONDS)


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    cfg = load_config(args[0] if args else None)
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(levelname)s %(message)s")
    e = Enricher(cfg)
    if "--once" in sys.argv:
        e.run_once()
    else:
        e.run()


if __name__ == "__main__":
    main()
