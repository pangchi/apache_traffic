#!/usr/bin/env python3
"""Per-user Apache traffic dashboard (Flask). Reads the tables written by logger.py / enricher.py.

Usage: dashboard.py [/path/to/config.env]
"""
import functools
import hmac
import ipaddress
import os
import sys
import time
from datetime import datetime, timezone

import psycopg2
from psycopg2.extras import RealDictCursor
from psycopg2.pool import ThreadedConnectionPool
from flask import Flask, Response, jsonify, render_template, request

from config import load_config

VERSION = "1.2.0"

cfg = load_config(sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith("-") else None)
app = Flask(__name__)
_pool = None

# Short ranges come from the raw table (fine buckets); long ones from the hourly rollups.
RANGES = {
    "1h":  {"span": "1 hour",   "secs": 3600,       "bucket": 60,    "src": "raw"},
    "24h": {"span": "24 hours", "secs": 86400,      "bucket": 900,   "src": "raw"},
    "7d":  {"span": "7 days",   "secs": 7 * 86400,  "bucket": 3600,  "src": "hourly"},
    "30d": {"span": "30 days",  "secs": 30 * 86400, "bucket": 21600, "src": "hourly"},
}

SRC = {
    "raw": dict(table="apache_requests", t="ts", req="count(*)", b_in="sum(bytes_in)",
                b_out="sum(bytes_out)", err="count(*) FILTER (WHERE status >= 400)",
                dur="sum(duration_us)", vhost="coalesce(vhost, '')", bot="is_bot",
                bot_req="count(*) FILTER (WHERE is_bot)", probes="count(*) FILTER (WHERE probe)"),
    "hourly": dict(table="apache_traffic_hourly", t="hour", req="sum(requests)", b_in="sum(bytes_in)",
                   b_out="sum(bytes_out)", err="sum(errors)", dur="sum(dur_us_sum)", vhost="vhost",
                   bot="bot", bot_req="coalesce(sum(requests) FILTER (WHERE bot), 0)",
                   probes="sum(probes)"),
    "geo": dict(table="apache_traffic_geo_hourly", t="hour", req="sum(requests)", b_in="sum(bytes_in)",
                b_out="sum(bytes_out)", vhost="vhost", bot="bot",
                bot_req="coalesce(sum(requests) FILTER (WHERE bot), 0)"),
}

IP_FIELDS = ("country", "region", "city", "org", "asn", "hosting", "private", "rdns",
             "abuse_score", "abuse_reports", "abuse_usage", "abuse_domain", "abuse_tor",
             "abuse_last_reported", "abuse_checked_at", "first_seen", "last_seen")


# --------------------------------------------------------------------------- helpers

def pool():
    global _pool
    if _pool is None:
        _pool = ThreadedConnectionPool(1, 6, cfg["PG_DSN"], connect_timeout=5,
                                       application_name="apache-traffic-dashboard")
    return _pool


def query(sql, params=None):
    p = pool()
    conn = p.getconn()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(sql, params or {})
            rows = cur.fetchall()
        conn.rollback()
        return rows
    except psycopg2.Error:
        p.putconn(conn, close=True)
        conn = None
        raise
    finally:
        if conn is not None:
            p.putconn(conn)


def requires_auth(fn):
    @functools.wraps(fn)
    def wrapper(*a, **kw):
        user, pw = cfg["DASH_USER"], cfg["DASH_PASS"]
        if user:
            auth = request.authorization
            if not (auth and hmac.compare_digest(auth.username or "", user)
                    and hmac.compare_digest(auth.password or "", pw)):
                return Response("Login required", 401,
                                {"WWW-Authenticate": 'Basic realm="Apache Traffic"'})
        return fn(*a, **kw)
    return wrapper


def args():
    rng = RANGES.get(request.args.get("range", "24h"), RANGES["24h"])
    vhost = request.args.get("vhost") or None
    hide_bots = request.args.get("bots") == "hide"
    return rng, vhost, hide_bots


def where(src, vhost, hide_bots=False):
    """WHERE clause (time window + optional vhost + optional bot filter) for a source."""
    s = SRC[src]
    if src == "raw":
        clause = f"{s['t']} >= now() - %(span)s::interval"
    else:
        clause = f"{s['t']} >= date_trunc('hour', now() - %(span)s::interval)"
    if vhost is not None:
        clause += f" AND {s['vhost']} = %(vhost)s"
    if hide_bots:
        clause += f" AND NOT {s['bot']}"
    return clause


def bucket_expr(col, secs):
    return f"to_timestamp(floor(extract(epoch FROM {col}) / {int(secs)}) * {int(secs)})"


def bucket_list(rng):
    b = rng["bucket"]
    now = int(time.time())
    start = (now - rng["secs"]) // b * b
    return list(range(start, now + 1, b))


def fnum(v):
    return int(v) if v is not None else 0


def jsonable(v):
    return v.isoformat() if isinstance(v, datetime) else v


def ip_or_none(s):
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return None


def ip_details(ips):
    """ip -> dict of ip_info fields."""
    ips = [i for i in {i for i in ips if i}]
    if not ips:
        return {}
    rows = query(f"""SELECT host(ip) AS ip, {', '.join(IP_FIELDS)} FROM ip_info
                     WHERE ip = ANY(%(ips)s::inet[])""", {"ips": ips})
    return {r["ip"]: {k: jsonable(r[k]) for k in IP_FIELDS} for r in rows}


# --------------------------------------------------------------------------- routes

@app.route("/")
@requires_auth
def index():
    return render_template("index.html", title=cfg["DASH_TITLE"], version=VERSION)


@app.route("/api/meta")
@requires_auth
def api_meta():
    rows = query("SELECT DISTINCT vhost FROM apache_traffic_hourly "
                 "WHERE hour >= now() - interval '30 days' ORDER BY 1")
    geo = any(os.path.isfile(cfg[k]) for k in ("GEOIP_CITY_DB", "GEOIP_ASN_DB"))
    return jsonify(vhosts=[r["vhost"] for r in rows], version=VERSION,
                   ident_mode=cfg["IDENT_MODE"], title=cfg["DASH_TITLE"], geo=geo,
                   abuseipdb=bool(cfg["ABUSEIPDB_KEY"].strip()),
                   rdns=cfg["RDNS_ENABLED"].strip() not in ("0", "false", "no", ""))


@app.route("/api/overview")
@requires_auth
def api_overview():
    rng, vhost, hide_bots = args()
    s = SRC[rng["src"]]
    p = {"span": rng["span"], "vhost": vhost}
    w = where(rng["src"], vhost, hide_bots)

    k = query(f"""SELECT {s['req']} AS requests, {s['b_in']} AS bytes_in, {s['b_out']} AS bytes_out,
                         {s['err']} AS errors, {s['dur']} AS dur, count(DISTINCT ident) AS users,
                         {s['bot_req']} AS bot_requests, {s['probes']} AS probes
                  FROM {s['table']} WHERE {w}""", p)[0]
    requests = fnum(k["requests"])
    kpis = dict(requests=requests, bytes_in=fnum(k["bytes_in"]), bytes_out=fnum(k["bytes_out"]),
                users=fnum(k["users"]), errors=fnum(k["errors"]),
                error_rate=(fnum(k["errors"]) / requests) if requests else 0,
                avg_ms=(fnum(k["dur"]) / requests / 1000) if requests else 0,
                bot_share=(fnum(k["bot_requests"]) / requests) if requests else 0,
                probes=fnum(k["probes"]))

    # top 5 users by total bytes, stacked over time; everyone else -> "Other"
    top = [r["ident"] for r in query(f"""SELECT ident FROM {s['table']} WHERE {w}
                                         GROUP BY ident ORDER BY {s['b_in']} + {s['b_out']} DESC LIMIT 5""", p)]
    rows = query(f"""SELECT {bucket_expr(s['t'], rng['bucket'])} AS b, ident,
                            {s['b_in']} + {s['b_out']} AS bytes, {s['req']} AS requests
                     FROM {s['table']} WHERE {w} GROUP BY 1, 2""", p)
    buckets = bucket_list(rng)
    idx = {b: i for i, b in enumerate(buckets)}
    names = top + ["Other"]
    series = {n: [0] * len(buckets) for n in names}
    total_req = [0] * len(buckets)
    for r in rows:
        i = idx.get(int(r["b"].timestamp()))
        if i is None:
            continue
        name = r["ident"] if r["ident"] in top else "Other"
        series[name][i] += fnum(r["bytes"])
        total_req[i] += fnum(r["requests"])
    if not any(series["Other"]):
        del series["Other"]

    # top countries + networks
    g_src = "raw" if rng["src"] == "raw" else "geo"
    g = SRC[g_src]
    gw = where(g_src, vhost, hide_bots)
    country_col = "coalesce(country, '')" if g_src == "raw" else "country"
    asn_col = "coalesce(asn, 0)" if g_src == "raw" else "asn"
    countries = query(f"""SELECT {country_col} AS country, {g['req']} AS requests,
                                 {g['b_in']} + {g['b_out']} AS bytes, {g['bot_req']} AS bot_requests
                          FROM {g['table']} WHERE {gw} GROUP BY 1 ORDER BY 3 DESC LIMIT 12""", p)
    networks = query(f"""SELECT t.asn, a.org, coalesce(a.hosting, false) AS hosting, t.requests, t.bytes
                         FROM (SELECT {asn_col} AS asn, {g['req']} AS requests,
                                      {g['b_in']} + {g['b_out']} AS bytes
                               FROM {g['table']} WHERE {gw} GROUP BY 1 ORDER BY 3 DESC LIMIT 12) t
                         LEFT JOIN asn_info a ON a.asn = t.asn ORDER BY t.bytes DESC""", p)
    return jsonify(kpis=kpis, buckets=buckets, bucket_secs=rng["bucket"],
                   series=[{"name": n, "data": d} for n, d in series.items()], requests=total_req,
                   countries=[dict(country=r["country"], requests=fnum(r["requests"]), bytes=fnum(r["bytes"]),
                                   bot_requests=fnum(r["bot_requests"])) for r in countries],
                   networks=[dict(asn=r["asn"], org=r["org"], hosting=r["hosting"],
                                  requests=fnum(r["requests"]), bytes=fnum(r["bytes"])) for r in networks])


@app.route("/api/users")
@requires_auth
def api_users():
    rng, vhost, hide_bots = args()
    s = SRC[rng["src"]]
    p = {"span": rng["span"], "vhost": vhost}
    last = "max(ts)" if rng["src"] == "raw" else "max(hour) + interval '1 hour'"
    rows = query(f"""SELECT ident, {s['req']} AS requests, {s['b_in']} AS bytes_in, {s['b_out']} AS bytes_out,
                            {s['err']} AS errors, {s['dur']} AS dur, {last} AS last_seen,
                            {s['bot_req']} AS bot_requests, {s['probes']} AS probes
                     FROM {s['table']} WHERE {where(rng['src'], vhost, hide_bots)}
                     GROUP BY ident ORDER BY {s['b_in']} + {s['b_out']} DESC LIMIT 500""", p)

    # most recent IP per ident (uses the (ident, ts) index), then its ip_info
    idents = [r["ident"] for r in rows]
    last_ip = {}
    if idents:
        for r in query("""SELECT i.ident, host(x.client_ip) AS ip
                          FROM unnest(%(ids)s::text[]) AS i(ident)
                          LEFT JOIN LATERAL (SELECT client_ip FROM apache_requests
                                             WHERE ident = i.ident ORDER BY ts DESC LIMIT 1) x ON true""",
                       {"ids": idents}):
            last_ip[r["ident"]] = r["ip"] or ip_or_none(r["ident"])
    info = ip_details(last_ip.values())

    out = []
    for r in rows:
        n = fnum(r["requests"])
        ip = last_ip.get(r["ident"])
        out.append(dict(ident=r["ident"], requests=n, bytes_in=fnum(r["bytes_in"]),
                        bytes_out=fnum(r["bytes_out"]), errors=fnum(r["errors"]),
                        avg_ms=(fnum(r["dur"]) / n / 1000) if n else 0,
                        bot_share=(fnum(r["bot_requests"]) / n) if n else 0, probes=fnum(r["probes"]),
                        last_seen=jsonable(r["last_seen"]), ip=ip, ipinfo=info.get(ip)))
    return jsonify(users=out)


@app.route("/api/user")
@requires_auth
def api_user():
    rng, vhost, hide_bots = args()
    ident = request.args.get("ident", "")
    s = SRC[rng["src"]]
    p = {"span": rng["span"], "vhost": vhost, "ident": ident}
    w = where(rng["src"], vhost, hide_bots) + " AND ident = %(ident)s"
    rows = query(f"""SELECT {bucket_expr(s['t'], rng['bucket'])} AS b, {s['b_in']} AS bytes_in,
                            {s['b_out']} AS bytes_out, {s['req']} AS requests
                     FROM {s['table']} WHERE {w} GROUP BY 1""", p)
    buckets = bucket_list(rng)
    idx = {b: i for i, b in enumerate(buckets)}
    b_in, b_out, reqs = [0] * len(buckets), [0] * len(buckets), [0] * len(buckets)
    for r in rows:
        i = idx.get(int(r["b"].timestamp()))
        if i is not None:
            b_in[i] += fnum(r["bytes_in"])
            b_out[i] += fnum(r["bytes_out"])
            reqs[i] += fnum(r["requests"])

    # Detail tables always come from raw rows (available for RAW_RETENTION_DAYS).
    rw = where("raw", vhost, hide_bots) + " AND ident = %(ident)s"
    statuses = query(f"""SELECT (status / 100) * 100 AS cls, count(*) AS n FROM apache_requests
                         WHERE {rw} GROUP BY 1 ORDER BY 1""", p)
    paths = query(f"""SELECT path, count(*) AS requests, sum(bytes_out) AS bytes_out,
                             sum(bytes_in) AS bytes_in, avg(duration_us) / 1000 AS avg_ms, bool_or(probe) AS probe
                      FROM apache_requests WHERE {rw}
                      GROUP BY path ORDER BY sum(bytes_out) + sum(bytes_in) DESC LIMIT 25""", p)
    recent = query(f"""SELECT ts, method, path, status, bytes_in, bytes_out, duration_us,
                              host(client_ip) AS ip, vhost, user_agent, country, browser, os, device,
                              is_bot, probe
                       FROM apache_requests WHERE {rw} ORDER BY ts DESC LIMIT 50""", p)
    ips = query(f"""SELECT host(client_ip) AS ip, count(*) AS n, max(ts) AS last
                    FROM apache_requests WHERE {rw} GROUP BY 1 ORDER BY 2 DESC LIMIT 15""", p)
    devices = query(f"""SELECT device, browser, os, count(*) AS n FROM apache_requests
                        WHERE {rw} GROUP BY 1, 2, 3 ORDER BY 4 DESC LIMIT 12""", p)
    info = ip_details([r["ip"] for r in ips] + [ip_or_none(ident)])
    if not ips and ip_or_none(ident):  # raw rows pruned: still show what we know about the IP
        ips = [{"ip": ip_or_none(ident), "n": 0, "last": None}]
    return jsonify(
        ident=ident, buckets=buckets, bucket_secs=rng["bucket"],
        bytes_in=b_in, bytes_out=b_out, requests=reqs,
        statuses=[{"cls": int(r["cls"]), "n": int(r["n"])} for r in statuses],
        paths=[dict(path=r["path"], requests=int(r["requests"]), bytes_out=fnum(r["bytes_out"]),
                    bytes_in=fnum(r["bytes_in"]), avg_ms=float(r["avg_ms"] or 0), probe=r["probe"]) for r in paths],
        recent=[dict(ts=r["ts"].isoformat(), method=r["method"], path=r["path"], status=r["status"],
                     bytes_in=r["bytes_in"], bytes_out=r["bytes_out"], ms=r["duration_us"] / 1000,
                     ip=r["ip"], vhost=r["vhost"], ua=r["user_agent"], country=r["country"],
                     browser=r["browser"], os=r["os"], device=r["device"], bot=r["is_bot"],
                     probe=r["probe"]) for r in recent],
        ips=[dict(ip=r["ip"], n=int(r["n"]), last=jsonable(r["last"]), info=info.get(r["ip"])) for r in ips],
        devices=[dict(device=r["device"], browser=r["browser"], os=r["os"], n=int(r["n"])) for r in devices])


@app.errorhandler(psycopg2.Error)
def db_error(e):
    return jsonify(error="database error: " + str(e).strip().splitlines()[0]), 503


@app.route("/healthz")
def healthz():
    try:
        query("SELECT 1 AS ok")
        return jsonify(ok=True, version=VERSION, time=datetime.now(timezone.utc).isoformat())
    except psycopg2.Error as e:
        return jsonify(ok=False, error=str(e).strip()), 503


if __name__ == "__main__":
    app.run(host=cfg["DASH_HOST"], port=int(cfg["DASH_PORT"]), threaded=True)
