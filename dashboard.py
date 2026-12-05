#!/usr/bin/env python3
"""Per-user Apache traffic dashboard (Flask). Reads the tables written by logger.py.

Usage: dashboard.py [/path/to/config.env]
"""
import functools
import hmac
import sys
import time
from datetime import datetime, timezone

import psycopg2
from psycopg2.extras import RealDictCursor
from psycopg2.pool import ThreadedConnectionPool
from flask import Flask, Response, jsonify, render_template, request

from config import load_config

VERSION = "1.1.0"

cfg = load_config(sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith("-") else None)
app = Flask(__name__)
_pool = None

# Short ranges come from the raw table (fine buckets); long ones from the hourly rollup.
RANGES = {
    "1h":  {"span": "1 hour",   "secs": 3600,      "bucket": 60,    "src": "raw"},
    "24h": {"span": "24 hours", "secs": 86400,     "bucket": 900,   "src": "raw"},
    "7d":  {"span": "7 days",   "secs": 7 * 86400,  "bucket": 3600,  "src": "hourly"},
    "30d": {"span": "30 days",  "secs": 30 * 86400, "bucket": 21600, "src": "hourly"},
}

SRC = {
    "raw": dict(table="apache_requests", t="ts", req="count(*)", b_in="sum(bytes_in)",
                b_out="sum(bytes_out)", err="count(*) FILTER (WHERE status >= 400)",
                dur="sum(duration_us)", vhost="coalesce(vhost, '')"),
    "hourly": dict(table="apache_traffic_hourly", t="hour", req="sum(requests)", b_in="sum(bytes_in)",
                   b_out="sum(bytes_out)", err="sum(errors)", dur="sum(dur_us_sum)", vhost="vhost"),
}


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
    return rng, vhost


def where(src, vhost):
    """WHERE clause (time window + optional vhost) for source 'raw' or 'hourly'."""
    s = SRC[src]
    if src == "hourly":
        clause = f"{s['t']} >= date_trunc('hour', now() - %(span)s::interval)"
    else:
        clause = f"{s['t']} >= now() - %(span)s::interval"
    if vhost is not None:
        clause += f" AND {s['vhost']} = %(vhost)s"
    return clause


def bucket_expr(col, secs):
    return f"to_timestamp(floor(extract(epoch FROM {col}) / {int(secs)}) * {int(secs)})"


def bucket_list(rng):
    b = rng["bucket"]
    now = int(time.time())
    start = (now - rng["secs"]) // b * b
    return list(range(start, now + 1, b))


def ts_key(dt):
    return int(dt.timestamp())


def fnum(v):
    return int(v) if v is not None else 0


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
    return jsonify(vhosts=[r["vhost"] for r in rows], version=VERSION,
                   ident_mode=cfg["IDENT_MODE"], title=cfg["DASH_TITLE"])


@app.route("/api/overview")
@requires_auth
def api_overview():
    rng, vhost = args()
    s = SRC[rng["src"]]
    p = {"span": rng["span"], "vhost": vhost}
    w = where(rng['src'], vhost)

    k = query(f"""SELECT {s['req']} AS requests, {s['b_in']} AS bytes_in, {s['b_out']} AS bytes_out,
                         {s['err']} AS errors, {s['dur']} AS dur, count(DISTINCT ident) AS users
                  FROM {s['table']} WHERE {w}""", p)[0]
    requests = fnum(k["requests"])
    kpis = dict(requests=requests, bytes_in=fnum(k["bytes_in"]), bytes_out=fnum(k["bytes_out"]),
                users=fnum(k["users"]), errors=fnum(k["errors"]),
                error_rate=(fnum(k["errors"]) / requests) if requests else 0,
                avg_ms=(fnum(k["dur"]) / requests / 1000) if requests else 0)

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
        i = idx.get(ts_key(r["b"]))
        if i is None:
            continue
        name = r["ident"] if r["ident"] in top else "Other"
        series[name][i] += fnum(r["bytes"])
        total_req[i] += fnum(r["requests"])
    if not any(series["Other"]):
        del series["Other"]
    return jsonify(kpis=kpis, buckets=buckets, bucket_secs=rng["bucket"],
                   series=[{"name": n, "data": d} for n, d in series.items()], requests=total_req)


@app.route("/api/users")
@requires_auth
def api_users():
    rng, vhost = args()
    s = SRC[rng["src"]]
    p = {"span": rng["span"], "vhost": vhost}
    last = "max(ts)" if rng["src"] == "raw" else "max(hour) + interval '1 hour'"
    rows = query(f"""SELECT ident, {s['req']} AS requests, {s['b_in']} AS bytes_in, {s['b_out']} AS bytes_out,
                            {s['err']} AS errors, {s['dur']} AS dur, {last} AS last_seen
                     FROM {s['table']} WHERE {where(rng['src'], vhost)}
                     GROUP BY ident ORDER BY {s['b_in']} + {s['b_out']} DESC LIMIT 500""", p)
    out = []
    for r in rows:
        n = fnum(r["requests"])
        out.append(dict(ident=r["ident"], requests=n, bytes_in=fnum(r["bytes_in"]),
                        bytes_out=fnum(r["bytes_out"]), errors=fnum(r["errors"]),
                        avg_ms=(fnum(r["dur"]) / n / 1000) if n else 0,
                        last_seen=r["last_seen"].isoformat() if r["last_seen"] else None))
    return jsonify(users=out)


@app.route("/api/user")
@requires_auth
def api_user():
    rng, vhost = args()
    ident = request.args.get("ident", "")
    s = SRC[rng["src"]]
    p = {"span": rng["span"], "vhost": vhost, "ident": ident}
    w = where(rng['src'], vhost) + " AND ident = %(ident)s"
    rows = query(f"""SELECT {bucket_expr(s['t'], rng['bucket'])} AS b, {s['b_in']} AS bytes_in,
                            {s['b_out']} AS bytes_out, {s['req']} AS requests
                     FROM {s['table']} WHERE {w} GROUP BY 1""", p)
    buckets = bucket_list(rng)
    idx = {b: i for i, b in enumerate(buckets)}
    b_in, b_out, reqs = [0] * len(buckets), [0] * len(buckets), [0] * len(buckets)
    for r in rows:
        i = idx.get(ts_key(r["b"]))
        if i is not None:
            b_in[i] += fnum(r["bytes_in"])
            b_out[i] += fnum(r["bytes_out"])
            reqs[i] += fnum(r["requests"])

    # Detail tables always come from raw rows (available for RAW_RETENTION_DAYS).
    rw = where("raw", vhost) + " AND ident = %(ident)s"
    statuses = query(f"""SELECT (status / 100) * 100 AS cls, count(*) AS n FROM apache_requests
                         WHERE {rw} GROUP BY 1 ORDER BY 1""", p)
    paths = query(f"""SELECT path, count(*) AS requests, sum(bytes_out) AS bytes_out,
                             sum(bytes_in) AS bytes_in, avg(duration_us) / 1000 AS avg_ms
                      FROM apache_requests WHERE {rw}
                      GROUP BY path ORDER BY sum(bytes_out) + sum(bytes_in) DESC LIMIT 25""", p)
    recent = query(f"""SELECT ts, method, path, status, bytes_in, bytes_out, duration_us,
                              host(client_ip) AS ip, vhost, user_agent
                       FROM apache_requests WHERE {rw} ORDER BY ts DESC LIMIT 50""", p)
    ips = query(f"""SELECT host(client_ip) AS ip, count(*) AS n FROM apache_requests
                    WHERE {rw} GROUP BY 1 ORDER BY 2 DESC LIMIT 10""", p)
    return jsonify(
        ident=ident, buckets=buckets, bucket_secs=rng["bucket"],
        bytes_in=b_in, bytes_out=b_out, requests=reqs,
        statuses=[{"cls": int(r["cls"]), "n": int(r["n"])} for r in statuses],
        paths=[dict(path=r["path"], requests=int(r["requests"]), bytes_out=fnum(r["bytes_out"]),
                    bytes_in=fnum(r["bytes_in"]), avg_ms=float(r["avg_ms"] or 0)) for r in paths],
        recent=[dict(ts=r["ts"].isoformat(), method=r["method"], path=r["path"], status=r["status"],
                     bytes_in=r["bytes_in"], bytes_out=r["bytes_out"], ms=r["duration_us"] / 1000,
                     ip=r["ip"], vhost=r["vhost"], ua=r["user_agent"]) for r in recent],
        ips=[dict(ip=r["ip"], n=int(r["n"])) for r in ips])


@app.errorhandler(psycopg2.Error)
def db_error(e):
    return jsonify(error="database error: " + str(e).strip().splitlines()[0]), 503


@app.route("/healthz")
def healthz():
    try:
        query("SELECT 1 AS ok")
        return jsonify(ok=True, time=datetime.now(timezone.utc).isoformat())
    except psycopg2.Error as e:
        return jsonify(ok=False, error=str(e).strip()), 503


if __name__ == "__main__":
    app.run(host=cfg["DASH_HOST"], port=int(cfg["DASH_PORT"]), threaded=True)
