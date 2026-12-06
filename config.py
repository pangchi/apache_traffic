"""Shared config loader for logger.py and dashboard.py.

Reads KEY=VALUE lines from an env file (default /etc/apache-traffic/config.env);
real environment variables override the file.
"""
import os

DEFAULT_PATH = "/etc/apache-traffic/config.env"

DEFAULTS = {
    # PostgreSQL connection string (libpq format or postgresql:// URL)
    "PG_DSN": "dbname=apache_traffic user=apache_traffic host=localhost",
    # Who a request is attributed to: user_or_ip | user | ip
    "IDENT_MODE": "user_or_ip",
    # Logger tuning
    "BATCH_SIZE": "500",
    "FLUSH_INTERVAL": "2",
    "QUEUE_MAX": "100000",
    "SPOOL_FILE": "/var/spool/apache-traffic/spool.log",
    "SPOOL_MAX_MB": "500",
    "RAW_RETENTION_DAYS": "30",
    "ROLLUP_RETENTION_DAYS": "400",
    "PATH_RETENTION_DAYS": "90",
    # Dashboard
    "DASH_HOST": "127.0.0.1",
    "DASH_PORT": "5999",
    "DASH_USER": "",
    "DASH_PASS": "",
    "DASH_TITLE": "Apache Traffic",
    # IP enrichment (1.2.0)
    "GEOIP_CITY_DB": "/var/lib/apache-traffic/geoip/dbip-city-lite.mmdb",
    "GEOIP_ASN_DB": "/var/lib/apache-traffic/geoip/dbip-asn-lite.mmdb",
    "RDNS_ENABLED": "1",
    "ABUSEIPDB_KEY": "",
    "ABUSEIPDB_DAILY_LIMIT": "900",
    "ABUSEIPDB_CACHE_HOURS": "72",
    "ABUSEIPDB_MAX_AGE_DAYS": "90",
    # Auto-update (1.2.0)
    "AUTO_UPDATE": "1",
    "UPDATE_REPO": "https://github.com/pangchi/apache_traffic",
    "UPDATE_BRANCH": "main",
}


def load_config(path=None):
    cfg = dict(DEFAULTS)
    path = path or os.environ.get("APACHE_TRAFFIC_CONFIG") or DEFAULT_PATH
    if path and os.path.isfile(path):
        with open(path, encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, val = line.split("=", 1)
                val = val.strip()
                if len(val) >= 2 and val[0] == val[-1] and val[0] in "'\"":
                    val = val[1:-1]
                cfg[key.strip()] = val
    for key in DEFAULTS:
        if key in os.environ:
            cfg[key] = os.environ[key]
    return cfg
