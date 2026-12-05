"""Request enrichment helpers shared by logger.py and enricher.py.

Everything here is offline and fast (cached), so the logger can call it per request:
  - GeoDB:        country / region / city / ASN / org from DB-IP Lite or MaxMind GeoLite2 .mmdb files
  - classify_ua:  browser, OS, device type, bot flag from the User-Agent
  - is_probe:     request path looks like a vulnerability scanner probe
  - is_hosting:   network (ASN org) is a cloud / datacenter provider
"""
import ipaddress
import logging
import os
import re
import threading
import time
from functools import lru_cache

log = logging.getLogger("apache-traffic")

try:
    import maxminddb
except ImportError:  # geo is optional
    maxminddb = None


# --------------------------------------------------------------------------- IPs

@lru_cache(maxsize=65536)
def is_private(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return not a.is_global


# --------------------------------------------------------------------------- hosting networks

_HOSTING = re.compile(
    r"amazon|aws|google cloud|google llc|microsoft|azure|digitalocean|hetzner|ovh|linode|akamai|"
    r"vultr|choopa|alibaba|tencent|huawei cloud|oracle|contabo|leaseweb|m247|scaleway|online s\.a\.s|"
    r"hostinger|ionos|1&1|godaddy|hostwinds|colocrossing|psychz|quadranet|datacamp|cdn77|"
    r"fastly|cloudflare|zenlayer|kamatera|interserver|netcup|serverion|pfcloud|aeza|"
    r"stark industries|frantech|buyvm|ponynet|censys|shodan|internet measurement|"
    r"hosting|data.?cent|dedicated|server|vps|cloud",
    re.I)


@lru_cache(maxsize=8192)
def is_hosting(org):
    return bool(org and _HOSTING.search(org))


# --------------------------------------------------------------------------- probe paths

_PROBE = re.compile(
    r"(?:^|/)(?:\.env|\.git|\.svn|\.hg|\.aws|\.ssh|\.DS_Store|\.vscode|\.idea)(?:/|$)"
    r"|wp-(?:login|admin|includes|content|config)|xmlrpc\.php|wlwmanifest"
    r"|phpmyadmin|/pma/|/myadmin|/mysql(?:admin)?/|/adminer"
    r"|/cgi-bin/|boaform|/HNAP1|/setup\.cgi|/GponForm|/shell|/cmd\.php|eval-stdin\.php|phpunit"
    r"|/actuator|/solr/|/manager/html|/jmx-console|/console/|/geoserver|/owa/|/ecp/|/autodiscover"
    r"|/remote/login|/\+CSCOE\+|/vpn/|/global-protect|/sslvpn|/dana-na"
    r"|/druid/|/telescope|/_ignition|/server-status|/config\.(?:php|json|ya?ml|js)$"
    r"|\.(?:sql|bak|old|swp|tar|tar\.gz|zip|7z|rar)$|/backup|/dump"
    r"|/etc/passwd|\.\./|%2e%2e|/bin/sh|/wp-json/|/vendor/|/storage/logs",
    re.I)


@lru_cache(maxsize=65536)
def is_probe(path):
    return bool(path and _PROBE.search(path))


# --------------------------------------------------------------------------- user agents

_BOT = re.compile(
    r"bot\b|bot/|crawl|spider|slurp|scrap|curl/|wget|python|go-http|java/|okhttp|libwww|httpclient|"
    r"http-client|axios|node-fetch|undici|guzzle|aiohttp|httpx|requests|headless|phantom|puppeteer|"
    r"playwright|selenium|zgrab|masscan|nmap|nikto|sqlmap|nuclei|censys|shodan|expanse|netcraft|"
    r"semrush|ahrefs|mj12|dotbot|petalbot|bytespider|gptbot|claudebot|ccbot|facebookexternalhit|"
    r"preview|monitor|uptime|pingdom|statuscake|feedfetcher|validator|lighthouse|scan|"
    r"apache-httpclient|winhttp|powershell|postman|insomnia|fasthttp|colly|mechanize|^-?$",
    re.I)

# (pattern, name) - order matters: more specific first
_BROWSERS = [
    (r"Edg(?:e|A|iOS)?/", "Edge"), (r"OPR/|Opera", "Opera"), (r"SamsungBrowser", "Samsung Internet"),
    (r"YaBrowser", "Yandex"), (r"UCBrowser", "UC Browser"), (r"Vivaldi", "Vivaldi"),
    (r"Brave", "Brave"), (r"FxiOS|Firefox/", "Firefox"), (r"CriOS|Chrome/|Chromium", "Chrome"),
    (r"Version/[\d.]+.*Safari/|Safari/", "Safari"), (r"MSIE|Trident/", "Internet Explorer"),
    (r"curl/", "curl"), (r"Wget", "Wget"), (r"python-requests|python-urllib|aiohttp|httpx", "Python"),
    (r"Go-http-client", "Go"), (r"okhttp", "OkHttp"), (r"Java/", "Java"),
]
_BROWSERS = [(re.compile(p, re.I), n) for p, n in _BROWSERS]

_OSES = [
    (r"Windows NT 10", "Windows"), (r"Windows NT 6\.[23]", "Windows 8"), (r"Windows NT 6\.1", "Windows 7"),
    (r"Windows", "Windows"), (r"iPhone|iPad|iPod|iOS", "iOS"), (r"Android", "Android"),
    (r"CrOS", "ChromeOS"), (r"Mac OS X|Macintosh", "macOS"), (r"Linux", "Linux"),
]
_OSES = [(re.compile(p, re.I), n) for p, n in _OSES]

_TOOLS = {"curl", "Wget", "Python", "Go", "OkHttp", "Java"}
_BOT_NAME = re.compile(r"([A-Za-z][\w.-]*(?:bot|crawler|spider|Bot|Crawler|Spider))", re.I)


@lru_cache(maxsize=16384)
def classify_ua(ua):
    """Return (browser, os, device, is_bot) for a User-Agent string."""
    ua = ua or ""
    bot = bool(_BOT.search(ua)) or len(ua) < 8
    browser = next((n for rx, n in _BROWSERS if rx.search(ua)), None)
    os_ = next((n for rx, n in _OSES if rx.search(ua)), None)
    if bot:
        m = _BOT_NAME.search(ua)
        if m:
            browser = m.group(1)[:40]
        elif browser not in _TOOLS:
            kw = _BOT.search(ua)
            word = kw.group(0).strip("/ ") if kw else ""
            if word.lower() == "headless":
                browser = "Headless browser"
            elif word:
                browser = word[:1].upper() + word[1:]
            else:
                browser = "unknown"
        device = "bot"
    elif re.search(r"iPad|Tablet|(?=.*Android)(?!.*Mobile)", ua):
        device = "tablet"
    elif re.search(r"Mobi|iPhone|iPod|Android.*Mobile|Windows Phone", ua):
        device = "phone"
    elif os_ in ("Windows", "Windows 8", "Windows 7", "macOS", "Linux", "ChromeOS"):
        device = "desktop"
    else:
        device = "other"
    return browser, os_, device, bot


# --------------------------------------------------------------------------- geo

def _name(rec, *path):
    for p in path:
        if rec is None:
            return None
        rec = rec[p] if isinstance(p, int) else rec.get(p)
    return rec


class GeoDB:
    """Offline IP -> location/ASN lookups. Reopens the .mmdb files when they change on disk."""

    def __init__(self, city_path, asn_path, check_every=60):
        self.city_path = city_path
        self.asn_path = asn_path
        self.check_every = check_every
        self._city = self._asn = None
        self._mtimes = (None, None)
        self._last_check = 0.0
        self._lock = threading.Lock()
        self._maybe_reload(force=True)

    @property
    def available(self):
        return self._city is not None or self._asn is not None

    def _mtime(self, p):
        try:
            return os.path.getmtime(p) if p else None
        except OSError:
            return None

    def _open(self, p):
        if not (maxminddb and p and os.path.isfile(p)):
            return None
        try:
            return maxminddb.open_database(p)
        except Exception as e:  # corrupt / wrong format
            log.warning("cannot open GeoIP database %s: %s", p, e)
            return None

    def _maybe_reload(self, force=False):
        now = time.monotonic()
        if not force and now - self._last_check < self.check_every:
            return
        self._last_check = now
        mt = (self._mtime(self.city_path), self._mtime(self.asn_path))
        if mt == self._mtimes and not force:
            return
        with self._lock:
            self._city, self._asn = self._open(self.city_path), self._open(self.asn_path)
            self._mtimes = mt
            self.lookup.cache_clear()
        if maxminddb is None:
            log.info("GeoIP disabled (python maxminddb module not installed)")
        elif self.available:
            log.info("GeoIP databases loaded (city: %s, asn: %s)",
                     "yes" if self._city else "no", "yes" if self._asn else "no")
        else:
            log.info("GeoIP databases not found yet (%s, %s) - run geoip_update.sh",
                     self.city_path, self.asn_path)

    @lru_cache(maxsize=65536)
    def lookup(self, ip):
        """Return dict(country, region, city, lat, lon, asn, org, hosting, private)."""
        out = dict(country=None, region=None, city=None, lat=None, lon=None,
                   asn=None, org=None, hosting=False, private=False)
        if not ip:
            return out
        if is_private(ip):
            out.update(private=True, org="Local network")
            return out
        try:
            c = self._city.get(ip) if self._city else None
            a = self._asn.get(ip) if self._asn else None
        except Exception:
            return out
        if c:
            out["country"] = _name(c, "country", "iso_code")
            out["region"] = _name(c, "subdivisions", 0, "names", "en") if c.get("subdivisions") else None
            out["city"] = _name(c, "city", "names", "en")
            out["lat"] = _name(c, "location", "latitude")
            out["lon"] = _name(c, "location", "longitude")
        if a:
            out["asn"] = a.get("autonomous_system_number")
            out["org"] = a.get("autonomous_system_organization")
            out["hosting"] = is_hosting(out["org"])
        return out

    def get(self, ip):
        self._maybe_reload()
        return self.lookup(ip)
