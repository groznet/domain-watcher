"""Domain registration lookup. No notification or state logic lives here.

check_domain(domain) -> LookupResult with status AVAILABLE, REGISTERED or UNKNOWN.
Only a clear "not found" answer from an authoritative source counts as AVAILABLE;
timeouts, network errors, rate limits and unrecognised replies are always UNKNOWN.

Providers are tried in order (RDAP first, then WHOIS). To add one, write a class
with `name` and `lookup(domain, tld) -> LookupResult | None` (None = "not
supported for this TLD, try the next provider") and add it to PROVIDERS.
"""

import json
import logging
import re
import socket
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

log = logging.getLogger("domain_watcher")

AVAILABLE, REGISTERED, UNKNOWN = "available", "registered", "unknown"

TIMEOUT = 15          # seconds per request
RETRIES = 2           # extra attempts after the first, for transient failures
BACKOFF = 2.0         # seconds, doubled each retry
MIN_HOST_DELAY = 2.0  # minimum seconds between requests to the same server
USER_AGENT = "domain-watcher/1.0"

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
BOOTSTRAP_TTL = 24 * 3600


@dataclass
class LookupResult:
    status: str
    provider: str = ""
    detail: str = ""


class Transient(Exception):
    """Retryable failure (timeout, 429, 5xx, connection error)."""


_host_lock = threading.Lock()
_host_last = {}


def _throttle(host):
    """Space out requests to one server so we never hammer a registry."""
    with _host_lock:
        wait = _host_last.get(host, 0) + MIN_HOST_DELAY - time.monotonic()
        _host_last[host] = time.monotonic() + max(wait, 0)
    if wait > 0:
        time.sleep(wait)


def _retry(fn):
    delay = BACKOFF
    for attempt in range(RETRIES + 1):
        try:
            return fn()
        except Transient as e:
            if attempt == RETRIES:
                raise
            log.debug("transient error (%s); retrying in %.0fs", e, delay)
            time.sleep(delay)
            delay *= 2


# ---------------------------------------------------------------- RDAP

_bootstrap = {"fetched": 0.0, "map": {}}


def _rdap_base(tld):
    if time.monotonic() - _bootstrap["fetched"] > BOOTSTRAP_TTL or not _bootstrap["map"]:
        def fetch():
            _throttle("data.iana.org")
            try:
                req = urllib.request.Request(BOOTSTRAP_URL, headers={"User-Agent": USER_AGENT})
                with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                    return json.loads(r.read().decode())
            except (urllib.error.URLError, OSError, ValueError) as e:
                raise Transient(f"RDAP bootstrap: {e}")
        try:
            data = _retry(fetch)
            _bootstrap["map"] = {t: urls[0] for tlds, urls in data["services"] for t in tlds}
            _bootstrap["fetched"] = time.monotonic()
        except Transient:
            if not _bootstrap["map"]:
                raise  # no bootstrap at all: cannot decide, caller reports UNKNOWN
            log.warning("could not refresh RDAP bootstrap; using cached copy")
    return _bootstrap["map"].get(tld)


class RdapProvider:
    name = "rdap"

    def lookup(self, domain, tld):
        base = _rdap_base(tld)
        if not base:
            return None  # TLD has no RDAP service
        url = base.rstrip("/") + "/domain/" + domain
        host = url.split("/")[2]

        def query():
            _throttle(host)
            req = urllib.request.Request(url, headers={
                "Accept": "application/rdap+json", "User-Agent": USER_AGENT})
            try:
                with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                    body = r.read().decode("utf-8", "replace")
                    return r.status, body
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    return 404, ""
                if e.code == 429 or e.code >= 500:
                    raise Transient(f"HTTP {e.code}")
                return e.code, ""
            except (urllib.error.URLError, OSError) as e:
                raise Transient(str(e))

        status, body = _retry(query)
        if status == 404:
            return LookupResult(AVAILABLE, self.name, "RDAP 404 from " + host)
        if status == 200:
            try:
                obj = json.loads(body)
            except ValueError:
                return LookupResult(UNKNOWN, self.name, "RDAP 200 with invalid JSON")
            if obj.get("objectClassName") == "domain":
                return LookupResult(REGISTERED, self.name)
            return LookupResult(UNKNOWN, self.name, "RDAP 200 but not a domain object")
        return LookupResult(UNKNOWN, self.name, f"RDAP HTTP {status}")


# ---------------------------------------------------------------- WHOIS

# Phrases that registries use for "this name is not registered". Deliberately
# specific: anything not matched here stays UNKNOWN.
_NOT_FOUND = re.compile(
    r"^\s*(no match for|not found|no entries found|no data found|domain not found|"
    r"status:\s*(free|available)|%\s*no entries found|no object found|"
    r"the queried object does not exist)|"
    r"is\s+(free|available)\s*$|domain\s+is\s+available|nothing found",
    re.I | re.M)
_REGISTERED = re.compile(r"^\s*(domain name|domain)\s*:\s*\S+|^\s*status:\s*(connect|registered)",
                         re.I | re.M)
_LIMITED = re.compile(r"(rate limit|quota exceeded|too many (requests|queries)|"
                      r"access denied|exceeded the maximum|try again later)", re.I)


def _whois_query(server, query):
    _throttle(server)
    try:
        with socket.create_connection((server, 43), timeout=TIMEOUT) as s:
            s.settimeout(TIMEOUT)
            s.sendall((query + "\r\n").encode())
            chunks = []
            while True:
                c = s.recv(4096)
                if not c:
                    break
                chunks.append(c)
                if sum(map(len, chunks)) > 200_000:
                    break
        return b"".join(chunks).decode("utf-8", "replace")
    except OSError as e:  # includes timeouts and DNS failures
        raise Transient(f"{server}: {e}")


_whois_servers = {}


def _whois_server(tld):
    if tld not in _whois_servers:
        text = _retry(lambda: _whois_query("whois.iana.org", tld))
        m = re.search(r"^whois:\s*(\S+)", text, re.I | re.M)
        _whois_servers[tld] = m.group(1) if m else None
    return _whois_servers[tld]


class WhoisProvider:
    name = "whois"

    def lookup(self, domain, tld):
        server = _whois_server(tld)
        if not server:
            return None
        query = f"-T dn,ace {domain}" if server == "whois.denic.de" else domain
        text = _retry(lambda: _whois_query(server, query))
        # Check "not found" first: some registries echo "Domain: name" even for free names.
        if _NOT_FOUND.search(text):
            return LookupResult(AVAILABLE, self.name, f"WHOIS not-found from {server}")
        if _REGISTERED.search(text):
            return LookupResult(REGISTERED, self.name)
        if _LIMITED.search(text):
            return LookupResult(UNKNOWN, self.name, f"{server} rate limited / refused")
        return LookupResult(UNKNOWN, self.name, f"unrecognised WHOIS reply from {server}")


PROVIDERS = [RdapProvider(), WhoisProvider()]


def check_domain(domain):
    """Look up one (already normalised, ASCII) domain. Never raises."""
    tld = domain.rsplit(".", 1)[-1]
    reasons = []
    for p in PROVIDERS:
        try:
            result = p.lookup(domain, tld)
        except Transient as e:
            reasons.append(f"{p.name}: {e}")
            continue
        except Exception as e:  # a bug in one provider must not stop monitoring
            reasons.append(f"{p.name}: unexpected {type(e).__name__}: {e}")
            continue
        if result is None:
            continue
        if result.status != UNKNOWN:
            return result
        reasons.append(f"{p.name}: {result.detail}")
    return LookupResult(UNKNOWN, "", "; ".join(reasons) or f"no provider supports .{tld}")
