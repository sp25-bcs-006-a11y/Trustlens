"""Optional, bounded threat-intelligence lookups with privacy-preserving caching."""

import concurrent.futures
import datetime
import hashlib
import ipaddress
import json
import logging
import os
import sqlite3
import threading
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

import database


REQUEST_TIMEOUT_SECONDS = 3
TOTAL_LOOKUP_BUDGET_SECONDS = 6
MAX_JSON_BYTES = 1_000_000
MAX_OPENPHISH_BYTES = 8_000_000
MAX_OPENPHISH_LINE_BYTES = 4096
OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
OPENPHISH_FEED_CACHE_KEY = "community-feed"
SHARED_HOSTS_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "shared_hosts.txt")
LOOKUP_CACHE_TTL_SECONDS = 6 * 60 * 60
UNAVAILABLE_CACHE_TTL_SECONDS = 2 * 60
OPENPHISH_CACHE_TTL_SECONDS = 12 * 60 * 60
_DB_READY_PATHS = set()
_DB_READY_LOCK = threading.Lock()


def _ensure_database(path):
    resolved = os.path.abspath(database.database_path(path))
    with _DB_READY_LOCK:
        if resolved in _DB_READY_PATHS:
            return
        try:
            database.init_db(path)
        except sqlite3.Error:
            logging.getLogger("extensionguard").warning("Threat-feed cache initialization failed.")
            return
        _DB_READY_PATHS.add(resolved)


def _utc_now():
    return datetime.datetime.now(datetime.timezone.utc)


def _utc_iso(value=None):
    return (value or _utc_now()).isoformat()


def _parse_utc(value):
    try:
        parsed = datetime.datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed.astimezone(datetime.timezone.utc)


def cache_key(value):
    """Return a non-reversible key suitable for storing query cache entries."""
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()


def sanitize_url(value):
    """Remove credentials and fragments; accept only bounded HTTP(S) URLs."""
    if not isinstance(value, str) or len(value) > 4096:
        return None
    try:
        parsed = urlsplit(value.strip())
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname
        if scheme not in {"http", "https"} or not hostname:
            return None
        try:
            host = hostname.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return None
        if len(host) > 253:
            return None
        try:
            port = parsed.port
        except ValueError:
            return None
        netloc = f"[{host}]" if ":" in host else host
        if port is not None and not (
            (scheme == "http" and port == 80)
            or (scheme == "https" and port == 443)
        ):
            netloc = f"{netloc}:{port}"
        path = parsed.path or "/"
        safe_url = urlunsplit((scheme, netloc, path, parsed.query, ""))
        return safe_url if len(safe_url) <= 2048 else None
    except (TypeError, ValueError):
        return None


def canonicalize_url(value):
    """Canonicalize sanitized URLs so query parameter order does not affect matching."""
    safe_url = sanitize_url(value)
    if safe_url is None:
        return None
    parsed = urlsplit(safe_url)
    query = urlencode(sorted(parse_qsl(parsed.query, keep_blank_values=True)))
    return urlunsplit((
        parsed.scheme,
        parsed.netloc,
        parsed.path or "/",
        query,
        "",
    ))


def normalize_hostname(hostname):
    if not isinstance(hostname, str):
        return ""
    value = hostname.strip().rstrip(".").lower()
    if not value or len(value) > 253:
        return ""
    try:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            return value.encode("idna").decode("ascii")
    except UnicodeError:
        return ""


def _load_shared_hosts():
    try:
        with open(SHARED_HOSTS_PATH, encoding="utf-8") as shared_file:
            hosts = {
                normalize_hostname(line.strip())
                for line in shared_file
                if line.strip() and not line.lstrip().startswith("#")
            }
    except OSError as exc:
        raise RuntimeError(
            f"Unable to load shared-host list at {SHARED_HOSTS_PATH}: {exc}"
        ) from exc
    hosts.discard("")
    if not hosts:
        raise RuntimeError(f"The shared-host list at {SHARED_HOSTS_PATH} is empty.")
    return frozenset(hosts)


SHARED_HOSTS = _load_shared_hosts()

_MULTI_LABEL_PUBLIC_SUFFIXES = frozenset({
    "ac.uk", "co.uk", "gov.uk", "net.uk", "org.uk",
    "com.au", "edu.au", "gov.au", "net.au", "org.au",
    "co.jp", "ne.jp", "or.jp",
    "co.nz", "net.nz", "org.nz",
    "com.br", "net.br", "org.br",
    "co.in", "firm.in", "gen.in", "net.in", "org.in",
    "co.za", "net.za", "org.za",
    "com.cn", "com.hk", "com.mx", "com.sg", "com.tr", "com.tw",
})


def is_shared_host(hostname):
    host = normalize_hostname(hostname)
    return bool(host) and any(
        host == suffix or host.endswith("." + suffix)
        for suffix in SHARED_HOSTS
    )


def is_registrable_domain(hostname):
    """Conservatively recognize apex domains using common multi-label suffixes."""
    host = normalize_hostname(hostname)
    if not host or is_shared_host(host):
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) < 2:
        return False
    suffix = ".".join(labels[-2:])
    suffix_length = 2 if suffix in _MULTI_LABEL_PUBLIC_SUFFIXES else 1
    return len(labels) == suffix_length + 1


def accepted_feed_match(hostname, result):
    if result.get("status") != "listed":
        return False
    match_type = result.get("match_type")
    if match_type == "exact_url":
        return True
    if match_type != "dedicated_host":
        return False
    if is_shared_host(hostname):
        return result.get("host_root_match") is True
    return is_registrable_domain(hostname)


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


def _request_bytes(url, data=None, headers=None, timeout=REQUEST_TIMEOUT_SECONDS, max_bytes=MAX_JSON_BYTES):
    request = Request(
        url,
        data=data,
        headers=headers or {},
        method="POST" if data is not None else "GET",
    )
    opener = build_opener(_NoRedirectHandler())
    with opener.open(request, timeout=timeout) as response:
        payload = response.read(max_bytes + 1)
        if len(payload) > max_bytes:
            raise ValueError("Provider response exceeded the configured size limit.")
        return payload


def _request_json(url, data=None, headers=None):
    payload = _request_bytes(url, data=data, headers=headers)
    return json.loads(payload.decode("utf-8"))


def _result(provider, status, detail, category=None, reference=None, **extra):
    value = {
        "provider": provider,
        "status": status,
        "category": category,
        "detail": detail,
        "reference": reference,
        "last_checked": None,
        "data_sent": "",
        "cached": False,
    }
    value.update(extra)
    return value


def _set_match_type(value, match_type):
    value["match_type"] = match_type
    label = "Exact URL" if match_type == "exact_url" else "Dedicated host"
    detail = str(value.get("detail") or "")
    if not detail.lower().startswith(label.lower() + " match"):
        value["detail"] = f"{label} match: {detail}"


def _complete_result(provider, value):
    if not isinstance(value, dict):
        return provider.unavailable()
    value.setdefault("provider", provider.name)
    value.setdefault("category", None)
    value.setdefault("detail", "Provider returned no additional detail.")
    value.setdefault("reference", provider.reference)
    value.setdefault("last_checked", None)
    value.setdefault("data_sent", provider.data_sent)
    value.setdefault("cached", False)
    if value.get("status") == "listed" and not value.get("match_type"):
        if provider.name == "OpenPhish Community Feed":
            value["match_type"] = None
        elif provider.cache_scope == "host":
            _set_match_type(value, "dedicated_host")
        else:
            _set_match_type(value, "exact_url")
    return value


def _feed_submission_url(url):
    if not url:
        return None
    include_query = os.environ.get(
        "EXTENSIONGUARD_FEED_SEND_QUERY", ""
    ).strip().lower() in {"1", "true", "yes", "on"}
    if include_query:
        return sanitize_url(url)
    safe_url = sanitize_url(url)
    if safe_url is None:
        return None
    parsed = urlsplit(safe_url)
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))


class _Provider:
    name = ""
    key_env = None
    cache_scope = "url"
    reference = None
    data_sent = "Sanitized URL; credentials and fragments are removed."

    def __init__(self, api_key=None):
        self.api_key = api_key

    def configured(self):
        return bool(self.api_key or (self.key_env and os.environ.get(self.key_env)))

    def get_api_key(self):
        return self.api_key or (os.environ.get(self.key_env) if self.key_env else None)

    def query_key(self, hostname, url):
        value = url or hostname
        if self.cache_scope == "host":
            value = hostname
        return cache_key(value)

    def lookup(self, hostname, url):
        raise NotImplementedError

    def unavailable(self):
        return _result(
            self.name,
            "unavailable",
            "The provider could not complete this lookup; no risk points were added.",
            reference=self.reference,
            data_sent=self.data_sent,
        )

    def not_configured(self, detail=None):
        return _result(
            self.name,
            "not_configured",
            detail or "This provider is not configured; no lookup was sent.",
            reference=self.reference,
            data_sent="No query sent.",
        )


class GoogleSafeBrowsingProvider(_Provider):
    name = "Google Safe Browsing"
    key_env = "GOOGLE_SAFE_BROWSING_API_KEY"
    reference = "https://developers.google.com/safe-browsing"
    data_sent = "Sanitized URL; query omitted unless EXTENSIONGUARD_FEED_SEND_QUERY=1."

    def lookup(self, hostname, url):
        api_key = self.get_api_key()
        if not api_key:
            return self.not_configured()
        submitted_url = _feed_submission_url(url or f"https://{hostname}/")
        if not submitted_url:
            return self.not_configured("No valid sanitized URL was available; no query was sent.")
        payload = json.dumps({
            "client": {"clientId": "extensionguard", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": [
                    "MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION",
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": submitted_url}],
            },
        }).encode("utf-8")
        endpoint = (
            "https://safebrowsing.googleapis.com/v4/threatMatches:find?"
            + urlencode({"key": api_key})
        )
        try:
            response = _request_json(endpoint, data=payload, headers={
                "Content-Type": "application/json",
            })
        except (HTTPError, URLError, TimeoutError, OSError, ValueError, UnicodeError):
            return self.unavailable()
        matches = response.get("matches", []) if isinstance(response, dict) else []
        if not isinstance(matches, list) or not matches:
            return _result(
                self.name, "not_listed",
                "No match was returned; absence from this feed does not prove safety.",
                reference=self.reference, data_sent=self.data_sent,
            )
        first = matches[0] if isinstance(matches[0], dict) else {}
        return _result(
            self.name, "listed",
            "Exact URL match: Safe Browsing returned a threat-list match; matches can be incomplete or outdated.",
            category=str(first.get("threatType", "unknown"))[:80],
            reference=self.reference,
            data_sent=self.data_sent,
            match_type="exact_url",
        )


class URLhausProvider(_Provider):
    name = "URLhaus"
    key_env = "URLHAUS_AUTH_KEY"
    reference = "https://urlhaus.abuse.ch/"
    data_sent = "Sanitized URL with query omitted by default, or hostname when no URL is available."

    def lookup(self, hostname, url):
        api_key = self.get_api_key()
        if not api_key:
            return self.not_configured()
        if url:
            endpoint = "https://urlhaus-api.abuse.ch/v1/url/"
            submitted_url = _feed_submission_url(url)
            if not submitted_url:
                return self.not_configured("No valid sanitized URL was available; no query was sent.")
            data = urlencode({"url": submitted_url}).encode("utf-8")
            match_type = "exact_url"
        else:
            if not is_registrable_domain(hostname):
                return _result(
                    self.name,
                    "not_listed",
                    "Host-only lookup skipped because this is not a dedicated registrable domain.",
                    reference=self.reference,
                    data_sent="No query sent.",
                )
            endpoint = "https://urlhaus-api.abuse.ch/v1/host/"
            data = urlencode({"host": hostname}).encode("utf-8")
            match_type = "dedicated_host"
        try:
            response = _request_json(
                endpoint, data=data,
                headers={"Auth-Key": api_key, "Content-Type": "application/x-www-form-urlencoded"},
            )
        except (HTTPError, URLError, TimeoutError, OSError, ValueError, UnicodeError):
            return self.unavailable()
        if not isinstance(response, dict):
            return self.unavailable()
        if response.get("query_status") == "no_results":
            return _result(
                self.name, "not_listed",
                "No matching URL or host was returned; absence from this feed does not prove safety.",
                reference=self.reference, data_sent=self.data_sent,
            )
        if response.get("query_status") != "ok":
            return self.unavailable()
        return _result(
            self.name, "listed",
            f'{ "Exact URL" if match_type == "exact_url" else "Dedicated host" } match: '
            "URLhaus returned a matching malware-distribution record; listings can be outdated.",
            category=str(response.get("threat", "malware"))[:80],
            reference=self.reference,
            data_sent=self.data_sent,
            match_type=match_type,
        )


class OpenPhishProvider(_Provider):
    name = "OpenPhish Community Feed"
    reference = "https://openphish.com/"
    cache_scope = "url"
    data_sent = "No submitted URL; the community feed is downloaded and matched locally."

    def __init__(self, api_key=None, db_path=None):
        super().__init__(api_key)
        self.db_path = db_path
        self._feed_lock = threading.Lock()

    def configured(self):
        # The community feed needs no key, so it is on by default. Set EXTENSIONGUARD_OPENPHISH_ENABLED=0 to turn it off.
        return os.environ.get("EXTENSIONGUARD_OPENPHISH_ENABLED", "1").strip().lower() not in {"0", "false", "no", "off"}

    @staticmethod
    def parse_feed(payload):
        if len(payload) > MAX_OPENPHISH_BYTES:
            raise ValueError("OpenPhish response exceeded the configured size limit.")
        entries = set()
        for raw_line in payload.splitlines():
            if len(raw_line) > MAX_OPENPHISH_LINE_BYTES:
                continue
            line = raw_line.decode("utf-8", errors="ignore").strip()
            normalized = canonicalize_url(line)
            if not normalized:
                continue
            parsed = urlsplit(normalized)
            hostname = normalize_hostname(parsed.hostname)
            if not hostname:
                continue
            entries.add((normalized, hostname))
            if len(entries) >= 300_000:
                break
        return entries

    def _load_feed(self, allow_network):
        with self._feed_lock:
            try:
                cached = database.get_openphish_feed_state(path=self.db_path)
            except sqlite3.Error:
                logging.getLogger("extensionguard").warning("OpenPhish cache read failed.")
                cached = None
            now = _utc_now()
            if cached:
                fetched_at = _parse_utc(cached["fetched_at"])
                is_current = (
                    cached["detail"] == database.OPENPHISH_TABLE_MARKER
                    and fetched_at
                    and (now - fetched_at).total_seconds() < cached["ttl_seconds"]
                )
                if is_current:
                    if cached["status"] == "unavailable":
                        return False, cached["fetched_at"], "unavailable"
                    return True, cached["fetched_at"], cached["status"]
            if not allow_network:
                return False, None, "not_configured"
            if not self.configured():
                return False, None, "not_configured"
            fetched_at = _utc_iso(now)
            try:
                raw = _request_bytes(
                    OPENPHISH_FEED_URL,
                    timeout=REQUEST_TIMEOUT_SECONDS,
                    max_bytes=MAX_OPENPHISH_BYTES,
                )
                entries = self.parse_feed(raw)
                database.replace_openphish_feed(
                    entries,
                    fetched_at,
                    OPENPHISH_CACHE_TTL_SECONDS,
                    path=self.db_path,
                )
                return True, fetched_at, "not_listed"
            except (HTTPError, URLError, TimeoutError, OSError, ValueError, UnicodeError):
                status = "unavailable"
            except sqlite3.Error:
                status = "unavailable"
            try:
                database.mark_openphish_feed_unavailable(
                    fetched_at,
                    UNAVAILABLE_CACHE_TTL_SECONDS,
                    path=self.db_path,
                )
            except sqlite3.Error:
                logging.getLogger("extensionguard").warning("OpenPhish cache write failed.")
            return False, fetched_at, status

    def lookup(self, hostname, url, allow_network=True):
        normalized_host = normalize_hostname(hostname)
        normalized_url = canonicalize_url(url) if url else None
        feed_loaded, fetched_at, feed_status = self._load_feed(allow_network)
        if not feed_loaded:
            if feed_status == "unavailable":
                return self.unavailable()
            return self.not_configured("No cached OpenPhish feed is available and online feed access is disabled.")
        try:
            exact_url_match = bool(
                normalized_url
                and database.openphish_url_exists(normalized_url, path=self.db_path)
            )
            host_entries = database.openphish_urls_for_host(
                normalized_host,
                path=self.db_path,
            ) if normalized_host else []
        except sqlite3.Error:
            logging.getLogger("extensionguard").warning("OpenPhish index lookup failed.")
            return self.unavailable()

        match_type = None
        root_host_match = False
        if exact_url_match:
            match_type = "exact_url"
            match_detail = "Exact URL match: the local OpenPhish feed contains this sanitized URL."
        else:
            root_host_match = bool(url) and any(
                urlsplit(feed_url).path in {"", "/"} for feed_url in host_entries
            )
            dedicated_host_match = (
                is_registrable_domain(normalized_host)
                and bool(host_entries)
            )
            if root_host_match or dedicated_host_match:
                match_type = "dedicated_host"
                match_detail = (
                    "Dedicated host match: the feed contains this exact host at its root path."
                    if root_host_match
                    else "Dedicated host match: this registrable domain appears in the feed."
                )
            else:
                match_detail = (
                    "No exact URL or permitted dedicated-host match was found; absence does not prove safety."
                )
        status = "listed" if match_type else "not_listed"
        return _result(
            self.name,
            status,
            match_detail,
            category="phishing" if match_type else None,
            reference=self.reference, data_sent=self.data_sent,
            last_checked=fetched_at,
            match_type=match_type,
            host_root_match=root_host_match if match_type == "dedicated_host" else False,
        )


class PhishTankProvider(_Provider):
    name = "PhishTank"
    key_env = "PHISHTANK_API_KEY"
    reference = "https://phishtank.org/"
    data_sent = "Sanitized URL and API key."

    def lookup(self, hostname, url):
        api_key = self.get_api_key()
        if not api_key:
            return self.not_configured()
        if not url:
            return self.not_configured("PhishTank checks require a full URL; no query was sent.")
        data = urlencode({
            "url": url,
            "format": "json",
            "app_key": api_key,
        }).encode("utf-8")
        try:
            response = _request_json(
                "https://checkurl.phishtank.com/checkurl/",
                data=data,
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "User-Agent": "ExtensionGuard local URL review/1.0",
                },
            )
        except (HTTPError, URLError, TimeoutError, OSError, ValueError, UnicodeError):
            return self.unavailable()
        results = response.get("results", {}) if isinstance(response, dict) else {}
        if not isinstance(results, dict):
            return self.unavailable()
        if results.get("in_database") is True:
            return _result(
                self.name, "listed",
                "Exact URL match: PhishTank returned a known-phishing record; records can be incomplete or outdated.",
                category="phishing", reference=self.reference, data_sent=self.data_sent,
                match_type="exact_url",
            )
        return _result(
            self.name, "not_listed",
            "No known-phishing record was returned; absence from this feed does not prove safety.",
            reference=self.reference, data_sent=self.data_sent,
        )


class VirusTotalProvider(_Provider):
    name = "VirusTotal"
    key_env = "VIRUSTOTAL_API_KEY"
    reference = "https://docs.virustotal.com/reference/domain-info"
    cache_scope = "host"
    data_sent = "Hostname only; VirusTotal may add queried indicators to its dataset."

    def __init__(self, api_key=None, request_json=None):
        super().__init__(api_key)
        self.request_json = request_json

    def lookup(self, hostname, url):
        api_key = self.get_api_key()
        if not api_key:
            return self.not_configured()
        if not is_registrable_domain(hostname):
            return _result(
                self.name,
                "not_listed",
                "Host-only lookup skipped because this is not a dedicated registrable domain.",
                reference=self.reference,
                data_sent="No query sent.",
            )
        endpoint = f"https://www.virustotal.com/api/v3/domains/{quote(hostname, safe='.-:')}"
        try:
            response = (self.request_json or _request_json)(
                endpoint, headers={"x-apikey": api_key}
            )
        except HTTPError as exc:
            if exc.code == 404:
                return _result(
                    self.name, "not_listed",
                    "VirusTotal has no domain report; absence of a report does not prove safety.",
                    reference=self.reference, data_sent=self.data_sent,
                    malicious=0, suspicious=0, harmless=0, undetected=0,
                    not_found=True,
                )
            return self.unavailable()
        except (URLError, TimeoutError, OSError, ValueError, UnicodeError):
            return self.unavailable()
        data = response.get("data") if isinstance(response, dict) else None
        attributes = data.get("attributes") if isinstance(data, dict) else None
        stats = attributes.get("last_analysis_stats") if isinstance(attributes, dict) else None
        if not isinstance(stats, dict):
            return self.unavailable()

        def count(name):
            value = stats.get(name, 0)
            return value if isinstance(value, int) and value >= 0 else 0

        malicious = count("malicious")
        suspicious = count("suspicious")
        status = "listed" if malicious or suspicious else "not_listed"
        detail = (
            f"Dedicated host match: VirusTotal reports {malicious} malicious and {suspicious} suspicious vendor result(s); "
            "reports can be incomplete or outdated."
            if status == "listed"
            else "VirusTotal returned no malicious or suspicious reports; absence does not prove safety."
        )
        return _result(
            self.name, status, detail,
            category="malicious" if malicious else "suspicious" if suspicious else None,
            reference=self.reference, data_sent=self.data_sent,
            malicious=malicious, suspicious=suspicious,
            harmless=count("harmless"), undetected=count("undetected"),
            last_analysis_date=attributes.get("last_analysis_date"),
            match_type="dedicated_host" if status == "listed" else None,
        )


def default_providers(api_keys=None, db_path=None, virus_total_request_json=None):
    keys = api_keys or {}
    return [
        GoogleSafeBrowsingProvider(keys.get("Google Safe Browsing")),
        URLhausProvider(keys.get("URLhaus")),
        OpenPhishProvider(db_path=db_path),
        PhishTankProvider(keys.get("PhishTank")),
        VirusTotalProvider(keys.get("VirusTotal"), request_json=virus_total_request_json),
    ]


class ThreatFeedRegistry:
    def __init__(self, providers=None, db_path=None):
        self.db_path = db_path
        self.providers = providers if providers is not None else default_providers(db_path=db_path)

    def _cached_lookup(self, provider, hostname, url):
        key = provider.query_key(hostname, url)
        try:
            cached = database.get_feed_cache(provider.name, key, path=self.db_path)
        except sqlite3.Error:
            logging.getLogger("extensionguard").warning("Threat-feed cache read failed.")
            return None
        if not cached:
            return None
        fetched_at = _parse_utc(cached["fetched_at"])
        if not fetched_at or (_utc_now() - fetched_at).total_seconds() >= cached["ttl_seconds"]:
            return None
        try:
            result = json.loads(cached["detail"])
        except (TypeError, ValueError):
            return None
        if not isinstance(result, dict):
            return None
        if (
            provider.name == "OpenPhish Community Feed"
            and result.get("status") == "listed"
            and not result.get("match_type")
        ):
            return None
        if result.get("status") == "listed" and not result.get("match_type"):
            _set_match_type(
                result,
                "dedicated_host"
                if provider.cache_scope == "host"
                or (provider.name == "URLhaus" and not url)
                else "exact_url",
            )
        result["provider"] = provider.name
        result["last_checked"] = cached["fetched_at"]
        result["cached"] = True
        return result

    def _lookup_one(self, provider, hostname, url, allow_external):
        hostname_only_provider = (
            provider.cache_scope == "host"
            or (provider.name == "URLhaus" and not url)
        )
        if hostname_only_provider and not is_registrable_domain(hostname):
            return _result(
                provider.name,
                "not_listed",
                "Host-only lookup skipped because this is shared or is not a dedicated registrable domain.",
                reference=provider.reference,
                data_sent="No query sent.",
            )
        cached = self._cached_lookup(provider, hostname, url)
        if cached is not None:
            if (
                cached.get("status") == "listed"
                and is_shared_host(hostname)
                and not accepted_feed_match(hostname, cached)
            ):
                cached = None
            else:
                return cached
        if isinstance(provider, OpenPhishProvider):
            try:
                result = provider.lookup(
                    hostname, url,
                    allow_network=allow_external and provider.configured(),
                )
            except (HTTPError, URLError, TimeoutError, OSError, ValueError, UnicodeError, sqlite3.Error):
                result = provider.unavailable()
            result = _complete_result(provider, result)
            if result.get("status") in {"listed", "not_listed", "unavailable"}:
                ttl = (
                    UNAVAILABLE_CACHE_TTL_SECONDS
                    if result["status"] == "unavailable"
                    else LOOKUP_CACHE_TTL_SECONDS
                )
                fetched_at = result.get("last_checked") or _utc_iso()
                result["last_checked"] = fetched_at
                try:
                    database.set_feed_cache(
                        provider.name,
                        provider.query_key(hostname, url),
                        result["status"],
                        json.dumps(result, ensure_ascii=True, separators=(",", ":")),
                        fetched_at,
                        ttl,
                        path=self.db_path,
                    )
                except sqlite3.Error:
                    logging.getLogger("extensionguard").warning("Threat-feed cache write failed.")
            return result
        if not allow_external:
            return provider.not_configured("External lookups are disabled and no current cached result is available.")
        if not provider.configured():
            return provider.not_configured()
        try:
            result = provider.lookup(hostname, url)
        except (HTTPError, URLError, TimeoutError, OSError, ValueError, UnicodeError, sqlite3.Error):
            result = provider.unavailable()
        result = _complete_result(provider, result)
        if result.get("status") in {"listed", "not_listed", "unavailable"}:
            ttl = (
                UNAVAILABLE_CACHE_TTL_SECONDS
                if result["status"] == "unavailable"
                else LOOKUP_CACHE_TTL_SECONDS
            )
            fetched_at = result.get("last_checked") or _utc_iso()
            result["last_checked"] = fetched_at
            try:
                database.set_feed_cache(
                    provider.name,
                    provider.query_key(hostname, url),
                    result["status"],
                    json.dumps(result, ensure_ascii=True, separators=(",", ":")),
                    fetched_at,
                    ttl,
                    path=self.db_path,
                )
            except sqlite3.Error:
                logging.getLogger("extensionguard").warning("Threat-feed cache write failed.")
        return result

    def lookup_many(self, targets, allow_external=True, budget_seconds=TOTAL_LOOKUP_BUDGET_SECONDS):
        """Check an ordered set of {hostname, url} targets within one total time budget."""
        _ensure_database(self.db_path)
        normalized = []
        for target in targets:
            if isinstance(target, str):
                safe_url = sanitize_url(target)
                parsed = urlsplit(safe_url) if safe_url else None
                host = normalize_hostname(parsed.hostname) if parsed else normalize_hostname(target)
            elif isinstance(target, dict):
                host = normalize_hostname(target.get("hostname", ""))
                safe_url = sanitize_url(target.get("url")) if target.get("url") else None
                if not host and safe_url:
                    host = normalize_hostname(urlsplit(safe_url).hostname)
            else:
                host, safe_url = "", None
            normalized.append((host, safe_url))

        outputs = [[provider.not_configured("No valid hostname or URL was provided.") for provider in self.providers]
                   for _ in normalized]
        tasks = {}
        executor = concurrent.futures.ThreadPoolExecutor(max_workers=min(16, max(1, len(normalized) * len(self.providers))))
        try:
            for target_index, (hostname, url) in enumerate(normalized):
                if not hostname:
                    continue
                for provider_index, provider in enumerate(self.providers):
                    future = executor.submit(
                        self._lookup_one, provider, hostname, url, allow_external
                    )
                    tasks[future] = (target_index, provider_index)
            done, pending = concurrent.futures.wait(
                tasks, timeout=max(0.01, float(budget_seconds))
            )
            for future in done:
                target_index, provider_index = tasks[future]
                try:
                    outputs[target_index][provider_index] = future.result()
                except (HTTPError, URLError, TimeoutError, OSError, ValueError, UnicodeError, sqlite3.Error):
                    outputs[target_index][provider_index] = self.providers[provider_index].unavailable()
            for future in pending:
                target_index, provider_index = tasks[future]
                outputs[target_index][provider_index] = self.providers[provider_index].unavailable()
                future.cancel()
        finally:
            executor.shutdown(wait=False, cancel_futures=True)

        return outputs

    def lookup_hash_from_cache(self, sha256):
        """Return cached provider results for a content hash without network access."""
        value = str(sha256 or "").lower()
        if len(value) != 64 or any(ch not in "0123456789abcdef" for ch in value):
            return []
        _ensure_database(self.db_path)
        try:
            rows = database.get_feed_cache_by_key(
                cache_key("sha256:" + value), path=self.db_path
            )
        except sqlite3.Error:
            logging.getLogger("extensionguard").warning("Threat-feed hash cache read failed.")
            return []
        results = []
        for row in rows:
            fetched_at = _parse_utc(row["fetched_at"])
            if not fetched_at or (_utc_now() - fetched_at).total_seconds() >= row["ttl_seconds"]:
                continue
            try:
                value = json.loads(row["detail"])
            except (TypeError, ValueError):
                continue
            if isinstance(value, dict):
                value["provider"] = row["provider"]
                value["last_checked"] = row["fetched_at"]
                value["cached"] = True
                results.append(value)
        return results


def clear_cache(path=None):
    return database.clear_cache(path=path)
