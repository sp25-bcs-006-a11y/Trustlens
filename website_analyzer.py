"""URL-pattern and limited live public-data checks for website risk review."""

import datetime
import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, quote, urljoin, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from threat_feeds import (
    ThreatFeedRegistry,
    VirusTotalProvider,
    default_providers,
    sanitize_url,
)
from risk_engine import threat_feed_contribution

class WebsiteUrlError(ValueError):
    """Raised when the supplied website URL cannot be analyzed."""


SHORTENER_DOMAINS = {
    "bit.ly",
    "buff.ly",
    "cutt.ly",
    "is.gd",
    "ow.ly",
    "rebrand.ly",
    "rb.gy",
    "shorturl.at",
    "t.co",
    "tiny.cc",
    "tinyurl.com",
}
BRAND_DOMAINS = (
    ("adobe", "adobe.com"),
    ("amazon", "amazon.com"),
    ("apple", "apple.com"),
    ("binance", "binance.com"),
    ("coinbase", "coinbase.com"),
    ("dropbox", "dropbox.com"),
    ("facebook", "facebook.com"),
    ("google", "google.com"),
    ("instagram", "instagram.com"),
    ("microsoft", "microsoft.com"),
    ("netflix", "netflix.com"),
    ("paypal", "paypal.com"),
    ("whatsapp", "whatsapp.com"),
    ("yahoo", "yahoo.com"),
)
SENSITIVE_URL_TERMS = {
    "account",
    "billing",
    "confirm",
    "credential",
    "login",
    "password",
    "payment",
    "signin",
    "verify",
    "wallet",
}
RISKY_TLDS = {
    "top", "xyz", "tk", "ml", "ga", "cf", "gq", "click", "link", "zip", "mov", "country", "stream",
    "download", "loan", "win", "bid", "work", "rest", "monster", "icu", "cyou", "buzz", "sbs", "cfd",
}
SCAM_WORDS = {
    "free", "gift", "prize", "winner", "claim", "bonus", "giveaway", "lucky", "reward", "airdrop",
    "refund", "lottery", "cashback", "survey", "unlock", "urgent", "suspended", "locked", "recover",
}
DANGEROUS_EXTENSIONS = (
    ".exe", ".scr", ".msi", ".bat", ".cmd", ".apk", ".jar", ".js", ".vbs", ".ps1", ".iso", ".lnk", ".hta",
)
REDIRECT_QUERY_KEYS = {"continue", "destination", "next", "redirect", "return", "returnto", "url"}
HOST_CREDENTIAL_TERMS = {
    "account",
    "auth",
    "billing",
    "confirm",
    "login",
    "secure",
    "signin",
    "support",
    "verify",
    "wallet",
}
DNS_JSON_ENDPOINT = "https://cloudflare-dns.com/dns-query"
RDAP_BOOTSTRAP_ENDPOINT = "https://data.iana.org/rdap/dns.json"
LOOKUP_TIMEOUT_SECONDS = 4
REDIRECT_TIMEOUT_SECONDS = 4
REDIRECT_BODY_LIMIT = 64
MAX_REDIRECT_HOPS = 5
MAX_LOOKUP_BYTES = 1_000_000
MAX_TLS_ADDRESSES = 2
MAX_URL_LENGTH = 4096


def _edit_distance_at_most_one(left, right):
    if left == right:
        return False
    if abs(len(left) - len(right)) > 1:
        return False

    previous_row = list(range(len(right) + 1))
    for left_index, left_character in enumerate(left, start=1):
        current_row = [left_index]
        for right_index, right_character in enumerate(right, start=1):
            substitution_cost = 0 if left_character == right_character else 1
            current_row.append(min(
                previous_row[right_index] + 1,
                current_row[right_index - 1] + 1,
                previous_row[right_index - 1] + substitution_cost,
            ))
        if min(current_row) > 1:
            return False
        previous_row = current_row
    return previous_row[-1] == 1


def _brand_impersonation(hostname):
    labels = hostname.split(".")
    host_tokens = set()
    for label in labels:
        host_tokens.update(token for token in re.split(r"[^a-z0-9]+", label) if token)

    registrable_label = labels[-2] if len(labels) >= 2 else labels[0]
    for brand, official_domain in BRAND_DOMAINS:
        is_official_domain = hostname == official_domain or hostname.endswith(f".{official_domain}")
        if is_official_domain:
            continue
        registrable_tokens = re.split(r"[^a-z0-9]+", registrable_label)
        if brand in host_tokens or any(
            _edit_distance_at_most_one(token, brand)
            for token in registrable_tokens
            if token
        ):
            return brand, official_domain
    return None


def analyze_website_url(value):
    """Assess visible URL characteristics without connecting to the website."""
    if not isinstance(value, str) or not value.strip():
        raise WebsiteUrlError("Enter a website URL or domain name.")

    url = value.strip()
    if len(url) > MAX_URL_LENGTH:
        raise WebsiteUrlError("The URL is too long to analyze (maximum 4096 characters).")
    if any(character.isspace() or ord(character) < 32 for character in url):
        raise WebsiteUrlError("The URL cannot contain spaces or control characters.")
    if "://" not in url:
        has_scheme = re.match(r"^[a-z][a-z0-9+.-]*:", url, re.IGNORECASE)
        has_host_port = re.match(r"^[^/?#]+:\d+(?:[/?#]|$)", url)
        if has_scheme and not has_host_port:
            raise WebsiteUrlError("Use a website URL beginning with http:// or https://.")
        url = f"https://{url}"

    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise WebsiteUrlError("Enter a valid website URL.") from exc

    if parsed.scheme.lower() not in {"http", "https"}:
        raise WebsiteUrlError("Use a website URL beginning with http:// or https://.")
    if not hostname:
        raise WebsiteUrlError("Enter a valid website URL.")

    hostname = hostname.rstrip(".").lower()
    if not hostname:
        raise WebsiteUrlError("Enter a valid website host name.")

    try:
        ascii_hostname = hostname.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise WebsiteUrlError("The website host name is not valid.") from exc

    try:
        ipaddress.ip_address(hostname)
        is_ip_address = True
    except ValueError:
        is_ip_address = False

    if not is_ip_address:
        labels = ascii_hostname.split(".")
        if len(ascii_hostname) > 253 or any(
            not label
            or len(label) > 63
            or re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label) is None
            for label in labels
        ):
            raise WebsiteUrlError("The website host name is not valid.")
        hostname = ascii_hostname

    display_host = f"[{hostname}]" if ":" in hostname else hostname
    if port is not None:
        display_host = f"{display_host}:{port}"
    display_url = urlunsplit((parsed.scheme.lower(), display_host, parsed.path, "", ""))

    findings = []

    def add_finding(title, description, points):
        if points >= 25:
            severity = "High"
        elif points >= 10:
            severity = "Medium"
        else:
            severity = "Low"
        findings.append({
            "title": title,
            "description": description,
            "points": points,
            "severity": severity,
        })

    if parsed.scheme.lower() == "http":
        add_finding(
            "Unencrypted connection",
            "The URL uses HTTP, so traffic to the site may not be protected in transit.",
            35,
        )

    if parsed.username is not None or parsed.password is not None:
        add_finding(
            "Credentials in the URL",
            "The URL contains user information before the host, a pattern that can obscure the destination.",
            35,
        )

    if is_ip_address:
        add_finding(
            "IP address used as the host",
            "The URL points to a numeric address instead of a named domain. Verify the destination carefully.",
            20,
        )

    if "xn--" in ascii_hostname:
        add_finding(
            "Internationalized domain encoding",
            "The host contains a Punycode label, which can make visually similar domain names harder to distinguish.",
            20,
        )

    if any(
        ascii_hostname == domain or ascii_hostname.endswith(f".{domain}")
        for domain in SHORTENER_DOMAINS
    ):
        add_finding(
            "Known URL shortener",
            "The shortened URL hides its final destination. Confirm the destination before opening it.",
            2,
        )

    if port is not None and port not in {80, 443}:
        add_finding(
            "Non-standard port",
            f"The URL uses port {port}, which is less common for public websites.",
            10,
        )

    labels = ascii_hostname.split(".")
    if len(labels) > 4:
        add_finding(
            "Unusually long host name",
            "The host has many subdomain levels. Check that the registered domain is the one you expect.",
            5,
        )

    brand_match = None
    if not is_ip_address:
        from lookalike_checker import best_domain_match  # local import: avoids a circular import
        match = best_domain_match(ascii_hostname)
        if match:
            brand_match = (match["site"], match["official_domain"])
            add_finding(
                f"Looks like {match['site']}",
                match["explanation"] + f" The real site is {match['official_domain']}. This is a warning to verify the address, not proof of fraud.",
                match["points"],
            )

    host_words = {
        token
        for label in ascii_hostname.split(".")
        for token in re.split(r"[^a-z0-9]+", label)
        if token
    }
    host_credential_terms = sorted(HOST_CREDENTIAL_TERMS.intersection(host_words))
    labels = ascii_hostname.split(".")
    registrable_label = labels[-2] if len(labels) >= 2 else labels[0]
    registrable_terms = set(re.split(r"[^a-z0-9]+", registrable_label))
    if host_credential_terms and (
        brand_match
        or len(host_credential_terms) >= 2
        or bool(HOST_CREDENTIAL_TERMS.intersection(registrable_terms))
    ):
        add_finding(
            "Credential-themed host name",
            f"The host itself uses sign-in or account wording ({', '.join(host_credential_terms)}). Confirm the registered domain before entering credentials.",
            12,
        )

    path_and_query_names = re.split(r"[^a-z0-9]+", f"{parsed.path} {parsed.query}".lower())
    matched_sensitive_terms = sorted(SENSITIVE_URL_TERMS.intersection(path_and_query_names))
    if matched_sensitive_terms:
        add_finding(
            "Login or payment-themed URL",
            f"The address includes sensitive-action wording ({', '.join(matched_sensitive_terms)}). Phishing links often imitate sign-in or payment flows; legitimate sites may use these words too.",
            8,
        )

    tld = ascii_hostname.rsplit(".", 1)[-1] if not is_ip_address else ""
    scam_terms = sorted(SCAM_WORDS.intersection(host_words))
    if tld in RISKY_TLDS:
        add_finding(
            "Ending often abused for scams",
            f"The .{tld} ending is cheap or free and is overrepresented in phishing and malware reports. Many legitimate sites exist on it too.",
            12 if (scam_terms or host_credential_terms) else 8,
        )
    if scam_terms:
        add_finding(
            "Scam-style wording in the host name",
            f"The host name contains bait or pressure words ({', '.join(scam_terms)}).",
            15,
        )
    if not is_ip_address:
        main_label = labels[-2] if len(labels) >= 2 else labels[0]
        if main_label.startswith("xn--"):
            main_label = ""  # punycode: its hyphen and digits come from the encoding, not the name
        if main_label.count("-") >= 3:
            add_finding("Many hyphens in the domain", "Domains packed with hyphens are a common way to stuff in brand or bait words.", 8)
        if sum(ch.isdigit() for ch in main_label) >= 4 and len(main_label) >= 8:
            add_finding("Number-heavy domain", "Long runs of digits are typical of throw-away or machine-generated domains.", 8)
        letters = [ch for ch in main_label if ch.isalpha()]
        if main_label and len(main_label) >= 14 and "-" not in main_label and letters:
            vowels = sum(ch in "aeiou" for ch in letters)
            if vowels / len(letters) < 0.2:
                add_finding("Random-looking domain name", "The name has very few vowels and looks machine-generated.", 10)
    if len(url) > 120:
        add_finding("Very long URL", "Long URLs can bury the real destination or carry tracking and payload data.", 5)
    if len(re.findall(r"%[0-9a-fA-F]{2}", parsed.path + parsed.query)) >= 6:
        add_finding("Heavily encoded URL", "Many %-encoded characters can hide what the address really contains.", 6)
    path_lower = parsed.path.lower()
    if path_lower.endswith(DANGEROUS_EXTENSIONS):
        add_finding("Direct download of a risky file type", f"The link points straight to a {path_lower.rsplit('.', 1)[-1]} file, which can run code if opened.", 45)
    if not brand_match and not is_ip_address:
        from lookalike_checker import load_protected_sites
        path_words = set(re.split(r"[^a-z0-9]+", path_lower))
        for site in load_protected_sites():
            name = site["domains"][0].split(".")[0]
            official = any(ascii_hostname == d or ascii_hostname.endswith("." + d) for d in site["domains"])
            if len(name) >= 5 and name in path_words and not official:
                add_finding("Brand name in the page path", f'The path mentions "{name}" but the site is not {site["domains"][0]}. Attackers often copy a brand into the path.', 24 if matched_sensitive_terms else 14)
                break

    try:
        query_parameters = parse_qsl(parsed.query, keep_blank_values=False, max_num_fields=100)
    except ValueError as exc:
        raise WebsiteUrlError("The URL contains too many query parameters to review.") from exc

    has_external_redirect = False
    for key, value in query_parameters:
        if key.lower() not in REDIRECT_QUERY_KEYS:
            continue
        try:
            destination = urlsplit(value)
        except ValueError:
            continue
        if destination.scheme in {"http", "https"} and destination.hostname:
            try:
                destination_host = destination.hostname.encode("idna").decode("ascii").lower()
            except UnicodeError:
                continue
            if destination_host != ascii_hostname:
                has_external_redirect = True
                break

    if has_external_redirect:
        add_finding(
            "External redirect parameter",
            "A redirect-style URL parameter points to a different host. Check the final destination before following the link.",
            12,
        )

    if brand_match and matched_sensitive_terms:
        brand, official_domain = brand_match
        add_finding(
            "High-risk brand and sign-in combination",
            f"This non-{official_domain} host resembles {brand.title()} and the URL asks the visitor to sign in, verify, or manage an account. Do not enter credentials unless you independently confirm the official domain.",
            30,
        )

    score = min(sum(finding["points"] for finding in findings), 100)
    if score <= 30:
        risk_level = "Low"
    elif score <= 60:
        risk_level = "Medium"
    else:
        risk_level = "High"

    recommendations = [
        "Check the exact domain name and make sure it matches the organization you intended to visit.",
        "Do not enter passwords or payment details unless you trust the destination.",
    ]
    if parsed.scheme.lower() == "http":
        recommendations.insert(0, "Prefer the site's HTTPS address and avoid entering sensitive information over HTTP.")
    if any(finding["title"] == "Known URL shortener" for finding in findings):
        recommendations.insert(0, "Preview or verify the short link's destination using a trusted method before opening it.")

    return {
        "url": display_url,
        "hostname": hostname,
        "score": score,
        "risk_level": risk_level,
        "findings": findings,
        "recommendations": recommendations,
    }


class _SafeRedirectHandler(HTTPRedirectHandler):
    def __init__(self, allowed_hosts):
        super().__init__()
        self.allowed_hosts = {host.lower() for host in allowed_hosts}

    def redirect_request(self, request, response, code, message, headers, new_url):
        target = urlsplit(urljoin(request.full_url, new_url))
        if (
            target.scheme != "https"
            or not target.hostname
            or target.hostname.lower() not in self.allowed_hosts
        ):
            raise URLError("Lookup service redirected outside the approved HTTPS hosts.")
        return super().redirect_request(request, response, code, message, headers, new_url)


def _read_json(url, allowed_hosts, timeout=LOOKUP_TIMEOUT_SECONDS, headers=None):
    parsed = urlsplit(url)
    allowed_hosts = {host.lower() for host in allowed_hosts}
    if parsed.scheme != "https" or not parsed.hostname or parsed.hostname.lower() not in allowed_hosts:
        raise URLError("Lookup URL is not an approved HTTPS endpoint.")
    opener = build_opener(_SafeRedirectHandler(allowed_hosts))
    request_headers = {"Accept": "application/json", "User-Agent": "ExtensionGuard/1.0"}
    request_headers.update(headers or {})
    request = Request(url, headers=request_headers)
    with opener.open(request, timeout=timeout) as response:
        payload = response.read(MAX_LOOKUP_BYTES + 1)
    if len(payload) > MAX_LOOKUP_BYTES:
        raise ValueError("Lookup response exceeded the size limit.")
    data = json.loads(payload.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Lookup response was not a JSON object.")
    return data


def _resolve_public_addresses(hostname, timeout=LOOKUP_TIMEOUT_SECONDS):
    addresses = set()
    has_non_public_address = False
    deadline = time.monotonic() + timeout
    for record_type in ("A", "AAAA"):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return [], has_non_public_address
        url = f"{DNS_JSON_ENDPOINT}?name={quote(hostname)}&type={record_type}"
        try:
            response = _read_json(
                url,
                {"cloudflare-dns.com"},
                timeout=remaining,
                headers={"Accept": "application/dns-json"},
            )
        except (HTTPError, URLError, TimeoutError, OSError, ValueError, UnicodeError):
            continue
        answers = response.get("Answer", [])
        if not isinstance(answers, list):
            continue
        for answer in answers:
            if not isinstance(answer, dict):
                continue
            if answer.get("type") not in (1, 28):
                continue
            try:
                address = ipaddress.ip_address(answer.get("data", ""))
            except (TypeError, ValueError):
                continue
            if address.is_global:
                addresses.add(str(address))
            else:
                has_non_public_address = True
    return sorted(addresses), has_non_public_address


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, hostname, address, port, timeout):
        super().__init__(hostname, port=port, timeout=timeout)
        self._address = address

    def connect(self):
        self.sock = socket.create_connection(
            (self._address, self.port),
            timeout=self.timeout,
            source_address=self.source_address,
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, hostname, address, port, timeout):
        super().__init__(
            hostname, port=port, timeout=timeout, context=ssl.create_default_context()
        )
        self._address = address

    def connect(self):
        raw_socket = socket.create_connection(
            (self._address, self.port),
            timeout=self.timeout,
            source_address=self.source_address,
        )
        try:
            self.sock = self._context.wrap_socket(raw_socket, server_hostname=self.host)
        except Exception:
            raw_socket.close()
            raise


def _redirect_display_url(value):
    return analyze_website_url(value)["url"]


def _canonical_redirect_url(value):
    parsed = urlsplit(value)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise WebsiteUrlError("Redirect target is not an HTTP or HTTPS website.")
    validated = analyze_website_url(value)
    port = parsed.port
    expected_port = 443 if parsed.scheme.lower() == "https" else 80
    if port not in (None, expected_port):
        raise WebsiteUrlError("Redirect target uses a non-standard port.")
    hostname = validated["hostname"]
    display_host = f"[{hostname}]" if ":" in hostname else hostname
    netloc = display_host if port is None else f"{display_host}:{port}"
    return urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", parsed.query, ""))


def _request_redirect_hop(value, address, timeout):
    parsed = urlsplit(value)
    hostname = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    request_target = urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
    connection_type = _PinnedHTTPSConnection if parsed.scheme == "https" else _PinnedHTTPConnection
    deadline = time.monotonic() + timeout

    def send(method, headers):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Redirect hop exceeded its time budget.")
        connection = connection_type(hostname, address, port, remaining)
        try:
            connection.request(method, request_target, headers=headers)
            response = connection.getresponse()
            status = response.status
            location = response.getheader("Location")
            if method == "GET":
                response.read(REDIRECT_BODY_LIMIT)
            return status, location
        finally:
            connection.close()

    status, location = send(
        "HEAD",
        {"User-Agent": "ExtensionGuard/1.0", "Accept": "*/*"},
    )
    if status in {405, 501}:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Redirect hop exceeded its time budget.")
        status, location = send(
            "GET",
            {
                "User-Agent": "ExtensionGuard/1.0",
                "Accept": "*/*",
                "Range": f"bytes=0-{REDIRECT_BODY_LIMIT - 1}",
            },
        )
    return status, location


def _redirect_host_addresses(hostname, timeout=LOOKUP_TIMEOUT_SECONDS):
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        return _resolve_public_addresses(hostname, timeout=timeout)
    if address.is_global:
        return [str(address)], False
    return [], True


def _redirect_loop_key(value):
    parsed = urlsplit(value)
    hostname = (parsed.hostname or "").lower()
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    return (
        parsed.scheme.lower(),
        hostname,
        port,
        parsed.path or "/",
        parsed.query,
    )


def _is_known_shortener(hostname):
    normalized = hostname.rstrip(".").lower()
    return any(
        normalized == domain or normalized.endswith(f".{domain}")
        for domain in SHORTENER_DOMAINS
    )


def follow_redirects(url, max_hops=MAX_REDIRECT_HOPS):
    """Follow a known shortener's redirects using public-IP-pinned requests only."""
    initial = _canonical_redirect_url(url)
    initial_host = (urlsplit(initial).hostname or "").lower()
    if not _is_known_shortener(initial_host):
        return {"status": "unreachable", "chain": []}

    max_hops = max(0, min(int(max_hops), MAX_REDIRECT_HOPS))
    current = initial
    chain = [_redirect_display_url(current)]
    seen = {_redirect_loop_key(current)}
    redirects = 0

    while True:
        hostname = urlsplit(current).hostname
        hop_deadline = time.monotonic() + REDIRECT_TIMEOUT_SECONDS
        addresses, has_non_public_address = _redirect_host_addresses(
            hostname, timeout=max(0, hop_deadline - time.monotonic())
        )
        if has_non_public_address:
            return {
                "status": "blocked_non_public",
                "chain": chain,
                "final_url": current,
            }
        if not addresses:
            return {"status": "unreachable", "chain": chain, "final_url": current}

        response = None
        for address in addresses[:MAX_TLS_ADDRESSES]:
            remaining = hop_deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                response = _request_redirect_hop(current, address, remaining)
                break
            except (OSError, ssl.SSLError, http.client.HTTPException, TimeoutError, ValueError):
                continue
        if response is None:
            return {"status": "unreachable", "chain": chain, "final_url": current}

        status_code, location = response
        if status_code not in {301, 302, 303, 307, 308} or not location:
            return {"status": "complete", "chain": chain, "final_url": current}
        if redirects >= max_hops:
            return {"status": "too_many_hops", "chain": chain, "final_url": current}

        try:
            target = _canonical_redirect_url(urljoin(current, location))
        except (WebsiteUrlError, ValueError):
            return {"status": "unreachable", "chain": chain, "final_url": current}
        target_key = _redirect_loop_key(target)
        if target_key in seen:
            return {"status": "loop", "chain": chain, "final_url": current}

        seen.add(target_key)
        current = target
        redirects += 1
        chain.append(_redirect_display_url(current))


def _check_tls(hostname, addresses):
    context = ssl.create_default_context()
    verification_failed = False
    trust_store_unavailable = False
    for address in addresses[:MAX_TLS_ADDRESSES]:
        try:
            with socket.create_connection((address, 443), timeout=LOOKUP_TIMEOUT_SECONDS) as raw_socket:
                with context.wrap_socket(raw_socket, server_hostname=hostname) as tls_socket:
                    certificate = tls_socket.getpeercert()
                    tls_version = tls_socket.version()
            expires_at = ssl.cert_time_to_seconds(certificate["notAfter"])
            expires = datetime.datetime.fromtimestamp(expires_at, datetime.timezone.utc)
            def _rdn(name):
                return {k: v for rdn in (certificate.get(name) or ()) for k, v in rdn}
            issuer, subject = _rdn("issuer"), _rdn("subject")
            try:
                issued = datetime.datetime.fromtimestamp(
                    ssl.cert_time_to_seconds(certificate["notBefore"]), datetime.timezone.utc)
                cert_age = max(0, (datetime.datetime.now(datetime.timezone.utc) - issued).days)
            except (KeyError, ValueError):
                cert_age = None
            return {
                "status": "valid",
                "version": tls_version,
                "expires_at": expires.isoformat(),
                "issuer": issuer.get("organizationName") or issuer.get("commonName"),
                "subject_org": subject.get("organizationName"),
                "cert_age_days": cert_age,
                "san_count": len(certificate.get("subjectAltName") or ()),
            }
        except ssl.SSLCertVerificationError as exc:
            if exc.verify_code in {20, 21}:
                trust_store_unavailable = True
            else:
                verification_failed = True
        except (OSError, ssl.SSLError, KeyError, ValueError):
            continue
    if verification_failed:
        return {"status": "invalid", "detail": "The certificate could not be verified for this host."}
    if trust_store_unavailable:
        return {
            "status": "unavailable",
            "detail": "This runtime could not build a trusted certificate chain.",
        }
    return {"status": "unavailable", "detail": "A verified HTTPS connection could not be established."}


def _rdap_servers_for_domain(hostname):
    response = _read_json(RDAP_BOOTSTRAP_ENDPOINT, {"data.iana.org"})
    labels = hostname.split(".")
    known_hosts = set()
    selected_servers = []
    services = response.get("services", [])
    if not isinstance(services, list):
        raise ValueError("RDAP bootstrap response was incomplete.")
    for service in services:
        if not isinstance(service, list) or len(service) != 2:
            continue
        tlds, servers = service
        if not isinstance(tlds, list) or not isinstance(servers, list):
            continue
        normalized_tlds = {str(tld).lower().lstrip(".") for tld in tlds}
        for server in servers:
            if not isinstance(server, str):
                continue
            parsed = urlsplit(server)
            if parsed.scheme != "https" or not parsed.hostname:
                continue
            known_hosts.add(parsed.hostname.lower())
            if labels[-1] in normalized_tlds:
                selected_servers.append(server.rstrip("/"))
    return selected_servers, known_hosts


def _lookup_registration(hostname):
    servers, known_hosts = _rdap_servers_for_domain(hostname)
    if not servers:
        return {"status": "unavailable", "detail": "No RDAP service was listed for this domain suffix."}

    encoded_domain = quote(hostname, safe=".-")
    for server in servers:
        endpoint = f"{server}/domain/{encoded_domain}"
        try:
            response = _read_json(endpoint, known_hosts)
        except (HTTPError, URLError, TimeoutError, OSError, ValueError, UnicodeError):
            continue

        dates = {}
        events = response.get("events", [])
        if not isinstance(events, list):
            events = []
        for event in events:
            if not isinstance(event, dict):
                continue
            action = str(event.get("eventAction", "")).lower()
            date_value = event.get("eventDate")
            if action in {"registration", "expiration", "last changed"} and isinstance(date_value, str):
                dates[action] = date_value

        registered_days_ago = None
        registered = dates.get("registration")
        if registered:
            try:
                registered_at = datetime.datetime.fromisoformat(registered.replace("Z", "+00:00"))
                if registered_at.tzinfo is None:
                    registered_at = registered_at.replace(tzinfo=datetime.timezone.utc)
                registered_days_ago = max(
                    0, (datetime.datetime.now(datetime.timezone.utc) - registered_at).days
                )
            except ValueError:
                registered_days_ago = None

        registrar = None
        entities = response.get("entities", [])
        if not isinstance(entities, list):
            entities = []
        for entity in entities:
            if not isinstance(entity, dict):
                continue
            roles = entity.get("roles", [])
            if not isinstance(roles, list) or "registrar" not in roles:
                continue
            vcard = entity.get("vcardArray")
            properties = vcard[1] if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list) else []
            for item in properties:
                if isinstance(item, list) and len(item) > 3 and item[0] == "fn" and item[3]:
                    registrar = str(item[3])
                    break
            if registrar:
                break

        statuses = response.get("status", [])
        if not isinstance(statuses, list):
            statuses = []
        return {
            "status": "available",
            "registered_at": dates.get("registration"),
            "updated_at": dates.get("last changed"),
            "expires_at": dates.get("expiration"),
            "registered_days_ago": registered_days_ago,
            "registrar": registrar,
            "statuses": statuses,
        }

    return {"status": "unavailable", "detail": "Registration data could not be retrieved."}


def _lookup_virustotal_domain(hostname, api_key):
    def request_json(url, data=None, headers=None):
        return _read_json(url, {"www.virustotal.com"}, headers=headers)

    provider = VirusTotalProvider(api_key, request_json=request_json)
    result = provider.lookup(hostname, None)
    if result["status"] == "not_configured":
        return {
            "status": "not_configured",
            "detail": "Optional VirusTotal lookup is not configured.",
        }
    if result["status"] == "unavailable":
        return {"status": "unavailable", "detail": "The VirusTotal lookup could not be completed."}
    if result.get("not_found"):
        return {
            "status": "not_found",
            "detail": "VirusTotal has no domain report for this host.",
        }
    return {
        "status": "available",
        "malicious": result.get("malicious", 0),
        "suspicious": result.get("suspicious", 0),
        "harmless": result.get("harmless", 0),
        "undetected": result.get("undetected", 0),
        "last_analysis_date": result.get("last_analysis_date"),
    }


def analyze_website(
    value,
    reputation_api_key=None,
    threat_registry=None,
    allow_external=True,
    db_path=None,
):
    """Combine URL signals with bounded DNS, TLS, and RDAP checks."""
    result = analyze_website_url(value)
    hostname = result["hostname"]
    if _is_known_shortener(hostname):
        if allow_external:
            redirect_input = value.strip()
            if "://" not in redirect_input:
                redirect_input = f"https://{redirect_input}"
            redirect_result = follow_redirects(redirect_input)
        else:
            redirect_result = {
                "status": "not_configured",
                "chain": [],
                "final_url": None,
            }
        result["redirect_chain"] = redirect_result
        if allow_external and redirect_result["status"] == "complete":
            final_url = redirect_result.get("final_url")
            if final_url:
                try:
                    same_destination = (
                        _redirect_loop_key(_canonical_redirect_url(redirect_input))
                        == _redirect_loop_key(final_url)
                    )
                except (WebsiteUrlError, ValueError):
                    same_destination = True
                if not same_destination:
                    final_result = analyze_website_url(final_url)
                    for finding in final_result["findings"]:
                        result["findings"].append({
                            **finding,
                            "title": f"Final destination: {finding['title']}",
                        })
                    result["score"] = min(
                        result["score"] + final_result["score"], 100
                    )
                    result["risk_level"] = (
                        "Low" if result["score"] <= 30
                        else "Medium" if result["score"] <= 60
                        else "High"
                    )
                    result["recommendations"].extend(final_result["recommendations"])

    try:
        ipaddress.ip_address(hostname)
        is_ip_address = True
    except ValueError:
        is_ip_address = False

    if is_ip_address:
        skipped_detail = "Live domain checks require a domain name, not an IP address."
        dns_result = {"status": "skipped", "detail": skipped_detail}
        tls_result = {"status": "skipped", "detail": skipped_detail}
        registration_result = {"status": "skipped", "detail": skipped_detail}
        result["recommendations"].append("Live domain checks were skipped for IP-address URLs.")
        has_non_public_address = False
    elif not allow_external:
        skipped_detail = "External checks are disabled; no network request was made."
        dns_result = {"status": "skipped", "detail": skipped_detail}
        tls_result = {"status": "skipped", "detail": skipped_detail}
        registration_result = {"status": "skipped", "detail": skipped_detail}
        has_non_public_address = False
    else:
        addresses, has_non_public_address = _resolve_public_addresses(hostname)
        if addresses:
            dns_result = {"status": "resolved", "addresses": addresses}
        elif has_non_public_address:
            dns_result = {
                "status": "blocked",
                "detail": "The domain resolved to a non-public address; the checker did not connect to it.",
            }
        else:
            dns_result = {"status": "unavailable", "detail": "No public DNS address was confirmed."}

        if addresses:
            tls_result = _check_tls(hostname, addresses)
        else:
            tls_result = {"status": "skipped", "detail": "TLS was not checked because no public address was confirmed."}

        try:
            registration_result = _lookup_registration(hostname)
        except (HTTPError, URLError, TimeoutError, OSError, ValueError, UnicodeError):
            registration_result = {
                "status": "unavailable",
                "detail": "The public registration lookup could not be completed.",
            }

    feed_url = value.strip()
    if "://" not in feed_url:
        feed_url = f"https://{feed_url}"
    feed_hostname = hostname
    if result.get("redirect_chain", {}).get("status") == "complete":
        final_url = result["redirect_chain"].get("final_url")
        safe_final_url = sanitize_url(final_url) if final_url else None
        if safe_final_url:
            feed_url = safe_final_url
            feed_hostname = urlsplit(safe_final_url).hostname or hostname
    else:
        feed_url = sanitize_url(feed_url)

    if threat_registry is None:
        def virustotal_request(url, data=None, headers=None):
            return _read_json(
                url, {"www.virustotal.com"}, headers=headers
            )

        threat_registry = ThreatFeedRegistry(
            providers=default_providers(
                {"VirusTotal": reputation_api_key},
                db_path=db_path,
                virus_total_request_json=virustotal_request,
            ),
            db_path=db_path,
        )
    threat_feed_groups = threat_registry.lookup_many(
        [{"hostname": feed_hostname, "url": feed_url}],
        allow_external=allow_external,
    )
    threat_feeds = threat_feed_groups[0] if threat_feed_groups else []
    result["threat_feeds"] = threat_feeds
    reputation = next(
        (item for item in threat_feeds if item.get("provider") == "VirusTotal"),
        None,
    )
    if reputation and reputation.get("status") == "listed":
        reputation_result = {
            "status": "available",
            "malicious": reputation.get("malicious", 0),
            "suspicious": reputation.get("suspicious", 0),
            "harmless": reputation.get("harmless", 0),
            "undetected": reputation.get("undetected", 0),
            "last_analysis_date": reputation.get("last_analysis_date"),
        }
    elif reputation and reputation.get("status") == "not_listed":
        reputation_result = {
            "status": "not_found" if reputation.get("not_found") else "available",
            "malicious": reputation.get("malicious", 0),
            "suspicious": reputation.get("suspicious", 0),
            "harmless": reputation.get("harmless", 0),
            "undetected": reputation.get("undetected", 0),
            "last_analysis_date": reputation.get("last_analysis_date"),
            "detail": reputation.get("detail", "No reputation reports were returned."),
        }
    elif reputation:
        reputation_result = {
            "status": reputation.get("status", "unavailable"),
            "detail": reputation.get("detail", "VirusTotal lookup was unavailable."),
        }
    else:
        reputation_result = {
            "status": "not_configured",
            "detail": "Optional VirusTotal lookup is not configured.",
        }

    live_checks = {
        "dns": dns_result,
        "tls": tls_result,
        "registration": registration_result,
        "reputation": reputation_result,
    }

    score = result["score"]
    if has_non_public_address:
        result["findings"].append({
            "title": "Domain resolves to a non-public address",
            "description": "At least one DNS answer was not a public internet address. The analyzer blocked the address from live connection checks; private-address resolution can be unexpected for a public website.",
            "points": 35,
            "severity": "High",
        })
        score += 35

    if tls_result["status"] == "invalid":
        result["findings"].append({
            "title": "HTTPS certificate verification failed",
            "description": tls_result["detail"],
            "points": 35,
            "severity": "High",
        })
        score += 35
    if (
        registration_result["status"] == "available"
        and registration_result["registered_days_ago"] is not None
        and registration_result["registered_days_ago"] < 30
    ):
        result["findings"].append({
            "title": "Recently registered domain",
            "description": "Public registration data indicates this domain is less than 30 days old. Newness alone does not establish malicious intent.",
            "points": 15,
            "severity": "Medium",
        })
        score += 15
    if reputation_result["status"] == "available":
        if reputation_result["malicious"] > 0:
            result["findings"].append({
                "title": "Malicious reputation reports",
                "description": f"VirusTotal reports {reputation_result['malicious']} security vendor detection(s) for this domain. Results can be incorrect or outdated.",
                "points": 65,
                "severity": "High",
            })
            score += 65
        if reputation_result["suspicious"] > 0:
            result["findings"].append({
                "title": "Suspicious reputation reports",
                "description": f"VirusTotal reports {reputation_result['suspicious']} suspicious vendor result(s) for this domain. Review the source details; this is not proof of malicious activity.",
                "points": 20,
                "severity": "Medium",
            })
            score += 20

    listed_feeds = [
        item for item in threat_feeds
        if item.get("status") == "listed" and item.get("provider") != "VirusTotal"
    ]
    feed_points = threat_feed_contribution(threat_feeds)["feed_points"]
    if feed_points:
        providers = ", ".join(sorted({item["provider"] for item in listed_feeds}))
        result["findings"].append({
            "title": "Listed by threat intelligence feed",
            "description": (
                f"{providers} returned a match for the reviewed destination. "
                "Feed records can be incomplete or outdated and should be reviewed in context."
            ),
            "points": feed_points,
            "severity": "High",
        })
        score += feed_points
    if len({item["provider"] for item in listed_feeds}) >= 2:
        provider_count = len({item["provider"] for item in listed_feeds})
        result["findings"].append({
            "title": f"Corroborated by {provider_count} sources",
            "description": "Two or more independent threat-feed providers returned a match.",
            "points": 0,
            "severity": "High",
        })

    result["score"] = min(score, 100)
    if result["score"] <= 30:
        result["risk_level"] = "Low"
    elif result["score"] <= 60:
        result["risk_level"] = "Medium"
    else:
        result["risk_level"] = "High"

    result["live_checks"] = live_checks
    result["live_checks_available"] = any(
        check["status"] in {"resolved", "valid", "invalid", "available"}
        for check in live_checks.values()
    )
    result["recommendations"].append(
        "DNS, TLS, and registration details are supporting signals only; they cannot prove who operates a site or guarantee its safety."
    )
    return result
