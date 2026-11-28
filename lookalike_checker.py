"""Look-alike (cloned) website detection.

Layer 1 is offline: it compares the domain name with a list of protected brands
(typos, homoglyphs, combosquatting, TLD swaps, subdomain tricks).
Layer 2 is optional and uses bounded, SSRF-safe page fetching (no JavaScript is run).
Layer 3 is an optional Playwright sandbox that is OFF unless explicitly enabled.
All results are indicators, not proof.
"""

import hashlib
import http.client
import json
import os
import re
import ssl
import socket
import time
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

import website_analyzer as wa
from risk_engine import risk_level, threat_feed_contribution

DATA_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "protected_sites.json")
MAX_PAGE_BYTES = 512 * 1024
MAX_ICON_BYTES = 64 * 1024
MAX_REDIRECTS = 3
FETCH_TIMEOUT = 4

MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.pk", "net.pk", "org.pk", "gov.pk", "edu.pk",
    "com.au", "net.au", "org.au", "co.in", "net.in", "org.in", "co.jp", "com.br", "co.za",
    "com.sa", "com.tr", "com.cn", "net.cn", "org.cn", "gov.cn", "com.hk", "com.tw", "co.kr", "com.ph", "com.vn", "co.nz", "com.ar", "com.co", "com.pe", "com.ua", "co.il", "co.th", "com.lk", "com.np", "com.mx", "com.ng", "com.bd", "com.eg", "co.id", "com.my", "com.sg",
}
SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "link", "online", "site", "shop",
    "support", "icu", "buzz", "live", "club", "work", "rest", "cyou", "cfd", "sbs", "co", "cc", "ws", "su",
}
SENSITIVE_WORDS = {
    "login", "signin", "secure", "verify", "account", "support", "update", "billing", "wallet",
    "help", "service", "online", "auth", "confirm", "recovery", "password", "id", "pay", "bank",
}
# Characters commonly swapped for look-alikes (after IDNA decoding).
CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j",
    "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g", "ո": "n", "ν": "v", "ο": "o", "α": "a", "ρ": "p",
    "ι": "i", "τ": "t", "κ": "k", "υ": "u", "ℓ": "l", "ı": "i",
}


class LookalikeError(ValueError):
    """Raised for unusable input; messages are safe to show."""


_SITES_CACHE = None


def load_protected_sites():
    global _SITES_CACHE
    if _SITES_CACHE is None:
        with open(DATA_PATH, encoding="utf-8") as handle:
            data = json.load(handle)
        sites = data.get("sites", [])
        if not isinstance(sites, list) or not sites:
            raise RuntimeError("data/protected_sites.json has no sites.")
        _SITES_CACHE = sites
    return _SITES_CACHE


# --- domain helpers ----------------------------------------------------------

def split_host(hostname):
    """Return (registrable_domain, label, tld, subdomain_labels)."""
    labels = hostname.lower().rstrip(".").split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_PART_SUFFIXES:
        registrable = ".".join(labels[-3:])
        label, tld, subs = labels[-3], ".".join(labels[-2:]), labels[:-3]
    elif len(labels) >= 2:
        registrable = ".".join(labels[-2:])
        label, tld, subs = labels[-2], labels[-1], labels[:-2]
    else:
        registrable, label, tld, subs = hostname, hostname, "", []
    return registrable, label, tld, subs


def _decode_unicode(label):
    try:
        return label.encode("ascii").decode("idna") if label.startswith("xn--") else label
    except UnicodeError:
        return label


def skeleton(label):
    """Collapse look-alike characters so 'paypa1', 'rnicrosoft', 'раypal' compare equal to the brand."""
    text = _decode_unicode(label.lower())
    text = "".join(CONFUSABLES.get(ch, ch) for ch in text)
    text = text.replace("rn", "m").replace("vv", "w").replace("cl", "d")
    return text.translate(str.maketrans({"0": "o", "1": "l", "i": "l", "|": "l", "5": "s", "3": "e"}))


def edit_distance(left, right, limit=3):
    """Damerau-Levenshtein distance with an early exit above `limit`."""
    if abs(len(left) - len(right)) > limit:
        return limit + 1
    rows = [list(range(len(right) + 1))]
    for i, a in enumerate(left, 1):
        row = [i]
        for j, b in enumerate(right, 1):
            cost = 0 if a == b else 1
            value = min(rows[-1][j] + 1, row[j - 1] + 1, rows[-1][j - 1] + cost)
            if i > 1 and j > 1 and a == right[j - 2] and left[i - 2] == b:
                value = min(value, rows[-2][j - 2] + 1)
            row.append(value)
        rows.append(row)
    return rows[-1][-1]


def _is_official(host, domains):
    return any(host == d or host.endswith("." + d) for d in domains)


def compare_domain(hostname, site):
    """Return the strongest look-alike signal for one protected site, or None."""
    host = hostname.lower().rstrip(".")
    if _is_official(host, site["domains"]):
        return None
    registrable, label, tld, subs = split_host(host)
    brand_label = site["domains"][0].split(".")[0]
    label_text = _decode_unicode(label)
    signals = []

    # 1. the brand's real domain (or name) is used as a sub-domain of a different registrable domain
    for domain in site["domains"]:
        sub_text = ".".join(subs)
        if sub_text == domain or sub_text.endswith("." + domain):
            signals.append((62, "subdomain_trick",
                            f'"{domain}" appears inside the host name, but the real registered domain is {registrable}.'))
            break
    else:
        if brand_label in subs:
            signals.append((40, "subdomain_trick",
                            f'The brand name "{brand_label}" is used as a sub-domain of {registrable}.'))

    # 2. identical label on another TLD
    if label_text == brand_label and registrable not in site["domains"]:
        regional = site.get("regional_ok") and re.fullmatch(r"(?:[a-z]{2}|(?:com|co|org|net|gov)\.[a-z]{2})", tld) \
            and tld.split(".")[-1] not in SUSPICIOUS_TLDS
        if not regional:
            points = 40 if tld.split(".")[-1] in SUSPICIOUS_TLDS else 22
            signals.append((points, "tld_swap", f"Same name as {site['name']} on a different ending (.{tld})."))

    # 3. homoglyph / confusable characters
    if label_text != brand_label and skeleton(label_text) == skeleton(brand_label) and len(brand_label) >= 4:
        signals.append((45, "homoglyph",
                        f'"{label_text}" uses look-alike characters to imitate "{brand_label}".'))

    # 3b. a look-alike spelling of the brand inside a hyphenated name (paypa1-login.com)
    parts = [t for t in re.split(r"[-_]", label_text) if t]
    if len(parts) > 1 and len(brand_label) >= 4:
        for part in parts:
            if part != brand_label and skeleton(part) == skeleton(brand_label):
                signals.append((46, "homoglyph",
                                f'"{part}" inside "{label_text}" uses look-alike characters to imitate "{brand_label}".'))
                break

    # 4. typo (edit distance) - only for longer brand names to avoid false alarms
    if len(brand_label) >= 5 and label_text != brand_label:
        distance = edit_distance(label_text, brand_label, limit=2)
        if distance == 1 or (distance == 2 and len(brand_label) >= 8):
            signals.append((40 if distance == 1 else 28, "typo",
                            f'"{label_text}" is {distance} character edit(s) away from "{brand_label}".'))

    # 5. hyphen tricks and combosquatting
    tokens = [t for t in re.split(r"[-_]", label_text) if t]
    if len(tokens) > 1 and label_text.replace("-", "") == brand_label:
        signals.append((38, "hyphen_trick", f'Hyphens are inserted into "{brand_label}".'))
    keyword_hit = next((k for k in site.get("keywords", []) if len(k) >= 3 and k in tokens), None)
    if keyword_hit and len(tokens) > 1:
        sensitive = SENSITIVE_WORDS.intersection(tokens)
        signals.append((38 if sensitive else 30, "combosquat",
                        f'The domain combines "{keyword_hit}" with other words'
                        + (f' ({", ".join(sorted(sensitive))})' if sensitive else "") + "."))
    elif len(brand_label) >= 5 and brand_label in label_text and label_text != brand_label and not tokens[1:]:
        extra = label_text.replace(brand_label, "")
        if extra in SENSITIVE_WORDS or extra.rstrip("0123456789") in SENSITIVE_WORDS:
            signals.append((34, "combosquat", f'"{brand_label}" is joined with "{extra}" in one word.'))

    if not signals:
        return None
    points, kind, explanation = max(signals, key=lambda item: item[0])
    return {"site": site["name"], "official_domain": site["domains"][0], "kind": kind,
            "points": points, "explanation": explanation,
            "all_kinds": sorted({s[1] for s in signals})}


def best_domain_match(hostname, claimed_domain=None):
    sites = list(load_protected_sites())
    if claimed_domain:
        claimed = claimed_domain.strip().lower()
        sites.insert(0, {"name": claimed, "domains": [claimed], "keywords": [claimed.split(".")[0]],
                         "regional_ok": False, "favicon_sha256": ""})
    best = None
    for site in sites:
        match = compare_domain(hostname, site)
        if match and (best is None or match["points"] > best["points"]):
            match["site_record"] = site
            best = match
    return best


# --- page evidence (optional, bounded) --------------------------------------

class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = ""
        self._in_title = False
        self._skip = 0
        self.text = []
        self.forms = []
        self._form = None
        self.icon = None
        self.hosts = set()

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "title":
            self._in_title = True
        elif tag in {"script", "style"}:
            self._skip += 1
            if tag == "script" and a.get("src"):
                self.hosts.add(a["src"])
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "password": False}
            self.forms.append(self._form)
        elif tag == "input" and self._form is not None and a.get("type", "").lower() == "password":
            self._form["password"] = True
        elif tag == "link" and "icon" in a.get("rel", "").lower() and not self.icon:
            self.icon = a.get("href")
        elif tag == "link" and a.get("href"):
            self.hosts.add(a["href"])

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        elif tag in {"script", "style"} and self._skip:
            self._skip -= 1
        elif tag == "form":
            self._form = None

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        elif not self._skip:
            self.text.append(data)


def _tokens(text):
    return {t for t in re.findall(r"[a-z0-9]{3,}", (text or "").lower())}


def jaccard(left, right):
    left, right = set(left), set(right)
    return len(left & right) / len(left | right) if left and right else 0.0


def _safe_get(url, max_bytes=MAX_PAGE_BYTES, user_agent=None):
    """GET with SSRF protection: public IPs only, re-validated on every redirect hop. No cookies, no JS."""
    current = wa._canonical_redirect_url(url)
    deadline = time.monotonic() + FETCH_TIMEOUT * 2
    hops = 0
    for _ in range(MAX_REDIRECTS + 1):
        parsed = urlsplit(current)
        addresses, non_public = wa._redirect_host_addresses(parsed.hostname)
        if non_public or not addresses:
            return {"status": "blocked" if non_public else "unreachable", "final_url": current}
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return {"status": "unreachable", "final_url": current}
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        conn_type = wa._PinnedHTTPSConnection if parsed.scheme == "https" else wa._PinnedHTTPConnection
        response = body = None
        try:
            conn = conn_type(parsed.hostname, addresses[0], port, min(remaining, FETCH_TIMEOUT))
            try:
                target = parsed.path or "/"
                if parsed.query:
                    target += "?" + parsed.query
                conn.request("GET", target, headers={
                    "User-Agent": user_agent or "ExtensionGuard/1.0", "Accept": "text/html,image/*;q=0.8,*/*;q=0.5"})
                response = conn.getresponse()
                status, location = response.status, response.getheader("Location")
                ctype = (response.getheader("Content-Type") or "").lower()
                body = response.read(max_bytes + 1)
                headers = {k.lower(): v for k, v in response.getheaders()
                           if k.lower() in {"strict-transport-security", "content-security-policy", "x-frame-options",
                                            "x-content-type-options", "referrer-policy", "server", "x-powered-by"}}
            finally:
                conn.close()
        except (OSError, ssl.SSLError, http.client.HTTPException, TimeoutError, ValueError):
            return {"status": "unreachable", "final_url": current}
        if status in {301, 302, 303, 307, 308} and location:
            try:
                current = wa._canonical_redirect_url(urljoin(current, location))
            except (wa.WebsiteUrlError, ValueError):
                return {"status": "unreachable", "final_url": current}
            hops += 1
            continue
        if len(body) > max_bytes:
            return {"status": "too_large", "final_url": current}
        return {"status": "ok", "http_status": status, "content_type": ctype,
                "body": body, "final_url": current, "headers": headers, "hops": hops}
    return {"status": "too_many_redirects", "final_url": current}


def _page_profile(url, fetch=_safe_get):
    page = fetch(url)
    if page.get("status") != "ok":
        return {"status": page.get("status", "unreachable")}
    parser = _PageParser()
    try:
        parser.feed(page["body"].decode("utf-8", errors="ignore"))
    except Exception:  # malformed HTML must never crash the check
        return {"status": "unparsable"}
    base = page["final_url"]
    icon_url = urljoin(base, parser.icon) if parser.icon else urljoin(base, "/favicon.ico")
    icon_hash = None
    try:
        icon = fetch(icon_url, MAX_ICON_BYTES) if fetch is _safe_get else fetch(icon_url)
        if icon.get("status") == "ok" and icon.get("body"):
            icon_hash = hashlib.sha256(icon["body"]).hexdigest()
    except (wa.WebsiteUrlError, ValueError):
        pass
    page_host = urlsplit(base).hostname or ""
    forms = []
    for form in parser.forms[:10]:
        action_host = urlsplit(urljoin(base, form["action"] or base)).hostname or page_host
        forms.append({"password": form["password"], "action_host": action_host})
    external_hosts = set()
    for ref in parser.hosts:
        host = urlsplit(urljoin(base, ref)).hostname
        if host and split_host(host)[0] != split_host(page_host)[0]:
            external_hosts.add(host)
    text = " ".join(parser.text)[:5000]
    return {"status": "ok", "final_url": base, "host": page_host, "title": parser.title.strip()[:200],
            "title_tokens": _tokens(parser.title), "text_tokens": _tokens(text),
            "favicon_sha256": icon_hash, "forms": forms, "external_host_count": len(external_hosts)}


def _certificate_org(hostname, address):
    """Return (organization, not_before_epoch) or (None, None). Port 443 only, public address only."""
    try:
        context = ssl.create_default_context()
        with socket.create_connection((address, 443), timeout=FETCH_TIMEOUT) as raw:
            with context.wrap_socket(raw, server_hostname=hostname) as tls:
                cert = tls.getpeercert()
        org = None
        for group in cert.get("subject", ()):
            for key, value in group:
                if key == "organizationName":
                    org = value
        return org, ssl.cert_time_to_seconds(cert["notBefore"])
    except (OSError, ssl.SSLError, KeyError, ValueError):
        return None, None


# --- optional sandbox --------------------------------------------------------

def sandbox_enabled():
    return os.environ.get("EXTENSIONGUARD_ENABLE_SANDBOX", "").strip().lower() in {"1", "true", "yes", "on"}


def sandbox_status():
    """'disabled', 'unavailable' (Playwright/Pillow missing) or 'ready'."""
    if not sandbox_enabled():
        return "disabled"
    try:
        import playwright.sync_api  # noqa: F401
        import PIL.Image  # noqa: F401
    except ImportError:
        return "unavailable"
    return "ready"


def _average_hash(png_bytes):
    from io import BytesIO
    from PIL import Image
    image = Image.open(BytesIO(png_bytes)).convert("L").resize((8, 8))
    pixels = list(image.getdata())
    mean = sum(pixels) / len(pixels)
    return "".join("1" if p > mean else "0" for p in pixels)


def sandbox_screenshot_hash(url):
    """Load a page in headless Chromium (10 s, no downloads, non-public requests blocked)."""
    from playwright.sync_api import sync_playwright
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            context = browser.new_context(accept_downloads=False, java_script_enabled=True)

            def guard(route):
                host = urlsplit(route.request.url).hostname or ""
                addresses, non_public = wa._redirect_host_addresses(host)
                if non_public or not addresses or urlsplit(route.request.url).scheme not in {"http", "https"}:
                    route.abort()
                else:
                    route.continue_()

            context.route("**/*", guard)
            page = context.new_page()
            page.goto(url, timeout=10000, wait_until="load")
            return _average_hash(page.screenshot(type="png"))
        finally:
            browser.close()


# --- main entry point --------------------------------------------------------

def _finding(findings, title, points, description, severity=None):
    severity = severity or ("High" if points >= 25 else "Medium" if points >= 10 else "Low")
    findings.append({"title": title, "severity": severity, "points": points, "description": description})


def analyze_lookalike(value, claimed_domain=None, allow_external=True, db_path=None,
                      fetch=_safe_get, registry=None, screenshot=None):
    """Assess whether a URL looks like a copy of a known site."""
    base = wa.analyze_website_url(value)
    hostname = base["hostname"]
    claimed = None
    if claimed_domain and claimed_domain.strip():
        try:
            claimed = wa.analyze_website_url(claimed_domain.strip())["hostname"]
        except wa.WebsiteUrlError as exc:
            raise LookalikeError("The 'genuine site' domain is not valid.") from exc
    findings = []
    evidence = []

    match = best_domain_match(hostname, claimed)
    if match:
        _finding(findings, f"Looks like {match['site']}", match["points"], match["explanation"])
    evidence.append({"check": "Domain similarity", "status": "match" if match else "none",
                     "detail": match["explanation"] if match else "No protected brand resembles this domain."})

    # reuse offline URL heuristics (punycode, IP host, shorteners...) but skip double-counting brand logic
    for item in base["findings"]:
        if item["title"] in {"Possible brand impersonation", "High-risk brand and sign-in combination"} or item["title"].startswith("Looks like "):
            continue
        findings.append(dict(item))

    page = None
    suspect_profile = genuine_profile = None
    if allow_external and not (match is None and claimed is None):
        suspect_profile = _page_profile(base["url"], fetch=fetch)
        official = (claimed or (match["official_domain"] if match else None))
        genuine_profile = _page_profile(f"https://{official}/", fetch=fetch) if official else None
        evidence.append({"check": "Suspect page fetched", "status": suspect_profile["status"],
                         "detail": "Fetched without running scripts (512 KB cap, public addresses only)."
                         if suspect_profile["status"] == "ok" else "The page could not be retrieved."})
        if suspect_profile["status"] == "ok":
            registrable = split_host(suspect_profile["host"])[0]
            cross = [f for f in suspect_profile["forms"]
                     if f["password"] and split_host(f["action_host"])[0] != registrable]
            has_pw = any(f["password"] for f in suspect_profile["forms"])
            if cross and match:
                _finding(findings, "Password form submits to a different domain", 30,
                         f"A sign-in form on this page sends data to {cross[0]['action_host']}.")
            if has_pw and match:
                _finding(findings, "Sign-in form on a look-alike domain", 10,
                         "The page asks for a password while the domain imitates a known brand.")
            evidence.append({"check": "Password form", "status": "found" if has_pw else "none",
                             "detail": ("Form posts to another domain." if cross else "Form posts to the same domain.")
                             if has_pw else "No password field was found."})
            if genuine_profile and genuine_profile.get("status") == "ok":
                title_sim = jaccard(suspect_profile["title_tokens"], genuine_profile["title_tokens"])
                text_sim = jaccard(suspect_profile["text_tokens"], genuine_profile["text_tokens"])
                same_icon = bool(suspect_profile["favicon_sha256"]
                                 and suspect_profile["favicon_sha256"] == genuine_profile["favicon_sha256"])
                evidence.append({"check": "Title similarity", "status": f"{round(title_sim * 100)}%",
                                 "detail": f'"{suspect_profile["title"][:60]}" vs "{genuine_profile["title"][:60]}"'})
                evidence.append({"check": "Visible-text similarity", "status": f"{round(text_sim * 100)}%",
                                 "detail": "Word-set overlap of the first 5,000 characters."})
                evidence.append({"check": "Favicon", "status": "identical" if same_icon else "different",
                                 "detail": "SHA-256 of the site icon compared with the genuine site's."})
                copied = (same_icon + (text_sim >= 0.5) + (title_sim >= 0.5))
                if match and copied >= 2:
                    _finding(findings, "Page content closely copies the genuine site", 25,
                             "The icon, title or text strongly resemble the real site, on a different domain.")
                elif match and copied == 1:
                    _finding(findings, "Page partly resembles the genuine site", 10,
                             "Some content overlaps with the real site.")
            else:
                evidence.append({"check": "Genuine site comparison", "status": "unavailable",
                                 "detail": "The genuine site could not be fetched for comparison."})
            # certificate evidence (low weight, never decisive)
            addresses, _ = wa._redirect_host_addresses(suspect_profile["host"])
            if addresses and match:
                org, not_before = _certificate_org(suspect_profile["host"], addresses[0])
                if not_before and time.time() - not_before < 30 * 86400:
                    _finding(findings, "Very new HTTPS certificate", 6,
                             "The certificate was issued within the last 30 days; new certificates are common on phishing sites but also on legitimate ones.")
                evidence.append({"check": "Certificate", "status": "checked" if not_before else "unavailable",
                                 "detail": f"Organisation: {org}" if org else "No organisation name in the certificate (typical for free DV certificates)."})
    elif not allow_external:
        evidence.append({"check": "Page evidence", "status": "skipped",
                         "detail": "External lookups are disabled, so no page was fetched."})
    else:
        evidence.append({"check": "Page evidence", "status": "skipped",
                         "detail": "No brand resemblance was found, so no page was fetched."})

    # optional sandbox
    sandbox = {"status": sandbox_status(), "detail": ""}
    if sandbox["status"] == "disabled":
        sandbox["detail"] = "Sandbox mode is off (set EXTENSIONGUARD_ENABLE_SANDBOX=1 and install Playwright and Pillow)."
    elif sandbox["status"] == "unavailable":
        sandbox["detail"] = "Playwright or Pillow is not installed; sandbox comparison was skipped."
    elif allow_external and match:
        try:
            shot = screenshot or sandbox_screenshot_hash
            official = claimed or match["official_domain"]
            left, right = shot(base["url"]), shot(f"https://{official}/")
            similarity = sum(a == b for a, b in zip(left, right)) / 64
            sandbox = {"status": "done", "detail": f"Screenshot similarity {round(similarity * 100)}%."}
            if similarity >= 0.85:
                _finding(findings, "Page looks visually like the genuine site", 15,
                         "A screenshot hash is very similar to the real site's.")
        except Exception:
            sandbox = {"status": "unavailable", "detail": "The sandbox comparison could not be completed."}
    evidence.append({"check": "Sandbox screenshot", "status": sandbox["status"], "detail": sandbox["detail"]})

    # threat feeds (same registry the website checker uses)
    feed_results = []
    if registry is not None or db_path is not None:
        from threat_feeds import ThreatFeedRegistry, default_providers
        reg = registry or ThreatFeedRegistry(providers=default_providers(db_path=db_path), db_path=db_path)
        groups = reg.lookup_many([{"hostname": hostname, "url": base["url"]}], allow_external=allow_external)
        feed_results = groups[0] if groups else []
        contribution = threat_feed_contribution(feed_results)
        if contribution["points"]:
            _finding(findings, "Threat feed listed this site", contribution["points"],
                     "At least one threat-intelligence provider lists this host. Feeds can be outdated.",
                     severity="Critical")

    score = min(100, sum(item["points"] for item in findings))
    findings.sort(key=lambda item: (-item["points"], item["title"]))
    recommendations = [
        "Type the genuine site's address yourself or use a saved bookmark instead of following the link.",
        "Never enter a password or payment details on a page you reached through an unexpected message.",
    ]
    if match:
        recommendations.insert(0, f"Compare the address with the real {match['site']} domain: {match['official_domain']}.")
    return {
        "url": base["url"], "hostname": hostname, "score": score, "risk_level": risk_level(score),
        "findings": findings, "evidence": evidence, "threat_feeds": feed_results,
        "matched_site": ({"name": match["site"], "official_domain": match["official_domain"],
                          "kind": match["kind"], "explanation": match["explanation"]} if match else None),
        "claimed_domain": claimed, "sandbox": sandbox, "recommendations": recommendations,
        "critical_alerts": ([{"hostname": hostname, "finding_title": "Threat feed listed this site"}]
                            if any(r.get("status") == "listed" for r in feed_results) else []),
    }
