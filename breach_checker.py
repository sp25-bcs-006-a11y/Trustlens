"""Check whether an email address appears in known public data breaches.

Several providers are queried in parallel and their answers are merged:
  * Have I Been Pwned (HIBP) v3 - when HIBP_API_KEY is set (paid key).
  * XposedOrNot - free, no key.
  * LeakCheck - free public endpoint, or the full API when LEAKCHECK_API_KEY is set.
  * Demo data - only for addresses at demo.test, so presentations work offline.

If one provider fails (blocked, rate-limited, bad key) the others still answer and the
page says which one failed. Only if every provider fails is an error shown. Results are
merged by breach name; a breach reported by two or more providers is marked corroborated.

The address is sent to the providers over HTTPS (unavoidable: they hold the data). It is
never written to disk, logs or history. A successful answer is cached in memory for 24 hours
under a SHA-256 hash of the address, so repeat checks do not use up free rate limits.
Only breach names, dates and the *types* of data exposed are shown, never leaked passwords.
"""

import hashlib
import json
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, Request, build_opener

TIMEOUT_SECONDS = 8
MAX_BYTES = 2_000_000
EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
HIBP_HOST = "haveibeenpwned.com"
XON_HOST = "api.xposedornot.com"
LEAK_HOST = "leakcheck.io"
DEMO_DOMAIN = "demo.test"
CACHE_TTL = 24 * 3600
CACHE_MAX = 500
_cache = {}
_cooldown = {}
COOLDOWN_SECONDS = 15 * 60
_cache_lock = threading.Lock()

PASSWORD_CLASSES = ("password", "credential", "hash")
FINANCIAL_CLASSES = ("credit card", "bank", "payment", "financial", "cvv", "card")
IDENTITY_CLASSES = ("social security", "passport", "national id", "government", "driver", "tax", "date of birth", "biometric")
CONTACT_CLASSES = ("phone", "physical address", "address", "ip address", "geographic", "name")


class BreachCheckError(Exception):
    """Safe-to-show failure (invalid input, provider unavailable, bad key)."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def normalize_email(value):
    email = (value or "").strip().lower()
    if len(email) > 254 or not EMAIL_RE.fullmatch(email):
        raise BreachCheckError("Enter a valid email address, for example name@example.com.")
    return email


def mask_email(email):
    local, _, domain = email.partition("@")
    return (local[:1] + "***" if len(local) > 1 else "*") + "@" + domain


def enabled_providers():
    """Names of the providers that will be queried (demo data is separate)."""
    names = []
    if os.environ.get("HIBP_API_KEY"):
        names.append("Have I Been Pwned")
    names.append("XposedOrNot")
    names.append("LeakCheck")
    if "hackmyip" in os.environ.get("BREACH_EXTRA_PROVIDERS", "").lower():
        names.append("HackMyIP")
    return names


def provider_name():
    names = enabled_providers()
    return ", ".join(names[:-1]) + " and " + names[-1] if len(names) > 1 else names[0]


def _explain_network_error(exc, host):
    """Say what actually went wrong so the person can fix it (no raw exception text is shown)."""
    import socket
    import ssl
    reason = getattr(exc, "reason", exc)
    if isinstance(reason, (socket.timeout, TimeoutError)):
        return f"{host} took too long to answer. Try again in a minute."
    if isinstance(reason, socket.gaierror):
        return (f"The address {host} could not be found. This computer may have no internet access, "
                "or its DNS is blocked. Open https://" + host + " in a browser to test.")
    if isinstance(reason, ssl.SSLError):
        return (f"A secure connection to {host} could not be made. A proxy, firewall or antivirus "
                "that inspects HTTPS may be interfering.")
    if isinstance(reason, ConnectionRefusedError):
        return f"{host} refused the connection. Try again later."
    return (f"{host} could not be reached. This computer may be offline, or a firewall or proxy "
            "may be blocking it.")


BROWSER_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"
_throttle_lock = threading.Lock()
_last_call = {}


def _pace(host, gap=0.6):
    """Free services allow ~2 requests per second; space our calls so a burst is not rejected."""
    with _throttle_lock:
        wait = _last_call.get(host, 0) + gap - time.time()
        _last_call[host] = time.time() + max(wait, 0)
    if wait > 0:
        time.sleep(wait)


def _once(url, host, headers, user_agent):
    request = Request(url, headers={"Accept": "application/json", "User-Agent": user_agent, **(headers or {})})
    try:
        with build_opener(_NoRedirect()).open(request, timeout=TIMEOUT_SECONDS) as response:
            status, payload = response.status, response.read(MAX_BYTES + 1)
    except HTTPError as exc:
        status, payload = exc.code, exc.read(MAX_BYTES + 1) if exc.fp else b""
    if len(payload) > MAX_BYTES:
        raise BreachCheckError("The breach service returned too much data.")
    try:
        data = json.loads(payload.decode("utf-8")) if payload else None
    except (UnicodeDecodeError, json.JSONDecodeError):
        # A web page instead of data: usually a bot-check, firewall or captive-portal page.
        data = {"_non_json": payload[:300].decode("utf-8", "replace").lower()} if payload else None
    return status, data


def _get(url, host, headers=None):
    """GET JSON from a fixed HTTPS host. Returns (status, parsed_json_or_None).

    Resilience: calls are paced; a 403/418 is retried once with a browser-style User-Agent
    (some services sit behind bot filters that reject unknown clients); a timeout, network
    blip or 5xx is retried once after a short pause. Rate limits (429) are never retried.
    """
    if not url.startswith(f"https://{host}/"):
        raise BreachCheckError("Blocked a request to an unapproved address.")
    agent = "ExtensionGuard/1.0"
    last_error = None
    for attempt in (1, 2):
        _pace(host)
        try:
            status, data = _once(url, host, headers, agent)
        except (URLError, TimeoutError, OSError) as exc:
            last_error = exc
            if attempt == 1:
                time.sleep(1.0)
                continue
            raise BreachCheckError(_explain_network_error(exc, host)) from exc
        if status in {403, 418} and agent != BROWSER_UA:
            agent = BROWSER_UA
            continue
        if status in {500, 502, 503, 504} and attempt == 1:
            time.sleep(1.0)
            continue
        return status, data
    raise BreachCheckError(_explain_network_error(last_error, host))


def _clean(text, limit=300):
    text = re.sub(r"<[^>]+>", "", str(text or ""))
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit] + ("…" if len(text) > limit else "")


def _classes(value):
    if isinstance(value, str):
        value = [part for part in re.split(r"[;,]", value)]
    return [str(item).strip()[:60] for item in (value or []) if str(item).strip()][:25]


def _unexpected(name, status, data):
    """Explain an odd answer: the HTTP status (and a short safe hint) is what tells the cause."""
    hint = ""
    if isinstance(data, dict) and data.get("_non_json"):
        page = data["_non_json"]
        kind = ("a bot-check page (Cloudflare-style)" if any(w in page for w in ("just a moment", "cf-", "cloudflare", "captcha", "challenge"))
                else "a web page instead of data (a firewall, proxy, captive portal or block page)")
        return BreachCheckError(f"{name} answered with HTTP {status} and {kind}. The service is refusing this server; "
                                "use the browser option on the result page, switch network, or add an API key.")
    if isinstance(data, dict):
        hint = _clean(data.get("Error") or data.get("error") or data.get("message") or "", 80)
    causes = {403: "access was refused (a firewall, VPN or the service itself blocked the request)",
              502: "the service is temporarily down", 503: "the service is temporarily down",
              504: "the service timed out", 400: "the service rejected the address format",
              418: "the service blocked the request"}
    why = causes.get(status, "it replied in a format this tool does not recognise" if status == 200 else "unexpected reply")
    return BreachCheckError(f"{name} answered with HTTP {status}: {why}." + (f" Service said: {hint}" if hint else ""))


def _lookup_hibp(email, fetch):
    key = os.environ.get("HIBP_API_KEY", "")
    url = f"https://{HIBP_HOST}/api/v3/breachedaccount/{quote(email, safe='')}?truncateResponse=false"
    status, data = fetch(url, HIBP_HOST, {"hibp-api-key": key})
    if status == 404:
        return []
    if status in {401, 403}:
        raise BreachCheckError("The Have I Been Pwned API key was rejected. Check HIBP_API_KEY.")
    if status == 429:
        raise BreachCheckError("The breach service is rate-limiting requests. Wait a minute and try again.")
    if status != 200 or not isinstance(data, list):
        raise _unexpected("Have I Been Pwned", status, data)
    return [{
        "name": _clean(item.get("Title") or item.get("Name"), 80), "domain": _clean(item.get("Domain"), 80),
        "date": _clean(item.get("BreachDate"), 10), "records": item.get("PwnCount") if isinstance(item.get("PwnCount"), int) else None,
        "data_classes": _classes(item.get("DataClasses")), "description": _clean(item.get("Description")),
        "verified": bool(item.get("IsVerified")),
    } for item in data if isinstance(item, dict)]


def _lookup_xon(email, fetch):
    quoted = quote(email, safe="")
    status, data = fetch(f"https://{XON_HOST}/v1/check-email/{quoted}", XON_HOST)
    if status == 404:
        return []
    if status == 429:
        raise BreachCheckError("The free breach service allows only about 25 lookups per hour per network. Wait a while and try again, or set HIBP_API_KEY to use Have I Been Pwned instead.")
    if isinstance(data, dict) and "not found" in str(data.get("Error") or data.get("error") or "").lower():
        return []
    if status != 200 or not isinstance(data, dict):
        raise _unexpected("XposedOrNot", status, data)
    names = []
    raw = data.get("breaches")
    if raw is None and not any(k in data for k in ("email", "status", "breaches")):
        raise _unexpected("XposedOrNot", status, data)
    for group in raw or []:
        names.extend(group if isinstance(group, list) else [group])
    names = [str(n)[:80] for n in names if n]
    if not names:
        return []
    details = {}
    try:
        status2, extra = fetch(f"https://{XON_HOST}/v1/breach-analytics?email={quoted}", XON_HOST)
        if status2 == 200 and isinstance(extra, dict):
            rows = ((extra.get("ExposedBreaches") or {}).get("breaches_details")) or []
            details = {str(r.get("breach", "")).lower(): r for r in rows if isinstance(r, dict)}
    except BreachCheckError:
        details = {}
    breaches = []
    for name in names:
        row = details.get(name.lower(), {})
        records = row.get("xposed_records")
        breaches.append({
            "name": name, "domain": _clean(row.get("domain"), 80), "date": _clean(row.get("xposed_date"), 10),
            "records": records if isinstance(records, int) else None,
            "data_classes": _classes(row.get("xposed_data")), "description": _clean(row.get("details")),
            "verified": str(row.get("verified", "")).lower() == "yes",
        })
    return breaches


_LEAK_FIELDS = {"password": "Passwords", "username": "Usernames", "email": "Email addresses", "name": "Names",
                "first_name": "Names", "last_name": "Names", "phone": "Phone numbers", "ip": "IP addresses",
                "address": "Physical addresses", "dob": "Dates of birth", "zip": "Physical addresses"}


def _leak_classes(fields):
    out = []
    for f in fields or []:
        label = _LEAK_FIELDS.get(str(f).lower(), str(f).replace("_", " ").capitalize()[:60])
        if label not in out:
            out.append(label)
    return out[:25]


def _lookup_leakcheck(email, fetch):
    key = os.environ.get("LEAKCHECK_API_KEY", "")
    quoted = quote(email, safe="")
    if key:
        status, data = fetch(f"https://{LEAK_HOST}/api/v2/query/{quoted}", LEAK_HOST, {"X-API-Key": key})
    else:
        status, data = fetch(f"https://{LEAK_HOST}/api/public?check={quoted}&query={quoted}", LEAK_HOST)
    if status == 404:
        return []
    if status in {401, 403}:
        raise BreachCheckError("The LeakCheck API key was rejected. Check LEAKCHECK_API_KEY.")
    if status == 429:
        raise BreachCheckError("LeakCheck is rate-limiting requests. Try again later.")
    if status != 200 or not isinstance(data, dict) or "success" not in data:
        raise _unexpected("LeakCheck", status, data)
    if not data.get("success"):
        reason = _clean(data.get("error") or "unknown reason", 80)
        low = reason.lower()
        if "not found" in low or "no results" in low:
            return []                                   # LeakCheck's normal answer for an address in no breach
        if "limit" in low or "too many" in low or "quota" in low:
            raise BreachCheckError("LeakCheck is rate-limiting requests. Try again later.")
        raise BreachCheckError("LeakCheck refused the lookup: " + reason)
    rows = []
    if isinstance(data.get("result"), list):          # full API
        for item in data["result"]:
            if not isinstance(item, dict):
                continue
            src = item.get("source") if isinstance(item.get("source"), dict) else {}
            rows.append((src.get("name"), src.get("breach_date"), item.get("fields")))
    else:                                             # public endpoint: one field list for all sources
        for src in data.get("sources") or []:
            if isinstance(src, dict):
                rows.append((src.get("name"), src.get("date"), data.get("fields")))
    return [{"name": _clean(n, 80), "domain": "", "date": _clean(d, 10), "records": None,
             "data_classes": _leak_classes(f), "description": "", "verified": False}
            for n, d, f in rows if n]


HACKMYIP_HOST = "hackmyip.com"


def _lookup_hackmyip(email, fetch):
    """Opt-in (BREACH_EXTRA_PROVIDERS=hackmyip). A small third-party service: it returns service names only."""
    status, data = fetch(f"https://{HACKMYIP_HOST}/api/breach?email={quote(email, safe='')}", HACKMYIP_HOST)
    if status == 404:
        return []
    if status == 429:
        raise BreachCheckError("HackMyIP is rate-limiting requests. Try again later.")
    if status != 200 or not isinstance(data, dict) or "success" not in data:
        raise _unexpected("HackMyIP", status, data)
    body = data.get("data") if isinstance(data.get("data"), dict) else {}
    pw = body.get("passwords") if isinstance(body.get("passwords"), dict) else {}
    classes = ["Passwords"] if (pw.get("total") or 0) else []
    return [{"name": _clean(n, 80), "domain": "", "date": "", "records": None, "data_classes": classes,
             "description": "", "verified": False}
            for n in (body.get("services") or []) if isinstance(n, str) and n.strip()]


def _lookup_demo(email, fetch):
    return [
        {"name": "Demo Shop", "domain": "demoshop.example", "date": "2023-05-14", "records": 2_400_000,
         "data_classes": ["Email addresses", "Passwords", "Usernames"], "description": "Sample data for demonstrations. Not a real breach.", "verified": False},
        {"name": "Demo Forum", "domain": "demoforum.example", "date": "2019-11-02", "records": 310_000,
         "data_classes": ["Email addresses", "IP addresses", "Dates of birth"], "description": "Sample data for demonstrations. Not a real breach.", "verified": False},
    ]


def _key(name):
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


def merge_breaches(per_provider):
    """per_provider: [(provider_name, [breach, ...])] -> one list, de-duplicated by breach name."""
    merged = {}
    for provider, breaches in per_provider:
        for b in breaches:
            k = _key(b["name"]) or _key(b["domain"])
            if not k:
                continue
            m = merged.get(k)
            if m is None:
                merged[k] = {**b, "data_classes": list(b["data_classes"]), "sources": [provider]}
                continue
            if provider not in m["sources"]:
                m["sources"].append(provider)
            seen = {c.lower() for c in m["data_classes"]}
            m["data_classes"] += [c for c in b["data_classes"] if c.lower() not in seen]
            m["data_classes"] = m["data_classes"][:25]
            for field in ("domain", "date", "description"):
                if not m.get(field) and b.get(field):
                    m[field] = b[field]
            if b.get("records") and (not m.get("records") or b["records"] > m["records"]):
                m["records"] = b["records"]
            m["verified"] = m["verified"] or b.get("verified", False)
    out = list(merged.values())
    for m in out:
        m["corroborated"] = len(m["sources"]) >= 2
    return out


def _has(classes, needles):
    lowered = [c.lower() for c in classes]
    return any(n in c for c in lowered for n in needles)


def score_breaches(breaches):
    if not breaches:
        return 0, "Low", []
    all_classes = sorted({c for b in breaches for c in b["data_classes"]}, key=str.lower)
    score = min(35, 10 + 5 * len(breaches))
    if _has(all_classes, PASSWORD_CLASSES):
        score += 25
    if _has(all_classes, FINANCIAL_CLASSES):
        score += 20
    if _has(all_classes, IDENTITY_CLASSES):
        score += 15
    year = datetime.now(timezone.utc).year
    if any(re.match(r"(\d{4})", b["date"] or "") and int(re.match(r"(\d{4})", b["date"]).group(1)) >= year - 2 for b in breaches):
        score += 10
    score = min(score, 100)
    return score, ("Low" if score <= 30 else "Medium" if score <= 60 else "High"), all_classes


def advice_for(classes, found):
    if not found:
        return ["Good news, but keep using a unique password for each site and turn on two-step verification.",
                "A clean result only covers breaches the service knows about; it is not a guarantee."]
    tips = ["Change the password on every site listed, starting with email, banking and social accounts.",
            "Never reuse a password: a breached password is tried on other sites within hours.",
            "Turn on two-step verification (an authenticator app or passkey is stronger than SMS)."]
    if _has(classes, PASSWORD_CLASSES):
        tips.insert(0, "Passwords were exposed in at least one breach. Change them now and check them in the Password checker.")
    if _has(classes, FINANCIAL_CLASSES):
        tips.append("Financial details were exposed. Watch statements and ask your bank about replacing the card.")
    if _has(classes, IDENTITY_CLASSES):
        tips.append("Identity details were exposed. Expect convincing phishing that quotes real information about you.")
    tips.append("Be cautious with emails or calls that mention these companies; scammers reuse breach data.")
    return tips


def _cache_get(key):
    with _cache_lock:
        hit = _cache.get(key)
        if hit and time.time() - hit[0] < CACHE_TTL:
            return hit[1]
        _cache.pop(key, None)
    return None


def _cache_put(key, value):
    with _cache_lock:
        if len(_cache) >= CACHE_MAX:
            _cache.pop(min(_cache, key=lambda k: _cache[k][0]), None)
        _cache[key] = (time.time(), value)


def clear_cache():
    with _cache_lock:
        _cache.clear()
    _cooldown.clear()


def _providers():
    items = []
    if os.environ.get("HIBP_API_KEY"):
        items.append(("Have I Been Pwned", _lookup_hibp))
    items.append(("XposedOrNot", _lookup_xon))
    items.append(("LeakCheck", _lookup_leakcheck))
    if "hackmyip" in os.environ.get("BREACH_EXTRA_PROVIDERS", "").lower():
        items.append(("HackMyIP", _lookup_hackmyip))
    return items


def check_email(value, fetch=_get):
    email = normalize_email(value)
    demo = email.endswith("@" + DEMO_DOMAIN)
    cache_key = hashlib.sha256(email.encode()).hexdigest() if fetch is _get and not demo else None
    if cache_key and (cached := _cache_get(cache_key)):
        return {**cached, "cached": True}

    providers = [("Demo data", _lookup_demo)] if demo else _providers()

    def run(item):
        name, fn = item
        wait = _cooldown.get(name, 0) - time.time()
        if fetch is _get and wait > 0:
            return name, None, f"{name} is cooling down after a rate limit; it will be tried again in about {int(wait // 60) + 1} min."
        try:
            return name, fn(email, fetch), None
        except BreachCheckError as exc:
            if fetch is _get and ("rate-limit" in str(exc).lower() or "lookups per hour" in str(exc)):
                _cooldown[name] = time.time() + COOLDOWN_SECONDS
            return name, None, str(exc)
        except Exception:
            return name, None, f"{name} failed unexpectedly."

    with ThreadPoolExecutor(max_workers=len(providers)) as pool:
        outcomes = list(pool.map(run, providers))
    ok = [(n, b) for n, b, err in outcomes if err is None]
    status = [{"name": n, "ok": err is None, "count": len(b) if b is not None else None, "error": err}
              for n, b, err in outcomes]
    if not ok:
        raise BreachCheckError("No breach service could be reached. " + " ".join(f"{p['name']}: {p['error']}" for p in status))
    result = _build_result(email, ok, status, demo)
    if cache_key and not result["partial"]:      # only cache complete answers
        _cache_put(cache_key, result)
    return result


def _build_result(email, ok, status, demo=False, via=None):
    breaches = merge_breaches(ok)
    breaches.sort(key=lambda b: b["date"] or "", reverse=True)
    score, level, classes = score_breaches(breaches)
    failed = [p for p in status if not p["ok"]]
    return {
        "email_masked": mask_email(email), "provider": via or ", ".join(n for n, _ in ok), "providers": status,
        "found": bool(breaches), "count": len(breaches), "breaches": breaches, "score": score,
        "risk_level": level, "data_classes": classes, "recommendations": advice_for(classes, bool(breaches)),
        "partial": bool(failed), "demo": demo, "cached": False,
        "checked_with": len(ok), "of": len(status),
        "browser_fallback": any((not p["ok"]) and p["name"] == "XposedOrNot" for p in status),
    }


MAX_BROWSER_JSON = 300_000


def check_email_from_browser(value, check_status, check_json, analytics_json="", fetch=_get):
    """Parse an XposedOrNot answer that the person's own browser fetched (used when this server is blocked).

    The raw JSON goes through the same parser and sanitiser as a server-side answer, so nothing the browser
    sends is trusted or shown unchecked. The other providers are still asked from the server and the answers
    are merged, so the result covers every service that could be reached.
    """
    email = normalize_email(value)
    try:
        code = int(check_status)
    except (TypeError, ValueError):
        raise BreachCheckError("The browser lookup did not return a valid answer.")
    if code not in {200, 404} or len(check_json or "") > MAX_BROWSER_JSON or len(analytics_json or "") > MAX_BROWSER_JSON:
        raise BreachCheckError("The browser lookup failed or returned an unexpected answer. Try the other options.")

    def load(text):
        try:
            return json.loads(text) if text else None
        except (ValueError, RecursionError):
            raise BreachCheckError("The browser lookup returned data that could not be read.")

    first, extra = load(check_json), load(analytics_json)

    def fake(url, host, headers=None):
        if "check-email" in url:
            return code, first
        return (200, extra) if extra is not None else (404, None)

    name = "XposedOrNot (via your browser)"
    ok = [(name, _lookup_xon(email, fake))]
    status = [{"name": name, "ok": True, "count": len(ok[0][1]), "error": None}]
    for pname, fn in _providers():
        if pname == "XposedOrNot":
            continue
        try:
            found = fn(email, fetch)
            ok.append((pname, found)); status.append({"name": pname, "ok": True, "count": len(found), "error": None})
        except BreachCheckError as exc:
            status.append({"name": pname, "ok": False, "count": None, "error": str(exc)})
        except Exception:
            status.append({"name": pname, "ok": False, "count": None, "error": f"{pname} failed unexpectedly."})
    return _build_result(email, ok, status)


def diagnose(fetch=_get):
    """Probe each provider with a harmless dummy address and report what the network/service did."""
    probe = "extensionguard.connection.test@example.com"
    results = []
    for name, fn in _providers():
        seen = {}

        def spy(url, host, headers=None, _seen=seen):
            started = time.time()
            try:
                status, data = fetch(url, host, headers)
            finally:
                _seen["ms"] = round((time.time() - started) * 1000)
            _seen["status"] = status
            return status, data
        try:
            fn(probe, spy)
            verdict, message, ok = "Working", "Replied normally.", True
        except BreachCheckError as exc:
            ok = False
            verdict, message = "Problem", str(exc)
            if seen.get("status") == 429:
                verdict = "Rate-limited"
        results.append({"name": name, "ok": ok, "verdict": verdict, "message": message,
                        "status": seen.get("status"), "ms": seen.get("ms")})
    return results
