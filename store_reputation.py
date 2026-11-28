"""Chrome Web Store reputation signals for an extension ID.

Google offers no public API for store listings, so the optional live lookup reads
the public listing page and extracts what it can. The page layout can change at
any time: when parsing fails the tool says so, and a profile can always be typed
in by hand (copy the numbers from the store page). Scoring works on any profile.

Signals are about *trust and upkeep*, not malware: few users, no updates for
years, a changed publisher, or a listing that no longer exists are all things
attackers exploit (abandoned or sold extensions are a known takeover route).
"""

import html
import json
import re
import time
from datetime import datetime, timedelta, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit, urljoin
from urllib.request import HTTPRedirectHandler, Request, build_opener

import database

STORE_HOST = "chromewebstore.google.com"
ID_RE = re.compile(r"^[a-p]{32}$")
URL_ID_RE = re.compile(r"/([a-p]{32})(?:[/?#]|$)")
MAX_BYTES = 2_000_000
TIMEOUT = 8
CACHE_SECONDS = 24 * 3600
_CACHE = {}


class StoreError(Exception):
    """Safe-to-show failure."""


def extract_extension_id(value):
    text = (value or "").strip()
    if ID_RE.fullmatch(text.lower()):
        return text.lower()
    match = URL_ID_RE.search(text)
    if match and urlsplit(text if "://" in text else "https://" + text).hostname in {
            STORE_HOST, "chrome.google.com"}:
        return match.group(1)
    raise StoreError("Enter a 32-letter extension ID (letters a to p) or a Chrome Web Store link.")


class _SameHostRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urlsplit(urljoin(req.full_url, newurl))
        if target.scheme != "https" or target.hostname != STORE_HOST:
            raise URLError("redirect outside the Chrome Web Store")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_listing(extension_id):
    """Return (status, html_text). status 200 = found, 404 = not listed."""
    url = f"https://{STORE_HOST}/detail/{quote(extension_id)}?hl=en"
    request = Request(url, headers={"User-Agent": "Mozilla/5.0 (ExtensionGuard reputation check)",
                                    "Accept-Language": "en"})
    try:
        with build_opener(_SameHostRedirect()).open(request, timeout=TIMEOUT) as response:
            body = response.read(MAX_BYTES + 1)
            status = response.status
    except HTTPError as exc:
        if exc.code in (404, 410):
            return 404, ""
        raise StoreError(f"The Chrome Web Store answered with an error ({exc.code}).") from exc
    except (URLError, TimeoutError, OSError) as exc:
        raise StoreError("The Chrome Web Store could not be reached.") from exc
    if len(body) > MAX_BYTES:
        raise StoreError("The store page was larger than expected, so it was not read.")
    return status, body.decode("utf-8", errors="ignore")


# --------------------------------------------------------------- parsing

def _number(text):
    text = text.strip().replace(",", "").replace(" ", "").replace(" ", "")
    match = re.fullmatch(r"(\d+(?:\.\d+)?)([KkMm]?)\+?", text)
    if not match:
        return None
    value = float(match.group(1))
    value *= {"k": 1_000, "m": 1_000_000}.get(match.group(2).lower(), 1)
    return int(value)


def _parse_date(text):
    for fmt in ("%B %d, %Y", "%b %d, %Y", "%Y-%m-%d", "%d %B %Y"):
        try:
            return datetime.strptime(text.strip(), fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def parse_listing(page):
    """Best-effort extraction from listing HTML. Missing fields stay None."""
    profile = {"name": None, "publisher": None, "users": None, "rating": None, "rating_count": None,
               "updated": None, "version": None, "featured": False, "established": False}
    for block in re.findall(r'<script[^>]+application/ld\+json[^>]*>(.*?)</script>', page, re.S | re.I):
        try:
            data = json.loads(html.unescape(block))
        except json.JSONDecodeError:
            continue
        for item in data if isinstance(data, list) else [data]:
            if not isinstance(item, dict):
                continue
            profile["name"] = profile["name"] or item.get("name")
            agg = item.get("aggregateRating")
            if isinstance(agg, dict):
                profile["rating"] = profile["rating"] or _to_float(agg.get("ratingValue"))
                profile["rating_count"] = profile["rating_count"] or _to_int(agg.get("ratingCount") or agg.get("reviewCount"))
            author = item.get("author") or item.get("publisher")
            if isinstance(author, dict):
                profile["publisher"] = profile["publisher"] or author.get("name")
            elif isinstance(author, str):
                profile["publisher"] = profile["publisher"] or author
            profile["version"] = profile["version"] or item.get("softwareVersion")
            for stat in item.get("interactionStatistic") or []:
                if isinstance(stat, dict) and "install" in json.dumps(stat).lower():
                    profile["users"] = profile["users"] or _to_int(stat.get("userInteractionCount"))
    og = re.search(r'<meta[^>]+property=["\']og:title["\'][^>]+content=["\']([^"\']+)', page, re.I)
    if og:
        profile["name"] = profile["name"] or re.sub(r"\s*-\s*Chrome Web Store\s*$", "", html.unescape(og.group(1)))
    text = html.unescape(re.sub(r"<(script|style)\b.*?</\1>", " ", page, flags=re.S | re.I))
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", text)[:200_000]
    if profile["users"] is None:
        m = re.search(r"(\d[\d,\.]{0,14}\s?[KkMm]?\+?)\s+users?\b", text)
        profile["users"] = _number(m.group(1)) if m else None
    if profile["rating"] is None:
        m = re.search(r"(\d(?:\.\d{1,2})?)\s*(?:out of 5|stars?)\b", text, re.I)
        profile["rating"] = _to_float(m.group(1)) if m else None
    if profile["rating_count"] is None:
        m = re.search(r"(\d[\d,]{0,12})\s+(?:ratings?|reviews?)\b", text, re.I)
        profile["rating_count"] = _to_int(m.group(1)) if m else None
    m = re.search(r"Updated\s*:?\s*([A-Z][a-z]+ \d{1,2}, \d{4}|\d{4}-\d{2}-\d{2}|\d{1,2} [A-Z][a-z]+ \d{4})", text)
    if m:
        parsed = _parse_date(m.group(1))
        profile["updated"] = parsed.date().isoformat() if parsed else None
    m = re.search(r"Version\s*:?\s*(\d[\w.\-]{0,30})", text)
    profile["version"] = profile["version"] or (m.group(1) if m else None)
    if not profile["publisher"]:
        m = re.search(r"(?:Offered by|Developer|Publisher)\s*:?\s*([^\n|]{2,80}?)(?:\s{2,}|\s(?:Website|Support|Report|Privacy|Version|Updated|Size|Languages)\b|$)", text)
        profile["publisher"] = m.group(1).strip() if m else None
    profile["featured"] = bool(re.search(r"\bFeatured\b", text))
    profile["established"] = bool(re.search(r"Established Publisher", text, re.I))
    return profile


def _to_int(value):
    try:
        return int(str(value).replace(",", ""))
    except (TypeError, ValueError):
        return None


def _to_float(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def parsed_enough(profile):
    return sum(profile.get(k) is not None for k in ("users", "updated", "publisher", "rating")) >= 2


# --------------------------------------------------------------- scoring

def score_profile(profile, previous=None, now=None):
    """Return (score 0-100, findings). Higher = more reason to look closer."""
    now = now or datetime.now(timezone.utc)
    findings = []

    def add(title, points, text):
        findings.append({"title": title, "points": points, "text": text,
                         "severity": "High" if points >= 25 else "Medium" if points >= 10 else "Low"})

    users = profile.get("users")
    if users is not None:
        if users < 100:
            add("Very few users", 25, f"Only about {users:,} people use it, so few eyes have reviewed it.")
        elif users < 1000:
            add("Small user base", 15, f"About {users:,} users. Fewer reviewers means problems surface slowly.")
        elif users < 10000:
            add("Modest user base", 6, f"About {users:,} users.")
    updated = _parse_date(profile["updated"]) if profile.get("updated") else None
    if updated:
        age = (now - updated).days
        if age > 730:
            add("Not updated in over 2 years", 25, f"Last update {profile['updated']}. Abandoned extensions are prime targets for takeover and stop getting security fixes.")
        elif age > 365:
            add("Not updated in over a year", 12, f"Last update {profile['updated']}. It may be abandoned.")
    rating, count = profile.get("rating"), profile.get("rating_count")
    if rating is not None and count is not None and count >= 50 and rating < 3.0:
        add("Poor ratings", 15, f"Rated {rating} from {count:,} reviews. Check the reviews for complaints about ads or hijacking.")
    if count is not None and count < 5:
        add("Almost no reviews", 8, "Very few ratings, so there is little public feedback.")
    if not profile.get("publisher"):
        add("Publisher not shown", 8, "No publisher name could be read.")
    if previous:
        old_pub = (previous.get("publisher") or "").strip()
        new_pub = (profile.get("publisher") or "").strip()
        if old_pub and new_pub and old_pub.casefold() != new_pub.casefold():
            add("Publisher changed since last check", 30, f'It was "{old_pub}" and is now "{new_pub}". Extensions are sometimes sold and then turned into adware or spyware.')
        if previous.get("users") and users is not None and users > 0 and previous["users"] > users * 2:
            add("User count dropped sharply", 10, "The number of users fell by more than half since the last check.")
    good = []
    if profile.get("featured"):
        good.append("Featured by the Chrome Web Store")
    if profile.get("established"):
        good.append("Established Publisher badge")
    score = min(100, sum(f["points"] for f in findings))
    return score, findings, good


def not_listed_result(extension_id):
    findings = [{"title": "Not listed in the Chrome Web Store", "points": 30, "severity": "High",
                 "text": "No listing was found. The extension may have been removed (often for policy or malware reasons), unpublished, sideloaded, or the ID may be mistyped."}]
    return {"extension_id": extension_id, "source": "store", "found": False, "profile": {}, "score": 30,
            "risk_level": "Medium", "findings": findings, "good": [], "notes": []}


# ----------------------------------------------------------- snapshots

def last_snapshot(extension_id, path=None):
    with database.connection(path) as conn:
        row = conn.execute("SELECT * FROM store_snapshots WHERE extension_id = ? ORDER BY id DESC LIMIT 1",
                           (extension_id,)).fetchone()
    return dict(row) if row else None


def save_snapshot(extension_id, profile, path=None):
    if not profile.get("publisher") and profile.get("users") is None:
        return
    with database.connection(path) as conn:
        conn.execute(
            "INSERT INTO store_snapshots (extension_id, fetched_at, name, publisher, version, users) VALUES (?,?,?,?,?,?)",
            (extension_id, datetime.now(timezone.utc).isoformat(), (profile.get("name") or "")[:200],
             (profile.get("publisher") or "")[:200], (profile.get("version") or "")[:50], profile.get("users")))
        conn.execute("DELETE FROM store_snapshots WHERE extension_id = ? AND id NOT IN "
                     "(SELECT id FROM store_snapshots WHERE extension_id = ? ORDER BY id DESC LIMIT 20)",
                     (extension_id, extension_id))


# --------------------------------------------------------------- entry points

def _finish(extension_id, profile, source, path, notes=None):
    previous = last_snapshot(extension_id, path)
    score, findings, good = score_profile(profile, previous)
    findings.sort(key=lambda f: -f["points"])
    save_snapshot(extension_id, profile, path)
    return {"extension_id": extension_id, "source": source, "found": True, "profile": profile,
            "score": score, "risk_level": "Low" if score <= 30 else "Medium" if score <= 60 else "High",
            "findings": findings, "good": good, "notes": notes or [], "previous": previous}


def check_extension(value, allow_external=True, manual=None, path=None, fetch=None):
    fetch = fetch or fetch_listing
    extension_id = extract_extension_id(value)
    if manual:
        return _finish(extension_id, manual, "manual", path,
                       ["Based on the values you typed in. Copy them from the store page."])
    if not allow_external:
        raise StoreError("External lookups are disabled. Type the details in by hand instead.")
    cached = _CACHE.get(extension_id)
    if cached and time.monotonic() - cached[0] < CACHE_SECONDS:
        return cached[1]
    status, page = fetch(extension_id)
    if status == 404:
        result = not_listed_result(extension_id)
    else:
        profile = parse_listing(page)
        if not parsed_enough(profile):
            raise StoreError("The store page loaded but its layout was not recognised, so no details could be read. "
                             "Use the manual option below: copy the user count, last update and publisher from the store page.")
        result = _finish(extension_id, profile, "store", path)
    _CACHE[extension_id] = (time.monotonic(), result)
    return result


def manual_profile(form):
    """Build a profile from typed-in values with strict validation."""
    users = _number(form.get("users", "")) if form.get("users", "").strip() else None
    updated = None
    if form.get("updated", "").strip():
        parsed = _parse_date(form["updated"])
        if not parsed:
            raise StoreError("Enter the last-updated date like 2025-03-14.")
        updated = parsed.date().isoformat()
    rating = _to_float(form.get("rating")) if form.get("rating", "").strip() else None
    if rating is not None and not 0 <= rating <= 5:
        raise StoreError("The rating must be between 0 and 5.")
    publisher = form.get("publisher", "").strip()[:120] or None
    if users is None and not updated and not publisher:
        raise StoreError("Fill in at least the user count, last-updated date or publisher.")
    return {"name": form.get("name", "").strip()[:120] or None, "publisher": publisher, "users": users,
            "rating": rating, "rating_count": _to_int(form.get("rating_count")) if form.get("rating_count", "").strip() else None,
            "updated": updated, "version": None, "featured": False, "established": False}
