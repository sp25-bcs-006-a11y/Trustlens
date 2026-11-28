"""Watch your own domains for newly registered look-alikes.

For each watched domain we generate likely impersonation candidates (typos,
look-alike characters, other endings, bait words), check which ones now resolve
in DNS, optionally whether a certificate was issued recently, score them with the
same engine as the look-alike checker and keep a list for an administrator to
dismiss or block. We only resolve names; we never connect to or fetch from a
candidate site.
"""

import itertools
import json
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timedelta, timezone

import database
import lookalike_checker as lc
import policy

MAX_DOMAINS = 20
MAX_CANDIDATES = 300
RESOLVE_WORKERS = 16
SCAN_TIMEOUT_SECONDS = 25
MIN_REPORT_SCORE = 25
SWAP_TLDS = ("com", "net", "org", "co", "io", "xyz", "top", "info", "online", "site", "app", "shop", "pk", "com.pk", "support", "click")
BAIT = ("login", "secure", "support", "verify", "account", "pay", "my", "app", "online", "service", "help", "official")
LOOKALIKES = {"o": ("0",), "l": ("1", "i"), "i": ("1", "l"), "e": ("3",), "s": ("5",), "a": ("4",),
              "m": ("rn",), "w": ("vv",), "d": ("cl",), "g": ("q",), "u": ("v",), "b": ("d",)}
HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


class MonitorError(ValueError):
    """Safe-to-show problem with the input."""


def _split(domain):
    registrable, label, tld, subs = lc.split_host(domain)
    return label, tld


def generate_candidates(domain):
    """Deterministic list of (candidate, kind), capped at MAX_CANDIDATES, most telling kinds first."""
    label, tld = _split(domain)
    out = {}

    def add(cand_label, cand_tld, kind):
        cand = f"{cand_label}.{cand_tld}"
        if cand != domain and len(cand_label) >= 2 and HOST_RE.match(cand) and cand not in out:
            out[cand] = kind

    for i, ch in enumerate(label):                       # look-alike characters
        for repl in LOOKALIKES.get(ch, ()):
            add(label[:i] + repl + label[i + 1:], tld, "look-alike characters")
    for i in range(len(label) - 1):                      # swapped neighbours
        if label[i] != label[i + 1]:
            add(label[:i] + label[i + 1] + label[i] + label[i + 2:], tld, "swapped letters")
    for i in range(len(label)):                          # missing letter
        add(label[:i] + label[i + 1:], tld, "missing letter")
    for i, ch in enumerate(label):                       # doubled letter
        add(label[:i] + ch + label[i:], tld, "doubled letter")
    for i in range(1, len(label)):                       # hyphen inserted
        add(label[:i] + "-" + label[i:], tld, "hyphen inserted")
    for other in SWAP_TLDS:                              # other endings
        if other != tld:
            add(label, other, "different ending")
    for word in BAIT:                                    # bait words
        add(f"{label}-{word}", tld, "bait word added")
        add(f"{word}-{label}", tld, "bait word added")
        add(f"{label}{word}", tld, "bait word added")
    add(f"{label}-{tld.replace('.', '-')}", "com", "domain name inside another")
    return list(itertools.islice(out.items(), MAX_CANDIDATES))


def normalize(domain):
    try:
        return policy.normalize_domain(domain)
    except policy.PolicyError as exc:
        raise MonitorError(str(exc)) from exc


def default_resolver(host):
    try:
        info = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError):
        return []
    return sorted({item[4][0] for item in info})[:6]


def _now():
    return datetime.now(timezone.utc)


def _resolve_all(candidates, resolver):
    resolved = {}
    pool = ThreadPoolExecutor(max_workers=RESOLVE_WORKERS)
    futures = {pool.submit(resolver, cand): cand for cand, _ in candidates}
    done, _pending = wait(futures, timeout=SCAN_TIMEOUT_SECONDS)
    for future in done:
        try:
            addresses = future.result()
        except Exception:
            addresses = []
        if addresses:
            resolved[futures[future]] = addresses
    pool.shutdown(wait=False, cancel_futures=True)
    return resolved


def add_domain(domain, added_by, path=None):
    domain = normalize(domain)
    with database.connection(path) as conn:
        if conn.execute("SELECT COUNT(*) FROM watch_domains").fetchone()[0] >= MAX_DOMAINS:
            raise MonitorError(f"You can watch at most {MAX_DOMAINS} domains.")
        try:
            cursor = conn.execute(
                "INSERT INTO watch_domains (domain, added_by, created_at) VALUES (?, ?, ?)",
                (domain, str(added_by)[:64], _now().isoformat()))
        except database.sqlite3.IntegrityError as exc:
            raise MonitorError("That domain is already being watched.") from exc
        return cursor.lastrowid, domain


def remove_domain(watch_id, path=None):
    with database.connection(path) as conn:
        conn.execute("PRAGMA foreign_keys = ON")
        row = conn.execute("SELECT domain FROM watch_domains WHERE id = ?", (watch_id,)).fetchone()
        conn.execute("DELETE FROM watch_hits WHERE watch_id = ?", (watch_id,))
        conn.execute("DELETE FROM watch_domains WHERE id = ?", (watch_id,))
    return row["domain"] if row else None


def list_domains(path=None):
    with database.connection(path) as conn:
        rows = conn.execute(
            "SELECT d.*, "
            "(SELECT COUNT(*) FROM watch_hits h WHERE h.watch_id = d.id AND h.status = 'new') AS new_hits, "
            "(SELECT COUNT(*) FROM watch_hits h WHERE h.watch_id = d.id) AS total_hits "
            "FROM watch_domains d ORDER BY d.domain").fetchall()
    return [dict(r) for r in rows]


def list_hits(status="new", path=None):
    sql = ("SELECT h.*, d.domain AS watched FROM watch_hits h JOIN watch_domains d ON d.id = h.watch_id")
    params = []
    if status in {"new", "dismissed", "blocked"}:
        sql += " WHERE h.status = ?"
        params.append(status)
    sql += " ORDER BY h.score DESC, h.first_seen DESC LIMIT 200"
    with database.connection(path) as conn:
        rows = conn.execute(sql, params).fetchall()
    result = []
    for r in rows:
        item = dict(r)
        item["addresses"] = json.loads(item["addresses"] or "[]")
        result.append(item)
    return result


def new_hit_count(path=None):
    with database.connection(path) as conn:
        return conn.execute("SELECT COUNT(*) FROM watch_hits WHERE status = 'new'").fetchone()[0]


def set_hit_status(hit_id, status, path=None):
    if status not in {"new", "dismissed", "blocked"}:
        raise MonitorError("Unknown status.")
    with database.connection(path) as conn:
        row = conn.execute("SELECT * FROM watch_hits WHERE id = ?", (hit_id,)).fetchone()
        if not row:
            raise MonitorError("That item no longer exists.")
        conn.execute("UPDATE watch_hits SET status = ? WHERE id = ?", (status, hit_id))
    return dict(row)


def scan_domain(watch_id, resolver=default_resolver, ct_lookup=None, path=None):
    """Scan one watched domain. Returns {checked, resolving, new_hits}."""
    with database.connection(path) as conn:
        row = conn.execute("SELECT * FROM watch_domains WHERE id = ?", (watch_id,)).fetchone()
    if not row:
        raise MonitorError("That domain is not on the watch list.")
    domain = row["domain"]
    candidates = generate_candidates(domain)
    resolved = _resolve_all(candidates, resolver)
    kinds = dict(candidates)
    new_hits = 0
    now = _now().isoformat()
    for cand, addresses in resolved.items():
        match = lc.best_domain_match(cand, claimed_domain=domain)
        base = match["points"] if match else 22
        recent = False
        if ct_lookup:
            try:
                recent = bool(ct_lookup(cand))
            except Exception:
                recent = False
        score = min(100, base + 20 + (15 if recent else 0))
        if score < MIN_REPORT_SCORE:
            continue
        level = "Low" if score <= 30 else "Medium" if score <= 60 else "High"
        with database.connection(path) as conn:
            existing = conn.execute("SELECT id FROM watch_hits WHERE watch_id = ? AND candidate = ?",
                                    (watch_id, cand)).fetchone()
            if existing:
                conn.execute("UPDATE watch_hits SET last_seen = ?, addresses = ?, score = ?, risk_level = ?, cert_recent = ? WHERE id = ?",
                             (now, json.dumps(addresses), score, level, int(recent), existing["id"]))
            else:
                conn.execute(
                    "INSERT INTO watch_hits (watch_id, candidate, kind, score, risk_level, addresses, cert_recent, status, first_seen, last_seen) "
                    "VALUES (?,?,?,?,?,?,?,'new',?,?)",
                    (watch_id, cand, kinds.get(cand, "look-alike"), score, level, json.dumps(addresses), int(recent), now, now))
                new_hits += 1
    with database.connection(path) as conn:
        conn.execute("UPDATE watch_domains SET last_scan_at = ?, last_checked = ? WHERE id = ?",
                     (now, len(candidates), watch_id))
    return {"domain": domain, "checked": len(candidates), "resolving": len(resolved), "new_hits": new_hits}


def scan_all(resolver=default_resolver, ct_lookup=None, path=None):
    return [scan_domain(d["id"], resolver, ct_lookup, path) for d in list_domains(path)]


def crtsh_recent(candidate, days=30, fetch=None):
    """True if a certificate for this exact name was issued in the last `days` days (crt.sh)."""
    from urllib.parse import quote
    from urllib.request import Request, build_opener, HTTPRedirectHandler

    class _NoRedirect(HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    if fetch is None:
        def fetch(url):
            req = Request(url, headers={"User-Agent": "ExtensionGuard/1.0", "Accept": "application/json"})
            with build_opener(_NoRedirect()).open(req, timeout=8) as resp:
                return resp.read(1_000_000)
    raw = fetch(f"https://crt.sh/?q={quote(candidate, safe='')}&output=json")
    rows = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
    cutoff = _now() - timedelta(days=days)
    for row in rows[:50] if isinstance(rows, list) else []:
        stamp = str(row.get("not_before", ""))[:10]
        try:
            if datetime.strptime(stamp, "%Y-%m-%d").replace(tzinfo=timezone.utc) >= cutoff:
                return True
        except ValueError:
            continue
    return False


_scheduler_lock = threading.Lock()
_scheduler_started = False


def start_scheduler(interval_hours, path):
    """Background scan loop; off unless an interval is configured. One loop per process."""
    global _scheduler_started
    if interval_hours <= 0:
        return False
    with _scheduler_lock:
        if _scheduler_started:
            return False
        _scheduler_started = True

    def loop():
        while True:
            time.sleep(interval_hours * 3600)
            try:
                scan_all(path=path)
            except Exception:
                pass
    threading.Thread(target=loop, name="domain-monitor", daemon=True).start()
    return True
