"""Admin allow/block lists and how they change analysis results."""

import csv
import io
import re
from datetime import datetime, timezone

import database
from threat_feeds import is_shared_host

EXTENSION_ID_RE = re.compile(r"^[a-p]{32}$")
MAX_IMPORT_ROWS = 5000
MAX_REASON = 300
KINDS = ("extension", "domain")
ACTIONS = ("allow", "block")
ALLOW_SCORE_CAP = 30


class PolicyError(ValueError):
    """Invalid list input; messages are safe to show."""


def _now():
    return datetime.now(timezone.utc)


def normalize_domain(value):
    host = (value or "").strip().lower().rstrip(".")
    if "://" in host:
        raise PolicyError("Enter a domain name only, without http:// or a path.")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise PolicyError("That domain name is not valid.") from exc
    if (
        not host or len(host) > 253 or "." not in host
        or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+", host)
    ):
        raise PolicyError("That domain name is not valid.")
    return host


def normalize_value(kind, value):
    if kind == "domain":
        return normalize_domain(value)
    value = (value or "").strip()
    if EXTENSION_ID_RE.fullmatch(value.lower()):
        return value.lower()
    if not value or len(value) > 200 or any(ord(ch) < 32 for ch in value):
        raise PolicyError("Enter an extension ID (32 letters a-p) or its exact name.")
    return value


def validate_entry(kind, value, action, reason="", expires_at=None, confirm_shared=False):
    if kind not in KINDS:
        raise PolicyError("Choose extension or domain.")
    if action not in ACTIONS:
        raise PolicyError("Choose allow or block.")
    value = normalize_value(kind, value)
    reason = (reason or "").strip()[:MAX_REASON]
    if kind == "domain" and is_shared_host(value) and not confirm_shared:
        raise PolicyError(
            "That domain is a shared hosting platform; listing it affects every site on it. "
            "Tick the confirmation box to continue."
        )
    expiry = None
    if expires_at:
        try:
            parsed = datetime.fromisoformat(str(expires_at).strip())
        except ValueError as exc:
            raise PolicyError("Expiry must be a date such as 2027-01-31.") from exc
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        expiry = parsed.isoformat()
    return {"kind": kind, "value": value, "action": action, "reason": reason, "expires_at": expiry}


def add_entry(kind, value, action, created_by, reason="", expires_at=None,
              confirm_shared=False, path=None):
    entry = validate_entry(kind, value, action, reason, expires_at, confirm_shared)
    try:
        with database.connection(path) as conn:
            cursor = conn.execute(
                "INSERT INTO list_entries (kind, value, action, reason, created_by, created_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (entry["kind"], entry["value"], entry["action"], entry["reason"],
                 str(created_by)[:64], _now().isoformat(), entry["expires_at"]),
            )
            return cursor.lastrowid
    except database.sqlite3.IntegrityError as exc:
        raise PolicyError("That item is already on a list. Edit or delete the existing entry.") from exc


def update_entry(entry_id, action, reason="", expires_at=None, path=None):
    if action not in ACTIONS:
        raise PolicyError("Choose allow or block.")
    expiry = validate_entry("domain", "example.com", action, reason, expires_at)["expires_at"]
    with database.connection(path) as conn:
        cursor = conn.execute(
            "UPDATE list_entries SET action = ?, reason = ?, expires_at = ? WHERE id = ?",
            (action, (reason or "").strip()[:MAX_REASON], expiry, entry_id),
        )
        return cursor.rowcount > 0


def delete_entry(entry_id, path=None):
    with database.connection(path) as conn:
        row = conn.execute("SELECT * FROM list_entries WHERE id = ?", (entry_id,)).fetchone()
        conn.execute("DELETE FROM list_entries WHERE id = ?", (entry_id,))
    return dict(row) if row else None


def list_entries(search="", kind=None, include_expired=True, path=None):
    clauses, params = [], []
    if search:
        clauses.append("(value LIKE ? OR reason LIKE ?)")
        like = f"%{search.strip()[:100]}%"
        params += [like, like]
    if kind in KINDS:
        clauses.append("kind = ?")
        params.append(kind)
    if not include_expired:
        clauses.append("(expires_at IS NULL OR expires_at > ?)")
        params.append(_now().isoformat())
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    with database.connection(path) as conn:
        rows = conn.execute(
            "SELECT * FROM list_entries" + where + " ORDER BY kind, value", params
        ).fetchall()
    now = _now().isoformat()
    result = []
    for row in rows:
        item = dict(row)
        item["expired"] = bool(item["expires_at"] and item["expires_at"] <= now)
        result.append(item)
    return result


def active_entries(path=None):
    return list_entries(include_expired=False, path=path)


def _decision(entry, matched_on):
    return {
        "action": entry["action"], "entry_id": entry["id"], "kind": entry["kind"],
        "value": entry["value"], "reason": entry["reason"],
        "created_by": entry["created_by"], "matched_on": matched_on,
    }


def match_extension(extension_id=None, name=None, path=None):
    """ID matches beat name matches; block beats allow on a tie."""
    entries = [e for e in active_entries(path) if e["kind"] == "extension"]
    ext_id = (extension_id or "").strip().lower()
    for key, needle, label in (("id", ext_id, "extension ID"),
                               ("name", (name or "").strip().casefold(), "extension name")):
        if not needle:
            continue
        hits = [e for e in entries
                if (e["value"].lower() == needle if key == "id" else e["value"].casefold() == needle)]
        if hits:
            hits.sort(key=lambda e: e["action"] != "block")
            return _decision(hits[0], label)
    return None


def match_domain(hostname, path=None):
    """Most specific domain match wins; block beats allow at equal specificity."""
    host = (hostname or "").strip().lower().rstrip(".")
    if not host:
        return None
    hits = []
    for entry in active_entries(path):
        if entry["kind"] != "domain":
            continue
        value = entry["value"]
        if host == value or host.endswith("." + value):
            hits.append(entry)
    if not hits:
        return None
    hits.sort(key=lambda e: (-len(e["value"]), e["action"] != "block"))
    return _decision(hits[0], "domain")


def has_feed_hit(result):
    if result.get("critical_alerts"):
        return True
    for key in ("threat_feeds",):
        for item in result.get(key, []) or []:
            if isinstance(item, dict) and item.get("status") == "listed":
                return True
    return False


def apply_policy(result, decision):
    """Mutate an analysis result in place according to a policy decision."""
    if not decision:
        return result
    findings = result.setdefault("findings", [])
    result["policy"] = decision
    original_score = result.get("score", 0)
    result["policy_original_score"] = original_score
    who = f' by {decision["created_by"]}' if decision.get("created_by") else ""
    if decision["action"] == "block":
        result["score"] = 100
        result["risk_level"] = "High"
        if "combined_score" in result:
            result["combined_score"] = 100
        if "combined_risk_level" in result:
            result["combined_risk_level"] = "High"
        findings.insert(0, {
            "id": "blocked_by_policy", "title": "Blocked by policy", "severity": "Critical",
            "points": max(0, 100 - original_score),
            "description": f'Matched {decision["matched_on"]} "{decision["value"]}" on the block list{who}. '
                           + (f'Reason: {decision["reason"]}' if decision["reason"] else ""),
            "advice": "Do not use this item unless an administrator removes it from the block list.",
        })
    else:
        feed_hit = has_feed_hit(result)
        if not feed_hit and original_score > ALLOW_SCORE_CAP:
            result["score"] = ALLOW_SCORE_CAP
            result["risk_level"] = "Low"
            if "combined_score" in result:
                result["combined_score"] = ALLOW_SCORE_CAP
                result["combined_risk_level"] = "Low"
        result["policy_allow_overridden_by_feed"] = feed_hit
        findings.append({
            "id": "allowed_by_policy", "title": "Allowed by policy", "severity": "Low", "points": 0,
            "description": f'Matched {decision["matched_on"]} "{decision["value"]}" on the allow list{who}.'
                           + (" A threat-feed listing still applies, so the score was not lowered." if feed_hit else
                              f" The heuristic score is capped at {ALLOW_SCORE_CAP}."),
            "advice": "Allow-listing records an administrator's decision; it is not a safety guarantee.",
        })
    return result


# --- CSV import / export -----------------------------------------------------

def _safe_cell(value):
    text = str(value if value is not None else "")
    return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


def export_csv(path=None):
    out = io.StringIO(newline="")
    writer = csv.writer(out)
    writer.writerow(["kind", "value", "action", "reason", "expires_at", "created_by", "created_at"])
    for e in list_entries(path=path):
        writer.writerow([_safe_cell(e["kind"]), _safe_cell(e["value"]), _safe_cell(e["action"]),
                         _safe_cell(e["reason"]), _safe_cell(e["expires_at"] or ""),
                         _safe_cell(e["created_by"]), _safe_cell(e["created_at"])])
    return out.getvalue()


def import_csv(text, created_by, path=None):
    """Return (added, errors). Strict: bad rows are reported, never partially applied."""
    reader = csv.DictReader(io.StringIO(text))
    needed = {"kind", "value", "action"}
    if not reader.fieldnames or not needed.issubset({(n or "").strip().lower() for n in reader.fieldnames}):
        raise PolicyError("The CSV needs the columns: kind, value, action (optional: reason, expires_at).")
    added, errors, rows = 0, [], []
    for index, raw in enumerate(reader, start=2):
        if index - 1 > MAX_IMPORT_ROWS:
            raise PolicyError(f"Too many rows (maximum {MAX_IMPORT_ROWS}).")
        row = {(k or "").strip().lower(): (v or "") for k, v in raw.items()}
        try:
            entry = validate_entry(
                row.get("kind", "").strip().lower(), row.get("value", ""),
                row.get("action", "").strip().lower(), row.get("reason", ""),
                row.get("expires_at", "") or None,
                confirm_shared=False,
            )
        except PolicyError as exc:
            errors.append(f"Row {index}: {exc}")
            continue
        rows.append(entry)
    if errors:
        return 0, errors[:25]
    for entry in rows:
        try:
            add_entry(entry["kind"], entry["value"], entry["action"], created_by,
                      entry["reason"], entry["expires_at"], path=path)
            added += 1
        except PolicyError:
            errors.append(f'{entry["kind"]} {entry["value"]}: already listed (skipped).')
    return added, errors[:25]
