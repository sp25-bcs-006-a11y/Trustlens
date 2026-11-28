"""API tokens, extension inventory snapshots and permission-change events.

Used by the companion Chrome extension (/api/v1/...). Tokens are stored only as
SHA-256 hashes; the plain token is shown once at creation.
"""

import risk_assessment
import hashlib
import json
import re
import secrets
from datetime import datetime, timedelta, timezone

import database
import policy
from analyzer import analyze_manifest
from risk_rules import api_rule, host_rule, is_valid_host_pattern

TOKEN_PREFIX = "egt_"
MAX_EXTENSIONS = 200
MAX_PERMISSIONS = 300
EXTENSION_ID_RE = re.compile(r"^[a-p]{32}$")
SEVERITY_ALERT = {"High", "Critical"}


class InventoryError(ValueError):
    """Invalid payload; messages are safe to return to the client."""


def _now():
    return datetime.now(timezone.utc)


def _hash_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


# --- tokens ------------------------------------------------------------------

def create_token(name, created_by, scope="companion", path=None):
    name = (name or "").strip()[:80]
    if not name:
        raise InventoryError("Give the token a name, for example the device it is for.")
    token = TOKEN_PREFIX + secrets.token_urlsafe(32)
    with database.connection(path) as conn:
        conn.execute(
            "INSERT INTO api_tokens (name, token_hash, scope, created_by, created_at) VALUES (?, ?, ?, ?, ?)",
            (name, _hash_token(token), scope, str(created_by)[:64], _now().isoformat()),
        )
    return token  # shown once; only the hash is stored


def verify_token(token, path=None):
    if not isinstance(token, str) or not token.startswith(TOKEN_PREFIX) or len(token) > 100:
        return None
    digest = _hash_token(token)
    with database.connection(path) as conn:
        row = conn.execute(
            "SELECT id, name, scope FROM api_tokens WHERE token_hash = ? AND revoked_at IS NULL",
            (digest,),
        ).fetchone()
        if row is None:
            return None
        conn.execute("UPDATE api_tokens SET last_used_at = ? WHERE id = ?", (_now().isoformat(), row["id"]))
        return dict(row)


def list_tokens(path=None):
    with database.connection(path) as conn:
        rows = conn.execute(
            "SELECT id, name, scope, created_by, created_at, last_used_at, revoked_at "
            "FROM api_tokens ORDER BY id DESC"
        ).fetchall()
    return [dict(r) for r in rows]


def revoke_token(token_id, path=None):
    with database.connection(path) as conn:
        cursor = conn.execute(
            "UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
            (_now().isoformat(), token_id),
        )
        return cursor.rowcount > 0


# --- payload validation -------------------------------------------------------

def _string(value, field, limit, required=True):
    if value is None and not required:
        return None
    if not isinstance(value, str) or (required and not value.strip()):
        raise InventoryError(f'"{field}" must be a non-empty string.')
    if len(value) > limit or any(ord(ch) < 32 for ch in value):
        raise InventoryError(f'"{field}" is too long or contains control characters.')
    return value.strip()


def _string_list(value, field):
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > MAX_PERMISSIONS:
        raise InventoryError(f'"{field}" must be a list of at most {MAX_PERMISSIONS} strings.')
    return list(dict.fromkeys(_string(item, field, 200) for item in value))


def validate_inventory(payload):
    """Return (device_label, [clean extension dicts]). Raises InventoryError."""
    if not isinstance(payload, dict):
        raise InventoryError("The request body must be a JSON object.")
    label = _string(payload.get("device_label"), "device_label", 64)
    extensions = payload.get("extensions")
    if not isinstance(extensions, list):
        raise InventoryError('"extensions" must be a list.')
    if len(extensions) > MAX_EXTENSIONS:
        raise InventoryError(f"At most {MAX_EXTENSIONS} extensions per request.")
    clean, seen = [], set()
    for item in extensions:
        if not isinstance(item, dict):
            raise InventoryError("Each extension must be an object.")
        ext_id = _string(item.get("id"), "id", 32).lower()
        if not EXTENSION_ID_RE.fullmatch(ext_id):
            raise InventoryError("Extension ids are 32 letters from a to p.")
        if ext_id in seen:
            continue
        seen.add(ext_id)
        if not isinstance(item.get("enabled"), bool):
            raise InventoryError('"enabled" must be true or false.')
        clean.append({
            "id": ext_id,
            "name": _string(item.get("name"), "name", 200),
            "version": _string(item.get("version"), "version", 50),
            "enabled": item["enabled"],
            "permissions": _string_list(item.get("permissions"), "permissions"),
            "host_permissions": _string_list(item.get("host_permissions"), "host_permissions"),
            "install_type": _string(item.get("install_type", "unknown"), "install_type", 30, required=False) or "unknown",
            "update_url": _string(item.get("update_url"), "update_url", 500, required=False),
        })
    return label, clean


# --- scoring one extension ------------------------------------------------------

def _score_extension(ext):
    hosts = [h for h in ext["host_permissions"] if is_valid_host_pattern(h)]
    manifest = {
        "manifest_version": 3, "name": ext["name"], "version": ext["version"],
        "permissions": ext["permissions"], "host_permissions": hosts,
    }
    result = risk_assessment.assess(analyze_manifest(manifest))   # same context-aware risk as the analyzer page
    return result["score"], result["risk_level"], len(ext["host_permissions"]) - len(hosts)


def _permission_set(ext):
    return set(ext["permissions"]) | set(ext["host_permissions"])


def _is_high_risk_permission(permission):
    if "://" in permission or permission == "<all_urls>":
        try:
            return host_rule(permission)["risk"] == "High"
        except ValueError:
            return False
    return api_rule(permission)["risk"] == "High"


def _permissions_hash(ext):
    return hashlib.sha256(json.dumps(sorted(_permission_set(ext))).encode("utf-8")).hexdigest()


def _add_event(conn, device, ext, event_type, severity, detail, before=None, after=None):
    conn.execute(
        "INSERT INTO extension_events (device_label, extension_id, name, event_type, severity, "
        "before_json, after_json, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (device, ext["id"], ext["name"][:200], event_type, severity,
         json.dumps(before) if before is not None else None,
         json.dumps(after) if after is not None else None, detail[:500], _now().isoformat()),
    )


# --- main entry -------------------------------------------------------------------

def process_inventory(device_label, extensions, path=None):
    """Store a snapshot, detect changes, apply policy. Returns the API response dict."""
    now = _now().isoformat()
    results, alerts = [], 0
    with database.connection(path) as conn:
        known = {
            row["extension_id"]: dict(row)
            for row in conn.execute(
                "SELECT * FROM extension_inventory WHERE device_label = ?", (device_label,)
            )
        }
        baseline = not known
        seen_ids = set()
        for ext in extensions:
            seen_ids.add(ext["id"])
            score, level, skipped = _score_extension(ext)
            decision = policy.match_extension(ext["id"], ext["name"], path=path)
            blocked = bool(decision and decision["action"] == "block")
            allowed = bool(decision and decision["action"] == "allow")
            if blocked:
                score, level = 100, "High"
            elif allowed and score > policy.ALLOW_SCORE_CAP:
                score, level = policy.ALLOW_SCORE_CAP, "Low"
            current_set = _permission_set(ext)
            changes, alert, reasons = [], False, []
            previous = known.get(ext["id"])

            if previous is None:
                severity = "Info" if baseline else ("High" if (blocked or score >= 61) else "Medium")
                _add_event(conn, device_label, ext, "new_install", severity,
                           f'{"Baseline: " if baseline else ""}{ext["name"]} {ext["version"]} seen on this device.',
                           after=sorted(current_set))
                changes.append({"type": "new_install", "detail": "First time this extension was seen."})
                if not baseline and (blocked or score >= 61):
                    alert = True
                    reasons.append("New extension with a high risk score." if not blocked else "New extension that is blocked by policy.")
            else:
                before_set = set(json.loads(previous["permissions_json"]))
                added, removed = sorted(current_set - before_set), sorted(before_set - current_set)
                if previous["version"] != ext["version"]:
                    _add_event(conn, device_label, ext, "updated", "Info",
                               f'Updated from {previous["version"]} to {ext["version"]}.')
                    changes.append({"type": "updated", "detail": f'{previous["version"]} -> {ext["version"]}'})
                if added:
                    high = [p for p in added if _is_high_risk_permission(p)]
                    severity = "High" if high else "Medium"
                    detail = "New permissions: " + ", ".join(added[:10]) + ("..." if len(added) > 10 else "")
                    _add_event(conn, device_label, ext, "permissions_added", severity, detail,
                               before=sorted(before_set), after=sorted(current_set))
                    changes.append({"type": "permissions_added", "detail": detail})
                    if high:
                        alert = True
                        reasons.append("An update added high-risk permissions: " + ", ".join(high[:5]) + ".")
                if removed:
                    detail = "Removed permissions: " + ", ".join(removed[:10])
                    _add_event(conn, device_label, ext, "permissions_removed", "Info", detail)
                    changes.append({"type": "permissions_removed", "detail": detail})
                if bool(previous["enabled"]) != ext["enabled"]:
                    kind = "enabled" if ext["enabled"] else "disabled"
                    _add_event(conn, device_label, ext, kind, "Info", f"Extension was {kind}.")
                    changes.append({"type": kind, "detail": f"Extension was {kind}."})

            if blocked and ext["enabled"]:
                recent = (_now() - timedelta(hours=24)).isoformat()
                already = conn.execute(
                    "SELECT 1 FROM extension_events WHERE device_label = ? AND extension_id = ? "
                    "AND event_type = 'now_blocked' AND created_at > ? LIMIT 1",
                    (device_label, ext["id"], recent),
                ).fetchone()
                if not already:
                    _add_event(conn, device_label, ext, "now_blocked", "High",
                               f'Blocked by policy ({decision["matched_on"]}).')
                    changes.append({"type": "now_blocked", "detail": "Blocked by policy."})
                alert = True
                reasons.append("Blocked by policy" + (f': {decision["reason"]}' if decision["reason"] else "."))

            if alert:
                alerts += 1
            conn.execute(
                "INSERT INTO extension_inventory (device_label, extension_id, name, version, enabled, "
                "permissions_json, permissions_hash, score, risk_level, first_seen, last_seen, removed) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0) "
                "ON CONFLICT(device_label, extension_id) DO UPDATE SET name = excluded.name, "
                "version = excluded.version, enabled = excluded.enabled, "
                "permissions_json = excluded.permissions_json, permissions_hash = excluded.permissions_hash, "
                "score = excluded.score, risk_level = excluded.risk_level, last_seen = excluded.last_seen, removed = 0",
                (device_label, ext["id"], ext["name"][:200], ext["version"], 1 if ext["enabled"] else 0,
                 json.dumps(sorted(current_set)), _permissions_hash(ext), score, level, now, now),
            )
            if not reasons:
                reasons.append(f"{level} permission risk ({score}/100)." if not allowed else "Allowed by policy.")
            results.append({
                "id": ext["id"], "name": ext["name"], "score": score, "risk_level": level,
                "blocked": blocked, "allowed": allowed, "alert": alert,
                "reason": " ".join(reasons)[:300], "changes": changes,
            })

        for ext_id, previous in known.items():
            if ext_id not in seen_ids and not previous["removed"]:
                _add_event(conn, device_label, {"id": ext_id, "name": previous["name"]}, "removed", "Info",
                           "Extension is no longer installed.")
                conn.execute(
                    "UPDATE extension_inventory SET removed = 1, last_seen = ? WHERE device_label = ? AND extension_id = ?",
                    (now, device_label, ext_id),
                )
    return {"device_label": device_label, "alerts": alerts, "results": results}


# --- read helpers for admin pages / dashboard --------------------------------------

def list_inventory(path=None, include_removed=False):
    where = "" if include_removed else " WHERE removed = 0"
    with database.connection(path) as conn:
        rows = conn.execute(
            "SELECT device_label, extension_id, name, version, enabled, score, risk_level, "
            "first_seen, last_seen, removed FROM extension_inventory" + where +
            " ORDER BY device_label, score DESC, name"
        ).fetchall()
    return [dict(r) for r in rows]


def list_events(path=None, severity=None, device=None, limit=200):
    clauses, params = [], []
    if severity:
        clauses.append("severity = ?")
        params.append(severity)
    if device:
        clauses.append("device_label = ?")
        params.append(device)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    with database.connection(path) as conn:
        rows = conn.execute(
            "SELECT * FROM extension_events" + where + " ORDER BY id DESC LIMIT ?",
            params + [max(1, min(int(limit), 1000))],
        ).fetchall()
    return [dict(r) for r in rows]


def alert_count(days=7, path=None):
    cutoff = (_now() - timedelta(days=days)).isoformat()
    with database.connection(path) as conn:
        return conn.execute(
            "SELECT COUNT(*) FROM extension_events WHERE severity IN ('High', 'Critical') AND created_at > ?",
            (cutoff,),
        ).fetchone()[0]


def recent_alerts(limit=5, path=None):
    with database.connection(path) as conn:
        rows = conn.execute(
            "SELECT device_label, name, event_type, detail, created_at FROM extension_events "
            "WHERE severity IN ('High', 'Critical') ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(r) for r in rows]
