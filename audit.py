"""Hash-chained, tamper-evident audit log stored in SQLite.

Each entry's hash covers the previous entry's hash, so editing or deleting a
past row breaks every later link. This is tamper-*evident*, not tamper-proof:
someone who can rewrite the whole table could rebuild the chain.
"""

import hashlib
import json
from datetime import datetime, timezone

import database

GENESIS_HASH = "0" * 64
_SECRET_WORDS = ("password", "token", "secret", "hash", "key")


def _clean_details(details):
    """Drop anything that looks like a secret and bound the size."""
    if not isinstance(details, dict):
        return {}
    cleaned = {}
    for key, value in details.items():
        if any(word in str(key).lower() for word in _SECRET_WORDS):
            continue
        text = value if isinstance(value, (int, float, bool)) or value is None else str(value)[:300]
        cleaned[str(key)[:60]] = text
    return cleaned


def entry_hash(previous_hash, timestamp, actor, action, target, details_json):
    payload = json.dumps(
        [previous_hash, timestamp, actor, action, target, details_json],
        ensure_ascii=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def record(actor, action, target="", details=None, path=None):
    """Append one entry. Never raises into the caller's request on failure."""
    timestamp = datetime.now(timezone.utc).isoformat()
    details_json = json.dumps(_clean_details(details), ensure_ascii=True, sort_keys=True,
                              separators=(",", ":"))
    actor, action, target = str(actor)[:64], str(action)[:64], str(target)[:200]
    try:
        with database.connection(path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1"
            ).fetchone()
            previous = row["entry_hash"] if row else GENESIS_HASH
            digest = entry_hash(previous, timestamp, actor, action, target, details_json)
            conn.execute(
                "INSERT INTO audit_log (timestamp, actor, action, target, details_json, "
                "previous_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (timestamp, actor, action, target, details_json, previous, digest),
            )
        return True
    except Exception:  # audit failure must not break the user's action
        return False


def list_entries(limit=50, offset=0, path=None):
    limit = max(1, min(int(limit), 500))
    offset = max(0, int(offset))
    with database.connection(path) as conn:
        rows = conn.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ? OFFSET ?", (limit, offset)
        ).fetchall()
    return [dict(row) for row in rows]


def verify_chain(path=None):
    """Recompute every hash. Returns {ok, checked, broken_at, reason}."""
    previous = GENESIS_HASH
    checked = 0
    with database.connection(path) as conn:
        for row in conn.execute("SELECT * FROM audit_log ORDER BY id ASC"):
            checked += 1
            if row["previous_hash"] != previous:
                return {"ok": False, "checked": checked, "broken_at": row["id"],
                        "reason": "Link to the previous entry does not match."}
            expected = entry_hash(
                row["previous_hash"], row["timestamp"], row["actor"], row["action"],
                row["target"], row["details_json"],
            )
            if expected != row["entry_hash"]:
                return {"ok": False, "checked": checked, "broken_at": row["id"],
                        "reason": "Entry contents do not match their hash."}
            previous = row["entry_hash"]
    return {"ok": True, "checked": checked, "broken_at": None, "reason": ""}
