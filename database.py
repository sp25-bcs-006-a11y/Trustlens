"""SQLite persistence for compact scan history."""

import json
import os
import sqlite3
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone


ALLOWED_TOOLS = {"extension", "website", "email", "password", "lookalike"}
TOOL_ORDER = ("extension", "website", "email", "password", "lookalike")
DEFAULT_DB_PATH = os.path.join("instance", "extensionguard.db")
OPENPHISH_PROVIDER = "OpenPhish Community Feed"
OPENPHISH_FEED_KEY = "community-feed"
OPENPHISH_TABLE_MARKER = "indexed-feed-v1"


def database_path(path=None):
    return path or os.environ.get("EXTENSIONGUARD_DB", DEFAULT_DB_PATH)


@contextmanager
def connection(path=None):
    resolved_path = database_path(path)
    parent = os.path.dirname(os.path.abspath(resolved_path))
    os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(resolved_path)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(path=None):
    with connection(path) as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)"
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY,
                tool TEXT NOT NULL CHECK (tool IN ('extension', 'website', 'email', 'password', 'lookalike')),
                subject TEXT NOT NULL,
                score INTEGER NOT NULL CHECK (score BETWEEN 0 AND 100),
                risk_level TEXT NOT NULL,
                summary_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_tool ON scans(tool)")
        current_version = conn.execute(
            "SELECT MAX(version) FROM schema_version"
        ).fetchone()[0]
        if current_version is None:
            current_version = 0
            conn.execute("INSERT INTO schema_version (version) VALUES (?)", (0,))
        if current_version < 2:
            password_rows = conn.execute(
                "SELECT id, summary_json FROM scans WHERE tool = ?",
                ("password",),
            ).fetchall()
            for row in password_rows:
                try:
                    summary = json.loads(row["summary_json"])
                except (TypeError, ValueError):
                    continue
                if isinstance(summary, dict) and "top_findings" in summary:
                    summary.pop("top_findings")
                    conn.execute(
                        "UPDATE scans SET summary_json = ? WHERE id = ?",
                        (
                            json.dumps(summary, ensure_ascii=True, separators=(",", ":")),
                            row["id"],
                        ),
                    )
            conn.execute("UPDATE schema_version SET version = ?", (2,))
            current_version = 2
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS feed_cache (
                provider TEXT NOT NULL,
                key TEXT NOT NULL,
                status TEXT NOT NULL CHECK (
                    status IN ('listed', 'not_listed', 'unavailable', 'not_configured')
                ),
                detail TEXT NOT NULL,
                fetched_at TEXT NOT NULL,
                ttl_seconds INTEGER NOT NULL CHECK (ttl_seconds >= 0),
                PRIMARY KEY (provider, key)
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_feed_cache_fetched_at ON feed_cache(fetched_at)"
        )
        if current_version < 3:
            conn.execute("UPDATE schema_version SET version = ?", (3,))
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS feed_openphish (
                normalized_url TEXT PRIMARY KEY,
                hostname TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_feed_openphish_hostname "
            "ON feed_openphish(hostname)"
        )
        if current_version < 4:
            conn.execute(
                "DELETE FROM feed_cache WHERE provider = ? AND key = ?",
                (OPENPHISH_PROVIDER, OPENPHISH_FEED_KEY),
            )
            conn.execute("UPDATE schema_version SET version = ?", (4,))
            current_version = 4
        _create_phase4_tables(conn)
        if current_version < 5:
            _rebuild_scans_for_lookalike(conn)
            conn.execute("UPDATE schema_version SET version = ?", (5,))
            current_version = 5
        if current_version < 6:
            conn.execute("UPDATE schema_version SET version = ?", (6,))
            current_version = 6
        if current_version < 7:
            _create_phase4_tables(conn)  # idempotent; adds ext_versions
            conn.execute("UPDATE schema_version SET version = ?", (7,))


def _rebuild_scans_for_lookalike(conn):
    """Allow tool='lookalike' in databases created before Phase 4 (keeps all rows)."""
    sql = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'scans'"
    ).fetchone()
    if sql is None or "lookalike" in (sql[0] or ""):
        return
    conn.execute("ALTER TABLE scans RENAME TO scans_old")
    conn.execute(
        """
        CREATE TABLE scans (
            id INTEGER PRIMARY KEY,
            tool TEXT NOT NULL CHECK (tool IN ('extension', 'website', 'email', 'password', 'lookalike')),
            subject TEXT NOT NULL,
            score INTEGER NOT NULL CHECK (score BETWEEN 0 AND 100),
            risk_level TEXT NOT NULL,
            summary_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        "INSERT INTO scans (id, tool, subject, score, risk_level, summary_json, created_at) "
        "SELECT id, tool, subject, score, risk_level, summary_json, created_at FROM scans_old"
    )
    conn.execute("DROP TABLE scans_old")
    conn.execute("DROP INDEX IF EXISTS idx_scans_created_at")
    conn.execute("DROP INDEX IF EXISTS idx_scans_tool")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_tool ON scans(tool)")


def _create_phase4_tables(conn):
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('admin', 'viewer')),
            active INTEGER NOT NULL DEFAULT 1,
            must_change_password INTEGER NOT NULL DEFAULT 0,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until TEXT,
            created_at TEXT NOT NULL,
            last_login_at TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS list_entries (
            id INTEGER PRIMARY KEY,
            kind TEXT NOT NULL CHECK (kind IN ('extension', 'domain')),
            value TEXT NOT NULL,
            action TEXT NOT NULL CHECK (action IN ('allow', 'block')),
            reason TEXT NOT NULL DEFAULT '',
            created_by TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT,
            UNIQUE (kind, value)
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY,
            timestamp TEXT NOT NULL,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            target TEXT NOT NULL,
            details_json TEXT NOT NULL,
            previous_hash TEXT NOT NULL,
            entry_hash TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS api_tokens (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            scope TEXT NOT NULL DEFAULT 'companion',
            created_by TEXT NOT NULL,
            created_at TEXT NOT NULL,
            last_used_at TEXT,
            revoked_at TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS extension_inventory (
            device_label TEXT NOT NULL,
            extension_id TEXT NOT NULL,
            name TEXT NOT NULL,
            version TEXT NOT NULL,
            enabled INTEGER NOT NULL,
            permissions_json TEXT NOT NULL,
            permissions_hash TEXT NOT NULL,
            score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            removed INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (device_label, extension_id)
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS extension_events (
            id INTEGER PRIMARY KEY,
            device_label TEXT NOT NULL,
            extension_id TEXT NOT NULL,
            name TEXT NOT NULL,
            event_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            before_json TEXT,
            after_json TEXT,
            detail TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_events_created_at ON extension_events(created_at)"
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS store_snapshots (
            id INTEGER PRIMARY KEY,
            extension_id TEXT NOT NULL,
            fetched_at TEXT NOT NULL,
            name TEXT NOT NULL,
            publisher TEXT NOT NULL,
            version TEXT NOT NULL,
            users INTEGER
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_store_snapshots_ext ON store_snapshots(extension_id, fetched_at)"
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS ext_versions (
            id INTEGER PRIMARY KEY,
            extension_id TEXT NOT NULL,
            version TEXT NOT NULL,
            seen_at TEXT NOT NULL,
            code_hash TEXT NOT NULL,
            snapshot_json TEXT NOT NULL,
            UNIQUE (extension_id, version, code_hash)
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_ext_versions_ext ON ext_versions(extension_id, id)"
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS watch_domains (
            id INTEGER PRIMARY KEY,
            domain TEXT NOT NULL UNIQUE,
            added_by TEXT NOT NULL,
            created_at TEXT NOT NULL,
            last_scan_at TEXT,
            last_checked INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS watch_hits (
            id INTEGER PRIMARY KEY,
            watch_id INTEGER NOT NULL REFERENCES watch_domains(id) ON DELETE CASCADE,
            candidate TEXT NOT NULL,
            kind TEXT NOT NULL,
            score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            addresses TEXT NOT NULL,
            cert_recent INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'dismissed', 'blocked')),
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            UNIQUE (watch_id, candidate)
        )
        """
    )


def record_scan(tool, subject, score, risk_level, summary, path=None):
    if tool not in ALLOWED_TOOLS:
        raise ValueError("Unsupported scan tool.")
    if not isinstance(score, int) or not 0 <= score <= 100:
        raise ValueError("Score must be an integer from 0 to 100.")
    if not isinstance(summary, dict):
        raise ValueError("Summary must be a dictionary.")
    created_at = datetime.now(timezone.utc).isoformat()
    with connection(path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scans (tool, subject, score, risk_level, summary_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                tool,
                str(subject)[:160],
                score,
                str(risk_level)[:32],
                json.dumps(summary, ensure_ascii=True, separators=(",", ":")),
                created_at,
            ),
        )
        return cursor.lastrowid


def last_scan(tool, subject, path=None):
    """Most recent saved scan of the same subject, or None."""
    if tool not in ALLOWED_TOOLS:
        return None
    with connection(path) as conn:
        row = conn.execute(
            "SELECT score, risk_level, summary_json, created_at FROM scans WHERE tool = ? AND subject = ? ORDER BY id DESC LIMIT 1",
            (tool, str(subject)[:160]),
        ).fetchone()
    if not row:
        return None
    try:
        summary = json.loads(row[2])
    except ValueError:
        summary = {}
    return {"score": row[0], "risk_level": row[1], "created_at": row[3], "summary": summary}


def list_scans(tool=None, limit=50, offset=0, path=None, risk_level=None):
    limit = max(1, min(int(limit), 200))
    offset = max(0, int(offset))
    if tool is not None and tool not in ALLOWED_TOOLS:
        return []
    if risk_level is not None and risk_level not in {"Low", "Medium", "High"}:
        return []
    clauses = []
    params = []
    if tool is not None:
        clauses.append("tool = ?")
        params.append(tool)
    if risk_level is not None:
        clauses.append("risk_level = ?")
        params.append(risk_level)
    where_clause = " WHERE " + " AND ".join(clauses) if clauses else ""
    params.extend((limit, offset))
    with connection(path) as conn:
        rows = conn.execute(
            "SELECT * FROM scans"
            + where_clause
            + " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
            params,
        )
        return [dict(row) for row in rows.fetchall()]


def get_scan(scan_id, path=None):
    with connection(path) as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return dict(row) if row else None


def delete_scan(scan_id, path=None):
    with connection(path) as conn:
        cursor = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return cursor.rowcount > 0


def clear_history(path=None):
    with connection(path) as conn:
        cursor = conn.execute("DELETE FROM scans")
        return cursor.rowcount


def get_feed_cache(provider, key, path=None):
    with connection(path) as conn:
        row = conn.execute(
            "SELECT provider, key, status, detail, fetched_at, ttl_seconds "
            "FROM feed_cache WHERE provider = ? AND key = ?",
            (provider, key),
        ).fetchone()
        return dict(row) if row else None


def get_feed_cache_by_key(key, path=None):
    with connection(path) as conn:
        rows = conn.execute(
            "SELECT provider, key, status, detail, fetched_at, ttl_seconds "
            "FROM feed_cache WHERE key = ?",
            (key,),
        ).fetchall()
        return [dict(row) for row in rows]


def set_feed_cache(provider, key, status, detail, fetched_at, ttl_seconds, path=None):
    if status not in {"listed", "not_listed", "unavailable", "not_configured"}:
        raise ValueError("Unsupported threat-feed cache status.")
    if not isinstance(ttl_seconds, int) or ttl_seconds < 0:
        raise ValueError("Cache TTL must be a non-negative integer.")
    with connection(path) as conn:
        conn.execute(
            """
            INSERT INTO feed_cache (provider, key, status, detail, fetched_at, ttl_seconds)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(provider, key) DO UPDATE SET
                status = excluded.status,
                detail = excluded.detail,
                fetched_at = excluded.fetched_at,
                ttl_seconds = excluded.ttl_seconds
            """,
            (provider, key, status, str(detail), fetched_at, ttl_seconds),
        )


def get_openphish_feed_state(path=None):
    with connection(path) as conn:
        row = conn.execute(
            "SELECT status, detail, fetched_at, ttl_seconds FROM feed_cache "
            "WHERE provider = ? AND key = ?",
            (OPENPHISH_PROVIDER, OPENPHISH_FEED_KEY),
        ).fetchone()
        return dict(row) if row else None


def replace_openphish_feed(entries, fetched_at, ttl_seconds, path=None):
    if not isinstance(ttl_seconds, int) or ttl_seconds < 0:
        raise ValueError("Cache TTL must be a non-negative integer.")
    normalized_entries = []
    for normalized_url, hostname in entries:
        if (
            not isinstance(normalized_url, str)
            or not normalized_url
            or len(normalized_url) > 2048
            or not isinstance(hostname, str)
            or not hostname
            or len(hostname) > 253
        ):
            raise ValueError("Invalid OpenPhish feed row.")
        normalized_entries.append((normalized_url, hostname))
    with connection(path) as conn:
        conn.execute("DELETE FROM feed_openphish")
        conn.executemany(
            "INSERT INTO feed_openphish (normalized_url, hostname) VALUES (?, ?)",
            normalized_entries,
        )
        conn.execute(
            """
            INSERT INTO feed_cache (provider, key, status, detail, fetched_at, ttl_seconds)
            VALUES (?, ?, 'not_listed', ?, ?, ?)
            ON CONFLICT(provider, key) DO UPDATE SET
                status = excluded.status,
                detail = excluded.detail,
                fetched_at = excluded.fetched_at,
                ttl_seconds = excluded.ttl_seconds
            """,
            (
                OPENPHISH_PROVIDER,
                OPENPHISH_FEED_KEY,
                OPENPHISH_TABLE_MARKER,
                fetched_at,
                ttl_seconds,
            ),
        )
        return len(normalized_entries)


def mark_openphish_feed_unavailable(fetched_at, ttl_seconds, path=None):
    set_feed_cache(
        OPENPHISH_PROVIDER,
        OPENPHISH_FEED_KEY,
        "unavailable",
        "unavailable",
        fetched_at,
        ttl_seconds,
        path=path,
    )


def openphish_url_exists(normalized_url, path=None):
    with connection(path) as conn:
        return conn.execute(
            "SELECT 1 FROM feed_openphish WHERE normalized_url = ? LIMIT 1",
            (normalized_url,),
        ).fetchone() is not None


def openphish_urls_for_host(hostname, path=None):
    with connection(path) as conn:
        rows = conn.execute(
            "SELECT normalized_url FROM feed_openphish WHERE hostname = ?",
            (hostname,),
        ).fetchall()
        return [row["normalized_url"] for row in rows]


def clear_cache(path=None):
    with connection(path) as conn:
        cursor = conn.execute("DELETE FROM feed_cache")
        conn.execute("DELETE FROM feed_openphish")
        return cursor.rowcount


def scan_stats(path=None):
    now = datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=6)).date().isoformat()
    with connection(path) as conn:
        total = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        per_tool = {
            row["tool"]: row["count"]
            for row in conn.execute(
                "SELECT tool, COUNT(*) AS count FROM scans GROUP BY tool"
            )
        }
        per_risk = {
            row["risk_level"]: row["count"]
            for row in conn.execute(
                "SELECT risk_level, COUNT(*) AS count FROM scans GROUP BY risk_level"
            )
        }
        average = conn.execute("SELECT AVG(score) FROM scans").fetchone()[0]
        daily = {
            row["day"]: row["count"]
            for row in conn.execute(
                "SELECT substr(created_at, 1, 10) AS day, COUNT(*) AS count "
                "FROM scans WHERE substr(created_at, 1, 10) >= ? GROUP BY day",
                (cutoff,),
            )
        }
    last_7_days = {
        (now.date() - timedelta(days=days)).isoformat(): 0
        for days in range(6, -1, -1)
    }
    last_7_days.update({day: count for day, count in daily.items() if day in last_7_days})
    return {
        "total": total,
        "by_tool": per_tool,
        "by_risk_level": per_risk,
        "average_score": round(average, 2) if average is not None else None,
        "last_7_days": last_7_days,
    }


def dashboard_stats(tool=None, days=30, path=None):
    """Return filtered dashboard aggregates and recent compact scan rows."""
    if tool is not None and tool not in ALLOWED_TOOLS:
        raise ValueError("Unsupported scan tool.")
    if days not in {7, 30, 90}:
        raise ValueError("Dashboard period must be 7, 30, or 90 days.")

    today = datetime.now(timezone.utc).date()
    start_date = today - timedelta(days=days - 1)
    clauses = ["created_at >= ?"]
    params = [f"{start_date.isoformat()}T00:00:00"]
    if tool is not None:
        clauses.append("tool = ?")
        params.append(tool)
    where_clause = " WHERE " + " AND ".join(clauses)

    posture_start = today - timedelta(days=6)
    posture_clauses = ["created_at >= ?"]
    posture_params = [f"{posture_start.isoformat()}T00:00:00"]
    if tool is not None:
        posture_clauses.append("tool = ?")
        posture_params.append(tool)
    posture_where = " WHERE " + " AND ".join(posture_clauses)

    with connection(path) as conn:
        total, average = conn.execute(
            "SELECT COUNT(*), AVG(score) FROM scans" + where_clause,
            params,
        ).fetchone()
        per_tool = {
            row["tool"]: row["count"]
            for row in conn.execute(
                "SELECT tool, COUNT(*) AS count FROM scans"
                + where_clause
                + " GROUP BY tool",
                params,
            )
        }
        per_risk = {
            row["risk_level"]: row["count"]
            for row in conn.execute(
                "SELECT risk_level, COUNT(*) AS count FROM scans"
                + where_clause
                + " GROUP BY risk_level",
                params,
            )
        }
        daily = {
            row["day"]: row["count"]
            for row in conn.execute(
                "SELECT substr(created_at, 1, 10) AS day, COUNT(*) AS count "
                "FROM scans"
                + where_clause
                + " GROUP BY day",
                params,
            )
        }
        recent = conn.execute(
            "SELECT id, tool, subject, score, risk_level, created_at FROM scans"
            + where_clause
            + " ORDER BY created_at DESC, id DESC LIMIT 10",
            params,
        ).fetchall()
        highest_risk = conn.execute(
            "SELECT id, tool, subject, score, risk_level, created_at FROM scans"
            + where_clause
            + " ORDER BY score DESC, created_at DESC, id DESC LIMIT 5",
            params,
        ).fetchall()
        filtered_summaries = conn.execute(
            "SELECT summary_json FROM scans" + where_clause,
            params,
        ).fetchall()
        high_risk_count = conn.execute(
            "SELECT COUNT(*) FROM scans"
            + posture_where
            + " AND risk_level = ?",
            posture_params + ["High"],
        ).fetchone()[0]
        posture_summaries = conn.execute(
            "SELECT summary_json FROM scans"
            + posture_where
            + " AND risk_level = ?",
            posture_params + ["High"],
        ).fetchall()
        critical_rows = conn.execute(
            """
            SELECT id, tool, subject, created_at, summary_json
            FROM scans
            WHERE created_at >= ?
              AND tool IN (?, ?)
            ORDER BY created_at DESC, id DESC
            """,
            [f"{posture_start.isoformat()}T00:00:00", "extension", "email"],
        ).fetchall()

    per_tool = {known_tool: per_tool.get(known_tool, 0) for known_tool in TOOL_ORDER}
    per_risk = {
        level: per_risk.get(level, 0)
        for level in ("Low", "Medium", "High")
    }
    activity = {
        (today - timedelta(days=offset)).isoformat(): 0
        for offset in range(days - 1, -1, -1)
    }
    activity.update({day: count for day, count in daily.items() if day in activity})
    finding_counts = Counter()
    for row in filtered_summaries:
        try:
            summary = json.loads(row["summary_json"])
        except (TypeError, ValueError):
            continue
        top_findings = summary.get("top_findings", []) if isinstance(summary, dict) else []
        if isinstance(top_findings, list):
            finding_counts.update({
                title for title in top_findings
                if isinstance(title, str) and title.strip()
            })

    posture_finding_counts = Counter()
    for row in posture_summaries:
        try:
            summary = json.loads(row["summary_json"])
        except (TypeError, ValueError):
            continue
        top_findings = summary.get("top_findings", []) if isinstance(summary, dict) else []
        if isinstance(top_findings, list):
            posture_finding_counts.update({
                title for title in top_findings
                if isinstance(title, str) and title.strip()
            })
    top_findings = [
        {"title": title, "count": count}
        for title, count in sorted(
            finding_counts.items(),
            key=lambda item: (-item[1], item[0].casefold()),
        )[:5]
    ]
    posture_top_finding = None
    if posture_finding_counts:
        title, count = sorted(
            posture_finding_counts.items(),
            key=lambda item: (-item[1], item[0].casefold()),
        )[0]
        posture_top_finding = {"title": title, "count": count}
    critical_alerts = []
    critical_alert_count = 0
    for row in critical_rows:
        try:
            summary = json.loads(row["summary_json"])
        except (TypeError, ValueError):
            continue
        alerts = summary.get("critical_alerts", []) if isinstance(summary, dict) else []
        if not isinstance(alerts, list):
            continue
        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            hostname = alert.get("hostname")
            finding_title = alert.get("finding_title")
            if not isinstance(hostname, str) or not isinstance(finding_title, str):
                continue
            if not hostname.strip() or not finding_title.strip():
                continue
            critical_alert_count += 1
            if len(critical_alerts) < 10:
                critical_alerts.append({
                    "scan_id": row["id"],
                    "tool": row["tool"],
                    "subject": row["subject"],
                    "created_at": row["created_at"],
                    "hostname": hostname[:253],
                    "finding_title": finding_title[:200],
                })
    return {
        "total": total,
        "by_tool": per_tool,
        "by_risk_level": per_risk,
        "average_score": round(average, 2) if average is not None else None,
        "activity": activity,
        "days": days,
        "start_date": start_date.isoformat(),
        "recent_scans": [dict(row) for row in recent],
        "top_findings": top_findings,
        "highest_risk_scans": [dict(row) for row in highest_risk],
        "high_risk_last_7_days": high_risk_count,
        "posture_top_finding": posture_top_finding,
        "critical_alert_count": critical_alert_count,
        "critical_alerts": critical_alerts,
    }
