"""Compare an extension with the last version we saw, because updates are how most real attacks happen.

A trusted extension is sold or hijacked, then an update adds a powerful permission or a new
server. Looking at one version alone cannot see that; comparing two can.
"""
import hashlib
import json
import re
from datetime import datetime, timezone

import database

HIGH_PERMS = {"cookies", "history", "webRequest", "webRequestBlocking", "declarativeNetRequest", "debugger",
              "nativeMessaging", "management", "proxy", "tabCapture", "desktopCapture", "clipboardRead",
              "browsingData", "pageCapture", "downloads"}
BROAD = {"<all_urls>", "*://*/*", "http://*/*", "https://*/*"}
ID_RE = re.compile(r"^[a-p]{32}$")


def _vkey(version):
    return tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.\-]", str(version or "0"))[:6])


def snapshot(manifest, package_scan=None, blob=None):
    perms = sorted({p for p in manifest.get("permissions", []) or [] if isinstance(p, str)})
    hosts = sorted({h for h in manifest.get("host_permissions", []) or [] if isinstance(h, str)})
    matches = sorted({m for c in manifest.get("content_scripts", []) or [] if isinstance(c, dict)
                      for m in c.get("matches", []) or [] if isinstance(m, str)})
    contacted = sorted((package_scan or {}).get("all_hosts", []))[:200]
    third = sorted(((package_scan or {}).get("dataflow") or {}).get("third_party_hosts", []))
    code_hash = hashlib.sha256(blob).hexdigest() if blob else hashlib.sha256(
        json.dumps([perms, hosts, matches, contacted], sort_keys=True).encode()).hexdigest()
    return {"version": str(manifest.get("version", "")), "permissions": perms, "hosts": hosts,
            "content_matches": matches, "optional": sorted({p for p in manifest.get("optional_permissions", []) or [] if isinstance(p, str)}),
            "contacted_hosts": contacted, "third_party_hosts": third, "code_hash": code_hash,
            "has_code": package_scan is not None}


def _last(extension_id, path):
    with database.connection(path) as conn:
        rows = conn.execute("SELECT version, seen_at, code_hash, snapshot_json FROM ext_versions WHERE extension_id = ? ORDER BY id DESC LIMIT 20",
                            (extension_id,)).fetchall()
    out = []
    for version, seen_at, code_hash, snap in rows:
        try:
            data = json.loads(snap)
        except ValueError:
            continue
        data["seen_at"] = seen_at
        out.append(data)
    return out


def diff(previous, current):
    """Return {changes, points}. `previous` is an older snapshot dict or None."""
    if not previous:
        return {"first_seen": True, "changes": [], "points": 0, "previous_version": None}
    changes = []

    def add(title, points, text):
        changes.append({"title": title, "points": points, "text": text,
                        "severity": "High" if points >= 25 else "Medium" if points >= 10 else "Low"})

    new_perms = sorted(set(current["permissions"]) - set(previous["permissions"]))
    risky_new = [p for p in new_perms if p in HIGH_PERMS]
    if risky_new:
        add("Update added powerful permissions", 30, "New since the last version we saw: " + ", ".join(risky_new) + ". An update that suddenly needs these deserves a closer look.")
    other_new = [p for p in new_perms if p not in HIGH_PERMS]
    if other_new:
        add("Update added permissions", min(12, 4 * len(other_new)), "New: " + ", ".join(other_new[:6]) + ".")
    new_hosts = sorted(set(current["hosts"]) - set(previous["hosts"]))
    broad_new = [h for h in new_hosts if h in BROAD]
    if broad_new:
        add("Update now reaches every website", 30, "It previously did not ask for access to all sites; this version does.")
    elif new_hosts:
        add("Update added site access", min(12, 4 * len(new_hosts)), "New sites: " + ", ".join(new_hosts[:4]) + ".")
    new_matches = sorted((set(current["content_matches"]) - set(previous["content_matches"])) & BROAD)
    if new_matches and not broad_new:
        add("Update injects scripts into every website", 25, "A content script now runs on all pages.")
    if current.get("has_code") and previous.get("has_code"):
        new_third = sorted(set(current["third_party_hosts"]) - set(previous["third_party_hosts"]))
        if new_third:
            add("Update talks to new third-party servers", 20, "Newly contacted: " + ", ".join(new_third[:4]) + ".")
        gone = sorted(set(previous["third_party_hosts"]) - set(current["third_party_hosts"]))
    if current["version"] == previous["version"] and current["code_hash"] != previous["code_hash"]:
        add("Same version number, different code", 30, "The package changed without a version bump. Legitimate publishers almost always raise the version.")
    elif previous["version"] and _vkey(current["version"]) < _vkey(previous["version"]):
        add("Version number went backwards", 10, f"Last seen {previous['version']}, now {current['version']}.")
    return {"first_seen": False, "changes": changes, "points": min(50, sum(c["points"] for c in changes)),
            "previous_version": previous["version"], "previous_seen": previous.get("seen_at", "")[:10]}


def record_and_diff(extension_id, manifest, package_scan=None, blob=None, path=None):
    """Save this snapshot and compare with the most recent different one. Returns the diff dict."""
    if not ID_RE.match(extension_id or ""):
        return None
    snap = snapshot(manifest, package_scan, blob)
    history = _last(extension_id, path)
    # compare with the newest snapshot that is not identical to this one
    previous = next((h for h in history if (h["version"], h["code_hash"]) != (snap["version"], snap["code_hash"])), None)
    already = any((h["version"], h["code_hash"]) == (snap["version"], snap["code_hash"]) for h in history)
    if not already:
        with database.connection(path) as conn:
            conn.execute("INSERT OR IGNORE INTO ext_versions (extension_id, version, seen_at, code_hash, snapshot_json) VALUES (?,?,?,?,?)",
                         (extension_id, snap["version"][:40], datetime.now(timezone.utc).isoformat(), snap["code_hash"],
                          json.dumps(snap, separators=(",", ":"))))
    result = diff(previous, snap)
    result["versions_seen"] = len(history) + (0 if already else 1)
    return result
