"""Turn one extension (manifest + optional package scan + optional store record) into numbers.

The same feature vector is used three ways:
  * the collector writes it to disk for every extension in a labelled dataset,
  * the evaluation tool measures which features separate malicious from benign,
  * a model trained on it can later give a calibrated probability.
Missing evidence is recorded explicitly (``*_known`` = 0) instead of being guessed.
"""
import math
from datetime import datetime, timezone

import analyzer
import extension_scanner as es

RULE_IDS = [r[0] for r in es.RULES] + ["bundled_binary", "risky_hosts", "dataflow_exfil"]
SENSITIVE_PERMS = {"cookies", "history", "webRequest", "webRequestBlocking", "declarativeNetRequest", "debugger",
                   "nativeMessaging", "management", "proxy", "tabCapture", "desktopCapture", "clipboardRead",
                   "downloads", "browsingData", "privacy", "pageCapture", "scripting", "webNavigation"}
BROAD_HOSTS = ("<all_urls>", "*://*/*", "http://*/*", "https://*/*")


def _all_urls(values):
    return any(isinstance(v, str) and v in BROAD_HOSTS for v in values or [])


def feature_names():
    return list(features({"manifest_version": 3, "name": "x", "version": "1"}).keys())


def features(manifest, package_scan=None, store=None, now=None):
    now = now or datetime.now(timezone.utc)
    analysis = analyzer.analyze_manifest(manifest)
    rows = analysis["required_rows"]
    perms = {r["permission"] for r in rows}
    hosts = list(manifest.get("host_permissions", []) or [])
    cs = [c for c in (manifest.get("content_scripts") or []) if isinstance(c, dict)]
    cs_matches = [m for c in cs for m in (c.get("matches") or [])]
    csp = manifest.get("content_security_policy")
    csp_text = csp if isinstance(csp, str) else " ".join(str(v) for v in (csp or {}).values()) if isinstance(csp, dict) else ""
    f = {
        # --- capability (manifest) ---
        "rule_score": float(analysis["score"]),
        "n_perm_high": float(sum(r["risk"] == "High" for r in rows)),
        "n_perm_medium": float(sum(r["risk"] == "Medium" for r in rows)),
        "n_perm_total": float(len(rows)),
        "n_sensitive_perms": float(len(perms & SENSITIVE_PERMS)),
        "all_urls_host": float(_all_urls(hosts) or _all_urls(manifest.get("permissions"))),
        "all_urls_content_script": float(_all_urls(cs_matches)),
        "n_content_scripts": float(len(cs)),
        "runs_at_document_start": float(any(c.get("run_at") == "document_start" for c in cs)),
        "all_frames": float(any(c.get("all_frames") for c in cs)),
        "has_cookies": float("cookies" in perms),
        "has_webrequest": float(bool(perms & {"webRequest", "webRequestBlocking"})),
        "has_history": float("history" in perms),
        "has_native_messaging": float("nativeMessaging" in perms),
        "has_management": float("management" in perms),
        "has_debugger": float("debugger" in perms),
        "has_proxy": float("proxy" in perms),
        "n_optional_perms": float(len(manifest.get("optional_permissions", []) or [])),
        "externally_connectable": float(bool(manifest.get("externally_connectable"))),
        "unsafe_eval_csp": float("unsafe-eval" in csp_text),
        "no_update_url_or_custom": float(bool(manifest.get("update_url")) and "google.com" not in str(manifest.get("update_url"))),
        "n_war_all": float(sum(1 for w in (manifest.get("web_accessible_resources") or []) if isinstance(w, dict) and any(m in BROAD_HOSTS for m in (w.get("matches") or [])))),
        "has_description": float(bool(manifest.get("description"))),
    }
    # --- behaviour (package code), only when a package was scanned ---
    f["code_known"] = float(package_scan is not None)
    ids = set()
    flows = third = 0
    files = minified = n_hosts = 0
    dynamic = 0
    if package_scan is not None:
        ids = {x["id"] for x in package_scan["findings"]}
        df = package_scan.get("dataflow") or {}
        flows, third, dynamic = df.get("flow_count", 0), len(df.get("third_party_hosts", [])), df.get("dynamic_sink_files", 0)
        files, minified = package_scan.get("files_scanned", 0), package_scan.get("minified_files", 0)
        n_hosts = len(package_scan.get("all_hosts", []))
        f["code_points"] = float(package_scan.get("points", 0))
    else:
        f["code_points"] = 0.0
    for rid in RULE_IDS:
        f["code_" + rid] = float(rid in ids)
    f.update({"dataflow_flows": float(flows), "third_party_hosts": float(third), "dynamic_sink_files": float(dynamic),
              "files_scanned": float(files), "minified_files": float(minified), "contacted_hosts": float(n_hosts)})
    # --- trust (store record) ---
    f["store_known"] = float(bool(store))
    users = (store or {}).get("users")
    f["log_users"] = math.log10(users + 1) if isinstance(users, (int, float)) else 0.0
    f["rating"] = float((store or {}).get("rating") or 0.0)
    f["rating_count_log"] = math.log10(((store or {}).get("rating_count") or 0) + 1)
    age = 0.0
    upd = (store or {}).get("updated")
    if upd:
        try:
            age = max(0.0, (now - datetime.fromisoformat(upd).replace(tzinfo=timezone.utc)).days)
        except ValueError:
            pass
    f["days_since_update"] = float(age)
    f["featured"] = float(bool((store or {}).get("featured")))
    f["established_publisher"] = float(bool((store or {}).get("established")))
    return f
