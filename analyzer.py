"""Manifest validation, permission extraction, and transparent risk scoring."""

import os
import re
from abc import ABC, abstractmethod
from datetime import datetime, timezone

from risk_rules import (
    COMBINATION_RULES,
    MANIFEST_SIGNAL_RULES,
    PURPOSE_PROFILES,
    RISK_POINTS,
    api_rule,
    host_rule,
    is_valid_host_pattern,
)


class ManifestError(ValueError):
    pass


class PermissionJudgement(ABC):
    @abstractmethod
    def judge(self, permissions, description):
        """Judge only the declared permission names and description."""


def _optional_judgement(permissions, description, judgement_hook):
    enabled = os.environ.get(
        "EXTENSIONGUARD_LLM_JUDGEMENT", ""
    ).strip().lower() in {"1", "true", "yes", "on"}
    if not enabled or judgement_hook is None:
        return None
    return judgement_hook.judge(list(permissions), description)


CATEGORY_NAMES = (
    "Browsing Access",
    "User Data Access",
    "Network Access",
    "Browser Management",
    "Host / Website Access",
    "Device / System Access",
    "Other Permissions",
)

CATEGORY_PERMISSIONS = {
    "Browsing Access": {"tabs", "history", "activeTab", "webNavigation", "topSites"},
    "User Data Access": {
        "cookies", "storage", "clipboardRead", "clipboardWrite",
        "identity", "identity.email",
    },
    "Network Access": {
        "webRequest", "webRequestBlocking", "proxy", "declarativeNetRequestFeedback",
        "declarativeNetRequest", "declarativeNetRequestWithHostAccess",
    },
    "Browser Management": {
        "management", "debugger", "downloads", "bookmarks", "downloads.open",
        "privacy", "contentSettings", "sessions", "browsingData", "sidePanel",
        "contextMenus", "idle", "power", "tabGroups", "readingList", "search",
        "background",
    },
    "Device / System Access": {
        "desktopCapture", "tabCapture", "nativeMessaging",
        "system.cpu", "system.memory", "system.storage", "pageCapture",
        "geolocation", "tts", "unlimitedStorage", "webAuthenticationProxy",
    },
}
PURPOSE_PROFILE_ALIASES = {
    "productivity": "productivity_notes",
    "security": "security_monitoring",
}


def _string_list(value, field_name):
    if value is None:
        return []
    if not isinstance(value, list):
        raise ManifestError(f'"{field_name}" must be a JSON array.')
    if any(not isinstance(item, str) or not item.strip() for item in value):
        raise ManifestError(f'Every item in "{field_name}" must be a non-empty string.')
    return list(dict.fromkeys(item.strip() for item in value))


def validate_manifest(manifest):
    if not isinstance(manifest, dict):
        raise ManifestError("The manifest must be a JSON object.")
    if manifest.get("manifest_version") != 3:
        raise ManifestError("This analyzer targets Chrome Manifest V3. Set manifest_version to 3.")
    name = manifest.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ManifestError('A valid manifest must contain a non-empty "name".')
    version = manifest.get("version", "Not specified")
    if not isinstance(version, str) or not version.strip():
        raise ManifestError('"version" must be a non-empty string when provided.')
    description = manifest.get("description", "")
    if not isinstance(description, str):
        raise ManifestError('"description" must be a string when provided.')
    if len(description) > 1000:
        raise ManifestError('"description" must not exceed 1000 characters.')
    for field in ("permissions", "host_permissions", "optional_permissions", "optional_host_permissions"):
        if field in manifest:
            _string_list(manifest[field], field)
    for field in ("host_permissions", "optional_host_permissions"):
        for pattern in _string_list(manifest.get(field, []), field):
            if not is_valid_host_pattern(pattern):
                raise ManifestError(
                    f'Invalid host permission pattern "{pattern}" in "{field}". '
                    "Use a Chrome match pattern such as https://example.com/*, "
                    "https://*.example.com/*, or <all_urls>."
                )

    content_scripts = manifest.get("content_scripts", [])
    if not isinstance(content_scripts, list) or any(
        not isinstance(item, dict) for item in content_scripts
    ):
        raise ManifestError('"content_scripts" must be an array of objects.')
    for script in content_scripts:
        if "matches" in script:
            for pattern in _string_list(script["matches"], "content_scripts.matches"):
                if not is_valid_host_pattern(pattern):
                    raise ManifestError(
                        f'Invalid content script match pattern "{pattern}".'
                    )

    externally_connectable = manifest.get("externally_connectable", {})
    if not isinstance(externally_connectable, dict):
        raise ManifestError('"externally_connectable" must be an object.')
    for field in ("matches", "ids"):
        if field in externally_connectable:
            _string_list(externally_connectable[field], f"externally_connectable.{field}")
    for pattern in _string_list(
        externally_connectable.get("matches", []),
        "externally_connectable.matches",
    ):
        if not is_valid_host_pattern(pattern):
            raise ManifestError(f'Invalid externally_connectable match pattern "{pattern}".')

    web_resources = manifest.get("web_accessible_resources", [])
    if not isinstance(web_resources, list) or any(
        not isinstance(item, dict) for item in web_resources
    ):
        raise ManifestError('"web_accessible_resources" must be an array of objects.')
    for resource_group in web_resources:
        for field in ("resources", "matches", "extension_ids"):
            if field in resource_group:
                _string_list(
                    resource_group[field],
                    f"web_accessible_resources.{field}",
                )
        for pattern in _string_list(
            resource_group.get("matches", []),
            "web_accessible_resources.matches",
        ):
            if not is_valid_host_pattern(pattern):
                raise ManifestError(
                    f'Invalid web-accessible resource match pattern "{pattern}".'
                )

    policy = manifest.get("content_security_policy")
    if policy is not None:
        if not isinstance(policy, dict):
            raise ManifestError('"content_security_policy" must be an object in Manifest V3.')
        extension_policy = policy.get("extension_pages")
        if extension_policy is not None and not isinstance(extension_policy, str):
            raise ManifestError('"content_security_policy.extension_pages" must be a string.')

    update_url = manifest.get("update_url")
    if update_url is not None and not isinstance(update_url, str):
        raise ManifestError('"update_url" must be a string when provided.')
    return manifest


def _api_category(permission):
    for category, permissions in CATEGORY_PERMISSIONS.items():
        if permission in permissions:
            return category
    return "Other Permissions"


def _broad_match_pattern(pattern):
    normalized = pattern.strip().lower()
    if normalized in {"<all_urls>", "*://*/*", "http://*/*", "https://*/*"}:
        return True
    return False


def _sensitive_script_hosts(content_scripts):
    """Protected-service domains that a content-script match pattern covers (not shared hosting, not lookalikes)."""
    import lookalike_checker as lc
    protected = {d for site in lc.load_protected_sites() for d in site["domains"]}
    hits = set()
    for script in content_scripts if isinstance(content_scripts, list) else []:
        if not isinstance(script, dict):
            continue
        for pattern in script.get("matches", []) or []:
            if not isinstance(pattern, str) or "://" not in pattern:
                continue
            host = pattern.split("://", 1)[1].split("/", 1)[0].lstrip("*").lstrip(".").lower()
            if not host or host == "*":
                continue
            for domain in protected:
                if host == domain or host.endswith("." + domain):
                    hits.add(domain)
    return sorted(hits)


def _manifest_signals(manifest):
    signals = []
    content_scripts = manifest.get("content_scripts", [])
    if any(
        _broad_match_pattern(pattern)
        for script in content_scripts if isinstance(script, dict)
        for pattern in script.get("matches", [])
        if isinstance(pattern, str)
    ):
        signals.append(dict(MANIFEST_SIGNAL_RULES["broad_content_scripts"], id="broad_content_scripts"))

    sensitive = _sensitive_script_hosts(content_scripts)
    if sensitive:
        signals.append(dict(
            MANIFEST_SIGNAL_RULES["sensitive_site_scripts"],
            id="sensitive_site_scripts",
            description=MANIFEST_SIGNAL_RULES["sensitive_site_scripts"]["description"]
            + " Matched: " + ", ".join(sensitive[:4]) + ".",
        ))

    external = manifest.get("externally_connectable", {})
    if isinstance(external, dict):
        external_ids = external.get("ids", [])
        external_matches = external.get("matches", [])
        if "*" in external_ids:
            signals.append(dict(MANIFEST_SIGNAL_RULES["wildcard_extension_ids"], id="wildcard_extension_ids"))
        if any(_broad_match_pattern(pattern) for pattern in external_matches if isinstance(pattern, str)):
            signals.append(dict(
                MANIFEST_SIGNAL_RULES["broad_external_connectivity"],
                id="broad_external_connectivity",
            ))

    resources = manifest.get("web_accessible_resources", [])
    if any(
        _broad_match_pattern(pattern)
        for group in resources if isinstance(group, dict)
        for pattern in group.get("matches", [])
        if isinstance(pattern, str)
    ):
        signals.append(dict(MANIFEST_SIGNAL_RULES["broad_web_resources"], id="broad_web_resources"))

    policy = manifest.get("content_security_policy", {})
    extension_policy = (
        policy.get("extension_pages", "")
        if isinstance(policy, dict)
        else ""
    )
    if re.search(r"\bunsafe-eval\b|(?:^|[\s;])http:|script-src[^;]*\*", extension_policy, re.IGNORECASE):
        signals.append(dict(MANIFEST_SIGNAL_RULES["weak_extension_csp"], id="weak_extension_csp"))

    update_url = manifest.get("update_url", "").strip().lower()
    expected_update = "https://clients2.google.com/service/update2/crx"
    if update_url and update_url.rstrip("/") != expected_update:
        signals.append(dict(MANIFEST_SIGNAL_RULES["custom_update_url"], id="custom_update_url"))
    return signals


def _combination_findings(required_rows):
    permissions = {
        row["permission"] for row in required_rows
        if row["category"] != "Host / Website Access"
    }
    broad_host_access = any(
        row["category"] == "Host / Website Access"
        and (row["risk"] in {"Medium", "High"} or _broad_match_pattern(row["permission"]))
        for row in required_rows
    )
    findings = []
    for rule in COMBINATION_RULES:
        present = permissions.intersection(rule["permissions"])
        if not present:
            continue
        if rule.get("all_permissions") and present != rule["permissions"]:
            continue
        if rule["requires_broad_host"] and not broad_host_access:
            continue
        findings.append({
            "id": rule["id"],
            "title": rule["title"],
            "severity": rule["severity"],
            "points": rule["points"],
            "description": rule["description"],
            "matched_permissions": sorted(present),
            "mitre_tag": rule.get("mitre_tag"),
            "mitre_name": rule.get("mitre_name"),
        })
    return findings


def _purpose_profile(manifest, declared_purpose):
    if declared_purpose is not None and not isinstance(declared_purpose, str):
        raise ManifestError("Choose a supported purpose profile or leave purpose on auto-detect.")
    declared_purpose = PURPOSE_PROFILE_ALIASES.get(
        declared_purpose, declared_purpose
    )
    if declared_purpose is None or declared_purpose in {"", "auto"}:
        text = f'{manifest.get("name", "")} {manifest.get("description", "")}'.casefold()
        scores = []
        for key, profile in PURPOSE_PROFILES.items():
            if key == "general":
                continue
            score = sum(
                1 + 0.25 * keyword.count(" ")
                for keyword in profile["keywords"]
                if keyword in text
            )
            if score:
                scores.append((score, key))
        if scores:
            confidence, key = max(scores, key=lambda item: item[0])
            return key, "inferred", "high" if confidence >= 2 else "medium"
        return "general", "unspecified", "low"
    if declared_purpose not in PURPOSE_PROFILES:
        raise ManifestError("Choose a supported purpose profile or leave purpose on auto-detect.")
    return declared_purpose, "declared", "explicit"


def _purpose_assessment(manifest, required_rows, declared_purpose, optional_rows=None):
    key, source, confidence = _purpose_profile(manifest, declared_purpose)
    profile = PURPOSE_PROFILES.get(key)
    if profile is None:
        raise ManifestError("Choose a supported purpose profile or leave purpose on auto-detect.")

    expected = profile["expected_permissions"]
    plausible = profile["plausible_permissions"]
    all_rows = required_rows + (optional_rows or [])
    required_api = {
        row["permission"] for row in required_rows
        if row["category"] != "Host / Website Access"
    }
    required_hosts = [
        row for row in required_rows
        if row["category"] == "Host / Website Access"
    ]
    matched = sorted(required_api.intersection(expected))
    mismatch_permissions = (
        [] if key == "general" else sorted(required_api - expected)
    )
    if key != "general" and required_hosts and not profile["expected_host_access"] and any(
        row["risk"] == "High" for row in required_hosts
    ):
        mismatch_permissions.append("broad host access")

    fit_by_permission = {}
    unexpected = []
    for row in all_rows:
        permission = row["permission"]
        if key == "general":
            fit, reason = "Plausible", "No specific purpose was selected; compare this access with the extension's actual features."
        elif row["category"] == "Host / Website Access":
            if profile["expected_host_access"] and row["risk"] == "Low":
                fit, reason = "Expected", "Narrow site access can support the declared purpose."
            elif profile["expected_host_access"]:
                fit, reason = "Plausible", "Site access can support this purpose, but the requested scope should be minimized."
            else:
                fit, reason = "Unexpected", "Website access is not commonly needed for the declared purpose."
        elif permission in expected:
            fit, reason = "Expected", "Commonly needed for the declared purpose."
        elif permission in plausible:
            fit, reason = "Plausible", "May support this purpose depending on the extension's specific features."
        else:
            fit, reason = "Unexpected", "Not commonly needed for the declared purpose; ask the publisher to justify it."
            unexpected.append(permission)
        fit_by_permission[permission] = {
            "permission": permission,
            "fit": fit,
            "reason": reason,
        }
    findings = []
    penalty = min(len(mismatch_permissions) * 5, 15)
    if penalty:
        findings.append({
            "id": "purpose_permission_mismatch",
            "title": f"Requested access does not clearly match the {profile['label'].lower()} purpose",
            "severity": "Medium" if penalty < 15 else "High",
            "points": penalty,
            "description": (
                "Some required permissions are not commonly needed for the selected or inferred purpose. "
                "This is a review prompt, not proof of misuse."
            ),
            "unexpected_permissions": mismatch_permissions,
        })
    bonus = min(10, len(matched) * 2) if source == "declared" else 0
    permission_fits = [fit_by_permission[row["permission"]] for row in all_rows]
    permission_count = len(all_rows)
    unnecessary_count = sum(
        value["fit"] == "Unexpected"
        for value in permission_fits
    )
    return {
        "id": key,
        "label": profile["label"],
        "source": source,
        "confidence": confidence,
        "expected_permissions": sorted(expected),
        "matched_permissions": matched,
        "unexpected_permissions": unexpected,
        "permission_fit": permission_fits,
        "fit_summary": (
            f"{unnecessary_count} of {permission_count} permissions look unnecessary for this purpose"
        ),
        "heuristic_note": (
            "This is a heuristic based on the declared category, not on code behaviour."
        ),
        "bonus": bonus,
        "findings": findings,
    }


def _permission_rows(api_permissions, host_permissions):
    rows = []
    for permission in api_permissions:
        rule = api_rule(permission)
        rows.append({
            "permission": permission,
            "category": _api_category(permission),
            "risk": rule["risk"],
            "explanation": rule["explanation"],
            "concern": rule["concern"],
            "points": RISK_POINTS.get(rule["risk"], 0),
        })
    for pattern in host_permissions:
        rule = host_rule(pattern)
        rows.append({
            "permission": pattern,
            "category": "Host / Website Access",
            "risk": rule["risk"],
            "explanation": rule["explanation"],
            "concern": rule["concern"],
            "points": rule["points"],
        })
    return rows


def _recommendations(required_rows, optional_rows):
    detected = {row["permission"] for row in required_rows}
    optional = {row["permission"] for row in optional_rows}
    all_detected = detected | optional
    recommendations = []
    tailored = (
        ("<all_urls>", "The <all_urls> host pattern can request access to every website. Replace it with specific domains if the extension does not need broad access."),
        ("history", "The history permission can expose browsing activity. Confirm it is essential and explain its use clearly to users."),
        ("cookies", "The cookies permission can expose or modify website cookies, including session-related data. Restrict host access to only the sites required."),
        ("tabs", "The tabs permission can reveal tab details such as URLs. Use activeTab when temporary, user-initiated access is sufficient."),
        ("downloads", "The downloads permission can monitor and manage downloaded files. Keep actions user-initiated and document why this access is needed."),
        ("webRequest", "Review network-request access carefully; limit it to the request inspection needed for the extension's stated feature."),
        ("scripting", "Limit script injection to specific sites and trigger it only when required by the user-facing feature."),
        ("debugger", "The debugger permission is highly powerful. Verify the publisher and require a clear, narrowly scoped use case."),
        ("management", "The management permission can inspect or affect other extensions. Confirm that these capabilities are central to the extension's purpose."),
        ("storage", "Avoid storing sensitive information in extension storage unless necessary, and minimize retention."),
        ("activeTab", "Use the temporary active-tab grant only after a clear user action, and avoid retaining page data."),
    )
    for permission, recommendation in tailored:
        if permission in all_detected:
            recommendations.append(recommendation)
    broad_hosts = [
        row for row in required_rows + optional_rows
        if row["category"] == "Host / Website Access"
        and row["permission"] != "<all_urls>"
        and row["risk"] == "High"
    ]
    if broad_hosts:
        recommendations.append("Broad wildcard website access can expose information across unrelated sites. Narrow it to the exact domains the extension needs.")
    if any(row["risk"] == "Unclassified" for row in required_rows + optional_rows):
        recommendations.append("Look up each unclassified permission in the official Chrome Extensions API documentation before granting it.")
    if optional_rows:
        recommendations.append("Optional permissions are excluded from the score because they are not assumed to be granted; request each only when its feature is used.")
    if not recommendations:
        recommendations.append("No permission-specific concerns were identified by the current rules. Compare the declared access with the extension's purpose and publisher.")
    return list(dict.fromkeys(recommendations))


def analyze_manifest(manifest, purpose_profile=None, judgement_hook=None):
    validate_manifest(manifest)

    required_api = _string_list(manifest.get("permissions", []), "permissions")
    required_hosts = _string_list(manifest.get("host_permissions", []), "host_permissions")
    optional_api = _string_list(manifest.get("optional_permissions", []), "optional_permissions")
    optional_hosts = _string_list(manifest.get("optional_host_permissions", []), "optional_host_permissions")

    required_rows = _permission_rows(required_api, required_hosts)
    optional_rows = _permission_rows(optional_api, optional_hosts)
    combinations = _combination_findings(required_rows)
    manifest_signals = _manifest_signals(manifest)
    purpose = _purpose_assessment(
        manifest, required_rows, purpose_profile, optional_rows
    )
    fit_by_permission = {
        row["permission"]: row
        for row in purpose["permission_fit"]
    }
    for row in required_rows + optional_rows:
        fit = fit_by_permission[row["permission"]]
        row["purpose_fit"] = fit["fit"]
        row["purpose_reason"] = fit["reason"]
    findings = combinations + manifest_signals + purpose["findings"]
    permission_points = sum(row["points"] for row in required_rows)
    combination_points = sum(item["points"] for item in combinations)
    manifest_points = sum(item["points"] for item in manifest_signals)
    purpose_penalty = sum(item["points"] for item in purpose["findings"])
    uncapped_score = (
        permission_points
        + combination_points
        + manifest_points
        + purpose_penalty
        - purpose["bonus"]
    )
    score = min(100, max(0, uncapped_score))
    risk_level = "Low" if score <= 30 else "Medium" if score <= 60 else "High"
    counts = {
        "required": len(required_rows),
        "optional": len(optional_rows),
        "high": sum(row["risk"] == "High" for row in required_rows),
        "medium": sum(row["risk"] == "Medium" for row in required_rows),
        "low": sum(row["risk"] == "Low" for row in required_rows),
        "unclassified": sum(row["risk"] == "Unclassified" for row in required_rows),
        "combinations": len(combinations),
        "manifest_signals": len(manifest_signals),
        "purpose_warnings": len(purpose["findings"]),
    }
    categories = {
        category: {
            "required": [row for row in required_rows if row["category"] == category],
            "optional": [row for row in optional_rows if row["category"] == category],
        }
        for category in CATEGORY_NAMES
    }
    recommendations = _recommendations(required_rows, optional_rows)
    if combinations:
        recommendations.append(
            "Review the combined capabilities identified below; individually common permissions can create greater exposure when used together."
        )
    if manifest_signals:
        recommendations.append(
            "Review broad content-script, external-connection, resource-exposure, policy, or update settings before installing."
        )
    if purpose["findings"]:
        recommendations.append(
            "Compare each requested permission with the selected or inferred purpose and remove access that is not necessary."
        )
    permission_names = [row["permission"] for row in required_rows + optional_rows]
    optional_judgement = _optional_judgement(
        permission_names,
        manifest.get("description", "").strip(),
        judgement_hook,
    )
    return {
        "name": manifest["name"].strip(),
        "description": manifest.get("description", "").strip(),
        "manifest_version": manifest["manifest_version"],
        "version": manifest.get("version", "Not specified"),
        "score": score,
        "risk_level": risk_level,
        "required_rows": required_rows,
        "optional_rows": optional_rows,
        "categories": categories,
        "counts": counts,
        "combinations": combinations,
        "manifest_signals": manifest_signals,
        "purpose": purpose,
        "optional_judgement": optional_judgement,
        "findings": sorted(
            findings,
            key=lambda item: (-item["points"], item["title"]),
        ),
        "score_breakdown": {
            "permission_points": permission_points,
            "combination_points": combination_points,
            "manifest_points": manifest_points,
            "purpose_penalty": purpose_penalty,
            "purpose_bonus": purpose["bonus"],
            "uncapped_score": uncapped_score,
            "total": score,
        },
        "recommendations": recommendations,
        "has_unclassified": counts["unclassified"] > 0,
        "total_rows": len(required_rows) + len(optional_rows),
        "analyzed_at": datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z"),
        "source_manifest": manifest,
    }
