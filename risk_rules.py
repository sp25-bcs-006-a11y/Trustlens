
"""Editable permission risk rules for the prototype analyzer."""

import json
import os
import re

RISK_POINTS = {"Low": 5, "Medium": 15, "High": 25}
DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")

_HOST_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST_PATTERN = re.compile(
    rf"^(?P<scheme>https?|\*)://(?P<host>\*|(?:\*\.)?{_HOST_LABEL}(?:\.{_HOST_LABEL})*)/(?P<path>[^?#\s]*)$",
    re.IGNORECASE,
)

API_PERMISSION_RULES = {
    "cookies": {
        "risk": "High",
        "explanation": "Can read or modify cookies for websites the extension can access.",
        "concern": "Cookies may contain session identifiers and other sensitive account data."
    },
    "history": {
        "risk": "High",
        "explanation": "Can access the user's browsing history.",
        "concern": "Browsing history can reveal personal interests, habits, and sensitive activity."
    },
    "debugger": {
        "risk": "High",
        "explanation": "Can attach to tabs and use Chrome's debugging capabilities.",
        "concern": "Powerful debugging access can expose page contents and allow extensive inspection."
    },
    "management": {
        "risk": "High",
        "explanation": "Can manage information about installed extensions and themes.",
        "concern": "May expose installed-extension details and enable sensitive extension-management actions."
    },
    "nativeMessaging": {
        "risk": "High",
        "explanation": "Can exchange messages with installed native applications.",
        "concern": "Native applications can have access beyond the browser sandbox."
    },
    "privacy": {
        "risk": "High",
        "explanation": "Can read or modify browser privacy-related settings.",
        "concern": "Changes can affect tracking protection, network behavior, and user privacy."
    },
    "clipboardRead": {
        "risk": "High",
        "explanation": "Can read clipboard data when browser permission requirements are met.",
        "concern": "Clipboard contents can include private messages, tokens, or copied passwords."
    },
    "clipboardWrite": {
        "risk": "Medium",
        "explanation": "Can write data to the clipboard.",
        "concern": "Unexpected clipboard changes can misdirect copied links or other user actions."
    },
    "tabCapture": {
        "risk": "High",
        "explanation": "Can capture the contents of browser tabs after the required user action.",
        "concern": "Captured tab content may include private or authenticated information."
    },
    "desktopCapture": {
        "risk": "High",
        "explanation": "Can request access to screen, window, or tab capture.",
        "concern": "Screen capture can reveal sensitive information outside the current page."
    },
    "identity": {
        "risk": "Medium",
        "explanation": "Can use browser identity and authentication flows.",
        "concern": "Authentication capabilities should match the extension's stated sign-in feature."
    },
    "identity.email": {
        "risk": "High",
        "explanation": "Can access the signed-in user's primary email address through the identity API.",
        "concern": "An account identifier is personal information and should be necessary for the feature."
    },
    "webNavigation": {
        "risk": "Medium",
        "explanation": "Can observe browser navigation events.",
        "concern": "Navigation activity can reveal which sites the user visits."
    },
    "webRequestBlocking": {
        "risk": "High",
        "explanation": "Requests blocking access to browser network-request events where supported.",
        "concern": "Request interception can expose browsing behavior and alter site traffic."
    },
    "declarativeNetRequest": {
        "risk": "Medium",
        "explanation": "Can register declarative rules that block or modify network requests.",
        "concern": "Rules can affect site behavior and should be limited to the extension's stated function."
    },
    "declarativeNetRequestWithHostAccess": {
        "risk": "High",
        "explanation": "Can apply declarative network rules with host access.",
        "concern": "Network control combined with host access can affect many sites."
    },
    "contentSettings": {
        "risk": "High",
        "explanation": "Can read or change site content settings.",
        "concern": "Site settings may affect permissions, cookies, scripts, and user privacy."
    },
    "topSites": {
        "risk": "Medium",
        "explanation": "Can access sites shown in the browser's frequently visited list.",
        "concern": "Frequently visited sites reveal browsing habits."
    },
    "bookmarks": {
        "risk": "Medium",
        "explanation": "Can read or modify browser bookmarks.",
        "concern": "Bookmarks can expose personal interests and saved account destinations."
    },
    "downloads.open": {
        "risk": "Medium",
        "explanation": "Can open files downloaded through the browser.",
        "concern": "Unexpectedly opening downloaded files can expose users to unsafe content."
    },
    "offscreen": {
        "risk": "Low",
        "explanation": "Can create an offscreen document for supported extension tasks.",
        "concern": "Offscreen work should be narrow and tied to a visible extension feature."
    },
    "system.cpu": {
        "risk": "Low",
        "explanation": "Can read basic system CPU information.",
        "concern": "System details can contribute to device fingerprinting."
    },
    "system.memory": {
        "risk": "Low",
        "explanation": "Can read basic system memory information.",
        "concern": "System details can contribute to device fingerprinting."
    },
    "system.storage": {
        "risk": "Medium",
        "explanation": "Can query storage devices and related system information.",
        "concern": "Device storage details may be sensitive or support fingerprinting."
    },
    "tabs": {
        "risk": "Medium",
        "explanation": "Can access information about browser tabs, including URLs in relevant contexts.",
        "concern": "Tab information may reveal which websites the user visits."
    },
    "downloads": {
        "risk": "Medium",
        "explanation": "Can initiate, monitor, and manage browser downloads.",
        "concern": "Could be misused to download unexpected files or observe download activity."
    },
    "webRequest": {
        "risk": "Medium",
        "explanation": "Can observe and, in supported cases, interact with network requests.",
        "concern": "Network request visibility can reveal browsing activity and request metadata."
    },
    "scripting": {
        "risk": "Medium",
        "explanation": "Can programmatically inject scripts into pages when other access requirements are met.",
        "concern": "Injected scripts can inspect or change page content."
    },
    "storage": {
        "risk": "Low",
        "explanation": "Can store and retrieve extension data.",
        "concern": "Stored data should still be protected, but this permission is commonly used for settings."
    },
    "notifications": {
        "risk": "Low",
        "explanation": "Can display desktop notifications.",
        "concern": "Could be used for unwanted or misleading notifications."
    },
    "alarms": {
        "risk": "Low",
        "explanation": "Can schedule code to run at specified intervals.",
        "concern": "Periodic activity should be consistent with the extension's stated purpose."
    },
    "activeTab": {
        "risk": "Low",
        "explanation": "Can access the active tab after a user gesture, subject to Chrome's restrictions.",
        "concern": "Access is more limited than persistent access to all websites."
    },
    "proxy": {
        "risk": "High",
        "explanation": "Can control browser proxy settings.",
        "concern": "Proxy changes can redirect or observe browser network traffic."
    },
    "sessions": {
        "risk": "High",
        "explanation": "Can query or restore recently closed tabs and windows.",
        "concern": "Session data can expose recently visited sites and browsing activity."
    },
    "browsingData": {
        "risk": "High",
        "explanation": "Can remove selected types of browsing data.",
        "concern": "Unexpected deletion can disrupt user state or hide browsing activity."
    },
    "pageCapture": {
        "risk": "High",
        "explanation": "Can save a tab's contents as an MHTML archive.",
        "concern": "Captured pages may contain private or authenticated information."
    },
    "geolocation": {
        "risk": "Medium",
        "explanation": "Can access the browser's geolocation API where the user and site grant access.",
        "concern": "Location information is sensitive and should be necessary for the feature."
    },
    "unlimitedStorage": {
        "risk": "Medium",
        "explanation": "Can exceed the usual extension storage quota.",
        "concern": "Large or persistent local data increases retention and device-storage exposure."
    },
    "sidePanel": {
        "risk": "Low",
        "explanation": "Can use the browser side panel interface.",
        "concern": "The permission should correspond to a visible side-panel feature."
    },
    "background": {
        "risk": "Medium",
        "explanation": "Declares background execution capability in browser extension manifests.",
        "concern": "Background work should be limited to necessary, transparent tasks."
    },
    "tts": {
        "risk": "Low",
        "explanation": "Can use text-to-speech capabilities.",
        "concern": "Speech output should be tied to a clear user-facing feature."
    },
    "contextMenus": {
        "risk": "Low",
        "explanation": "Can add items to the browser context menu.",
        "concern": "Unexpected menu entries can confuse users or encourage unsafe actions."
    },
    "idle": {
        "risk": "Low",
        "explanation": "Can detect changes in the user's idle state.",
        "concern": "Idle-state monitoring should have a clear functional purpose."
    },
    "power": {
        "risk": "Medium",
        "explanation": "Can request that the system remain active while the extension runs.",
        "concern": "Unnecessary keep-awake requests can affect battery life and device use."
    },
    "declarativeNetRequestFeedback": {
        "risk": "Medium",
        "explanation": "Can access information about matched declarative network rules where supported.",
        "concern": "Rule-match details can reveal browsing activity."
    },
    "tabGroups": {
        "risk": "Low",
        "explanation": "Can access and modify tab groups.",
        "concern": "Tab group names and membership may reveal browsing context."
    },
    "readingList": {
        "risk": "Medium",
        "explanation": "Can read or modify the browser reading list.",
        "concern": "Saved reading items can reveal personal interests."
    },
    "search": {
        "risk": "Medium",
        "explanation": "Can use browser search functionality.",
        "concern": "Search-related behavior should be transparent and user initiated."
    },
    "webAuthenticationProxy": {
        "risk": "High",
        "explanation": "Can participate in Web Authentication requests as a proxy.",
        "concern": "Authentication mediation can affect security-key and account sign-in flows."
    },
    "enterprise.*": {
        "risk": "High",
        "explanation": "Requests a Chrome Enterprise API permission.",
        "concern": "Enterprise APIs can expose or change managed browser or device state."
    }
}

HOST_RULES = {
    "<all_urls>": {
        "risk": "High", "points": 25,
        "explanation": "Requests access across all URL schemes and websites supported by Chrome match patterns.",
        "concern": "Broad access can expose data across unrelated websites."
    }
}


MANIFEST_SIGNAL_RULES = {
        "broad_content_scripts": {
            "title": "Content scripts target broad website access",
            "severity": "High",
            "points": 15,
            "description": "A content script is configured to run across all or nearly all websites.",
        },
        "sensitive_site_scripts": {
            "title": "Content scripts run on banking, payment or email sites",
            "severity": "High",
            "points": 15,
            "description": "A content script runs on the pages of a well-known sensitive service (bank, payment, email or major account provider). Code that can read those pages can read logins and account details.",
        },
        "broad_external_connectivity": {
            "title": "Websites can broadly connect to this extension",
            "severity": "High",
            "points": 15,
            "description": "The manifest allows messages from a broad set of websites.",
        },
        "wildcard_extension_ids": {
            "title": "Any extension ID may connect externally",
            "severity": "High",
            "points": 15,
            "description": "The externally_connectable declaration includes a wildcard extension ID.",
        },
        "broad_web_resources": {
            "title": "Extension resources are exposed to broad website matches",
            "severity": "Medium",
            "points": 10,
            "description": "Web-accessible resources are available to all or nearly all websites.",
        },
        "weak_extension_csp": {
            "title": "Manifest declares a weak extension content-security policy",
            "severity": "High",
            "points": 15,
            "description": "The extension page policy contains a permissive script source such as unsafe-eval or HTTP.",
        },
        "custom_update_url": {
            "title": "Extension uses a non-standard update URL",
            "severity": "Medium",
            "points": 10,
            "description": "The manifest's update URL differs from Chrome Web Store's standard update endpoint.",
        },
    }


def load_combination_rules(path=None):
    path = path or os.path.join(DATA_DIR, "combination_rules.json")
    try:
        with open(path, encoding="utf-8") as rule_file:
            rules = json.load(rule_file)
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Unable to load combination rules from {path}: {exc}") from exc
    if not isinstance(rules, list) or not rules:
        raise RuntimeError(f"Invalid combination rules in {path}: expected a non-empty array.")
    ids = set()
    parsed = []
    for rule in rules:
        if (
            not isinstance(rule, dict)
            or not isinstance(rule.get("id"), str)
            or not rule["id"].strip()
            or rule["id"] in ids
            or not isinstance(rule.get("title"), str)
            or not rule["title"].strip()
            or not isinstance(rule.get("permissions"), list)
            or not rule["permissions"]
            or any(not isinstance(item, str) or not item for item in rule["permissions"])
            or not isinstance(rule.get("requires_broad_host"), bool)
            or isinstance(rule.get("points"), bool)
            or not isinstance(rule.get("points"), int)
            or rule["points"] < 0
            or rule.get("severity") not in {"Low", "Medium", "High"}
            or not isinstance(rule.get("description"), str)
            or not rule["description"]
            or not isinstance(rule.get("mitre_tag"), str)
            or not rule["mitre_tag"]
            or not isinstance(rule.get("mitre_name"), str)
            or not rule["mitre_name"]
            or ("all_permissions" in rule and not isinstance(rule["all_permissions"], bool))
        ):
            raise RuntimeError(f"Invalid combination rule in {path}: {rule!r}")
        ids.add(rule["id"])
        parsed.append({
            **rule,
            "permissions": set(rule["permissions"]),
            "all_permissions": bool(rule.get("all_permissions", False)),
        })
    return tuple(parsed)


def load_purpose_profiles(path=None):
    path = path or os.path.join(DATA_DIR, "purpose_profiles.json")
    try:
        with open(path, encoding="utf-8") as profile_file:
            profiles = json.load(profile_file)
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Unable to load purpose profiles from {path}: {exc}") from exc
    if not isinstance(profiles, dict) or not profiles:
        raise RuntimeError(f"Invalid purpose profiles in {path}: expected a non-empty object.")
    for key, profile in profiles.items():
        if (
            not isinstance(key, str)
            or not key.strip()
            or not isinstance(profile, dict)
            or not isinstance(profile.get("label"), str)
            or not profile["label"].strip()
            or not isinstance(profile.get("keywords"), list)
            or not isinstance(profile.get("expected_permissions"), list)
            or not isinstance(profile.get("plausible_permissions"), list)
            or not isinstance(profile.get("expected_host_access"), bool)
            or any(
                not isinstance(item, str) or not item.strip()
                for field in ("keywords", "expected_permissions", "plausible_permissions")
                for item in profile[field]
            )
            or set(profile.get("expected_permissions", []))
            .intersection(profile.get("plausible_permissions", []))
        ):
            raise RuntimeError(f"Invalid purpose profiles in {path}: malformed entry {key!r}.")
        profile["keywords"] = tuple(profile["keywords"])
        profile["expected_permissions"] = set(profile["expected_permissions"])
        profile["plausible_permissions"] = set(profile["plausible_permissions"])
    if "general" not in profiles:
        raise RuntimeError(f"Invalid purpose profiles in {path}: the 'general' profile is required.")
    return profiles


COMBINATION_RULES = load_combination_rules()
PURPOSE_PROFILES = load_purpose_profiles()

def api_rule(permission):
    rule = API_PERMISSION_RULES.get(permission)
    if rule is None and permission.startswith("enterprise."):
        rule = API_PERMISSION_RULES["enterprise.*"]
    return rule or {
        "risk": "Unclassified",
        "explanation": "No rule exists for this permission in the prototype database.",
        "concern": "Its impact has not been assessed. Review Chrome documentation before granting it."
    }

def host_rule(pattern):
    """Classify host patterns by breadth; exact hosts are lower than wildcard access."""
    if pattern == "<all_urls>":
        return HOST_RULES["<all_urls>"]
    p = pattern.lower()
    if p == "file:///*":
        return {
            "risk": "High", "points": 25,
            "explanation": "Requests access to local file URLs.",
            "concern": "Local-file access can expose documents if the user grants the required browser setting."
        }
    match = _HOST_PATTERN.fullmatch(p)
    if not match:
        raise ValueError(f"Invalid host pattern: {pattern}")
    host = match.group("host")
    if host == "*":
        return {
            "risk": "High", "points": 25,
            "explanation": "The wildcard host targets a very broad set of websites.",
            "concern": "The extension may access information across many unrelated sites."
        }
    if host.startswith("*."):
        return {
            "risk": "Medium", "points": 15,
            "explanation": "The pattern covers a domain and its subdomains.",
            "concern": "Access extends beyond one exact hostname."
        }
    return {
        "risk": "Low", "points": 5,
        "explanation": "The pattern is limited to a specific hostname.",
        "concern": "Review whether this site access is necessary for the extension's purpose."
    }


def is_valid_host_pattern(pattern):
    """Return whether a value follows a supported Chrome host match pattern."""
    if pattern == "<all_urls>" or pattern.lower() == "file:///*":
        return True
    match = _HOST_PATTERN.fullmatch(pattern)
    if not match:
        return False
    host = match.group("host")
    if host.startswith("*.") and "." not in host[2:]:
        return False
    return True
