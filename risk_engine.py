"""Shared scoring and compact evidence handling for combined risk assessments."""

import ipaddress
from urllib.parse import urlsplit

from threat_feeds import accepted_feed_match, is_registrable_domain, is_shared_host

FEED_LISTING_POINTS = 65
FEED_POINTS_CAP = 80
EXTENSION_WEIGHT = 0.70
DOMAIN_WEIGHT = 0.30


def risk_level(score):
    if score <= 30:
        return "Low"
    if score <= 60:
        return "Medium"
    return "High"


def threat_feed_contribution(results):
    """Return bounded independent-feed points and legacy VirusTotal points."""
    listed = [
        item for item in results
        if item.get("status") == "listed"
    ]
    feed_names = {
        item.get("provider")
        for item in listed
        if item.get("provider") and item.get("provider") != "VirusTotal"
    }
    feed_points = min(len(feed_names) * FEED_LISTING_POINTS, FEED_POINTS_CAP)
    vt_malicious = any(
        item.get("provider") == "VirusTotal" and item.get("malicious", 0) > 0
        for item in results
    )
    vt_suspicious = any(
        item.get("provider") == "VirusTotal" and item.get("suspicious", 0) > 0
        for item in results
    )
    virustotal_points = (65 if vt_malicious else 0) + (20 if vt_suspicious else 0)
    return {
        "points": feed_points + virustotal_points,
        "feed_points": feed_points,
        "virustotal_points": virustotal_points,
        "listed_providers": sorted({
            item.get("provider") for item in listed if item.get("provider")
        }),
        "feed_providers": sorted(feed_names),
        "corroborated": len({item.get("provider") for item in listed if item.get("provider")}) >= 2,
    }


def _external_eligible(hostname):
    try:
        address = ipaddress.ip_address(hostname)
        return address.is_global
    except ValueError:
        pass
    if not hostname or "." not in hostname:
        return False
    return not hostname.endswith((
        ".invalid", ".example", ".test", ".localhost", ".local",
    ))


def extract_manifest_domain_targets(manifest, limit=10):
    """Collect at most ten distinct hosts from manifest match patterns and URLs."""
    limit = max(0, min(int(limit), 10))
    sources = []

    def add_pattern(value, source):
        if not isinstance(value, str) or value.strip() in {"<all_urls>", "*"}:
            return
        value = value.strip()
        if value.startswith("*://"):
            value = "https://" + value[len("*://"):]
        try:
            parsed = urlsplit(value)
            host = parsed.hostname
        except ValueError:
            return
        if not host or "*" == host:
            return
        if host.startswith("*."):
            host = host[2:]
        sources.append((host, source))

    for field in ("host_permissions", "optional_host_permissions"):
        for pattern in manifest.get(field, []):
            add_pattern(pattern, field)
    for script in manifest.get("content_scripts", []):
        if isinstance(script, dict):
            for pattern in script.get("matches", []):
                add_pattern(pattern, "content_scripts")
    external = manifest.get("externally_connectable", {})
    if isinstance(external, dict):
        for pattern in external.get("matches", []):
            add_pattern(pattern, "externally_connectable")
    for resource_group in manifest.get("web_accessible_resources", []):
        if isinstance(resource_group, dict):
            for pattern in resource_group.get("matches", []):
                add_pattern(pattern, "web_accessible_resources")
    for field in ("homepage_url", "update_url"):
        add_pattern(manifest.get(field), field)

    targets = []
    by_host = {}
    for raw_host, source in sources:
        host = raw_host.rstrip(".").lower()
        if host in by_host:
            existing = targets[by_host[host]]
            if source not in existing["sources"]:
                existing["sources"].append(source)
            continue
        if len(targets) >= limit:
            continue
        by_host[host] = len(targets)
        targets.append({
            "hostname": host,
            "sources": [source],
            "external_eligible": _external_eligible(host),
        })
    return targets


def apply_email_feed_evidence(result):
    """Apply cached/consented link and cached attachment-hash matches to an email result."""
    link_hits = []
    attachment_hits = []
    all_results = []
    for link in result.get("links", []):
        feeds = link.get("threat_feeds", [])
        hostname = link.get("hostname", "")
        matching = [
            item for item in feeds
            if accepted_feed_match(hostname, item)
        ]
        link["threat_feeds"] = [
            ({
                **item,
                "status": "not_listed",
                "detail": (
                    "Host-only match suppressed for a shared hosting platform."
                    if is_shared_host(hostname)
                    else "Host-only match suppressed because this is not a dedicated registrable domain."
                ),
                "match_type": None,
            } if item.get("status") == "listed" and item not in matching else item)
            for item in feeds
        ]
        feeds = link["threat_feeds"]
        all_results.extend(matching)
        if matching:
            link_hits.append(link)
            link_score = min(100, link.get("score", 0) + threat_feed_contribution(matching)["points"])
            link["score"] = max(61, link_score)
            link["risk_level"] = risk_level(link["score"])
            link["signal_titles"] = list(dict.fromkeys(
                link.get("signal_titles", []) + ["Threat feed listed this link"]
            ))
    for attachment in result.get("attachments", []):
        feeds = attachment.get("threat_feeds", [])
        matching = [item for item in feeds if item.get("status") == "listed"]
        all_results.extend(matching)
        if matching:
            attachment_hits.append(attachment)

    contribution = threat_feed_contribution(all_results)
    critical_alerts = []
    for link in link_hits:
        critical_alerts.append({
            "hostname": str(link.get("hostname", ""))[:253],
            "finding_title": "Threat feed listed an email link",
        })
    critical_alerts.extend({
        "hostname": "Attachment",
        "finding_title": "Attachment hash matched a threat-feed cache",
    } for _ in attachment_hits)
    critical_alerts = list({
        (item["hostname"], item["finding_title"]): item
        for item in critical_alerts
    }.values())

    old_score = result.get("score", 0)
    if critical_alerts:
        result["score"] = min(
            100,
            max(61, old_score + contribution["points"]),
        )
        result["risk_level"] = risk_level(result["score"])
        added_points = result["score"] - old_score
        if link_hits:
            result["findings"].append({
                "title": "Threat feed listed an email link",
                "severity": "High",
                "points": added_points,
                "advice": "At least one linked host matched a threat feed. Do not open it; verify the message through a separate trusted channel.",
            })
        if attachment_hits:
            result["findings"].append({
                "title": "Attachment hash matched a threat-feed cache",
                "severity": "Critical",
                "points": 0 if link_hits else added_points,
                "advice": "An attachment fingerprint matched a previously cached provider result. The attachment was not opened or sent for a lookup.",
            })
        if contribution["corroborated"]:
            result["findings"].append({
                "title": f'Corroborated by {len(contribution["listed_providers"])} sources',
                "severity": "High",
                "points": 0,
                "advice": "Two or more independent providers returned a match.",
            })
        result["findings"].sort(
            key=lambda item: (-item["points"], item["title"])
        )
    result["highest_risk_link"] = max(
        result.get("links", []),
        key=lambda item: item.get("score", 0),
        default=None,
    )
    result["critical_alerts"] = critical_alerts
    result["combined_score"] = result.get("score", 0)
    result["combined_risk_level"] = result.get("risk_level", "Low")
    return result


def combine_extension_domains(result, domain_checks):
    """Combine the extension assessment with its highest-risk referenced domain."""
    permission_score = result.get("score", 0)
    critical_alerts = []
    for domain in domain_checks:
        feeds = domain.get("threat_feeds", [])
        hostname = domain.get("hostname", "")
        host_only_allowed = is_registrable_domain(hostname)
        matching = [
            item for item in feeds
            if host_only_allowed and accepted_feed_match(hostname, item)
        ]
        if any(item.get("status") == "listed" and item not in matching for item in feeds):
            feeds = [
                ({
                    **item,
                    "status": "not_listed",
                    "detail": (
                        "Host-only match suppressed for a shared hosting platform."
                        if is_shared_host(hostname)
                        else "Host-only match suppressed because no dedicated-host match was established."
                    ),
                    "match_type": None,
                } if item.get("status") == "listed" and item not in matching else item)
                for item in feeds
            ]
            domain["threat_feeds"] = feeds
        if matching:
            critical_alerts.append({
                "hostname": str(domain.get("hostname", ""))[:253],
                "finding_title": "Threat feed listed a manifest-referenced domain",
            })
            domain["critical_alert"] = True
            domain["findings"] = list(domain.get("findings", [])) + [{
                "title": "Threat feed listed a manifest-referenced domain",
                "severity": "Critical",
                "points": threat_feed_contribution(matching)["points"],
            }]
        else:
            domain["critical_alert"] = False
        contribution = threat_feed_contribution(matching)
        domain["score"] = min(
            100,
            max(domain.get("heuristic_score", 0), contribution["points"]),
        )
        domain["risk_level"] = risk_level(domain["score"])
        domain["feed_contribution"] = contribution

    critical_alerts = list({
        (item["hostname"], item["finding_title"]): item
        for item in critical_alerts
    }.values())
    domain_score = max(
        (domain["score"] for domain in domain_checks),
        default=0,
    )
    weighted_score = round(
        permission_score * EXTENSION_WEIGHT + domain_score * DOMAIN_WEIGHT
    )
    combined_score = (
        permission_score
        if not domain_checks
        else max(permission_score, weighted_score)
    )
    if critical_alerts:
        combined_score = max(61, combined_score)
    combined_score = min(100, combined_score)

    result["permission_score"] = permission_score
    result["domain_score"] = domain_score
    result["domain_checks"] = domain_checks
    result["critical_alerts"] = critical_alerts
    result["score"] = combined_score
    result["risk_level"] = risk_level(combined_score)
    result["combined_score"] = combined_score
    result["combined_risk_level"] = result["risk_level"]
    result["combined_verdict"] = {
        "permission_score": permission_score,
        "highest_domain_score": domain_score,
        "extension_weight": EXTENSION_WEIGHT,
        "domain_weight": DOMAIN_WEIGHT,
        "weighted_score": weighted_score,
        "critical_feed_floor_applied": bool(critical_alerts and weighted_score < 61),
        "score": combined_score,
        "risk_level": result["risk_level"],
    }
    result["score_breakdown"].update({
        "permission_score": permission_score,
        "highest_domain_score": domain_score,
        "combined_score": combined_score,
    })
    if critical_alerts:
        result["findings"].append({
            "id": "manifest_domain_threat_feed",
            "title": "Threat feed listed a manifest-referenced domain",
            "severity": "Critical",
            "points": max(0, combined_score - permission_score),
            "description": (
                "At least one domain referenced by the manifest matched a threat feed. "
                "Do not assume the extension or destination is safe; verify the publisher and domain independently."
            ),
        })
    result["findings"].sort(
        key=lambda item: (-item.get("points", 0), item["title"])
    )
    return result
