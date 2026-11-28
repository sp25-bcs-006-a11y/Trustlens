"""Combine every website check into one staged review and a trust score.

Stages, in the order a person would think about them:
  1. Address      - is the URL itself phishing-shaped, or a shortened link?
  2. Server       - does it resolve to a public address, and is its HTTPS valid?
  3. Threat lists - is it on Safe Browsing / URLhaus / OpenPhish / PhishTank / VirusTotal?
  4. Authenticity - does it imitate a known brand, and how old is the domain?
  5. Page content - what does the page itself ask for and claim? (crawler)

Trust score = 100 - risk score. Confidence says how many stages could actually run.
"""

import content_analyzer
import lookalike_checker as lc
import site_signals

STAGES = (
    ("address", "Address & short links", "bi-link-45deg"),
    ("server", "Server & HTTPS", "bi-hdd-network"),
    ("threats", "Threat databases", "bi-database-check"),
    ("authenticity", "Domain authenticity", "bi-patch-check"),
    ("content", "Page content", "bi-file-earmark-text"),
)
THREAT_TITLES = ("Listed by threat", "Corroborated by", "Malicious reputation", "Suspicious reputation")
SERVER_TITLES = ("Domain resolves to a non-public", "HTTPS certificate verification")
AUTH_PREFIXES = ("Looks like", "Recently registered", "Final destination: Looks like")


# Which check each piece of positive evidence supports.
EVIDENCE_STAGE = {
    "https": "server", "tls_modern": "server", "org_cert": "server", "mail_auth": "server", "headers": "server",
    "age": "authenticity", "official": "authenticity", "popular": "authenticity", "allowed": "authenticity",
    "feeds": "threats", "vt": "threats",
    "policies": "content",
}


def stage_of(finding):
    title = finding.get("title", "")
    if finding.get("stage"):
        return finding["stage"]
    if title.startswith(THREAT_TITLES):
        return "threats"
    if title.startswith(SERVER_TITLES):
        return "server"
    if title.startswith(AUTH_PREFIXES) or "look-alike" in title.lower() or "lookalike" in title.lower():
        return "authenticity"
    return "address"


def merge_crawl(result, crawl):
    """Add crawler points/findings to the analysis result before policy runs."""
    result["crawl"] = crawl
    if crawl.get("status") != "ok":
        return result
    for f in crawl["findings"]:
        result["findings"].append({
            "id": f["id"], "title": f["title"], "description": f["description"],
            "points": f["points"], "severity": f["severity"], "stage": "content",
        })
    result["score"] = min(100, result["score"] + crawl["points"])
    result["risk_level"] = "Low" if result["score"] <= 30 else "Medium" if result["score"] <= 60 else "High"
    return result


def _add_findings(result, items):
    for f in items:
        result["findings"].append(f)
        result["score"] = min(100, result["score"] + f.get("points", 0))
    result["risk_level"] = "Low" if result["score"] <= 30 else "Medium" if result["score"] <= 60 else "High"


def run_parallel(result, allow_external):
    """Read the page and look up DNS records at the same time, then merge both into the result."""
    from concurrent.futures import ThreadPoolExecutor
    dns_ok = allow_external and (result.get("live_checks") or {}).get("dns", {}).get("status") == "resolved"
    with ThreadPoolExecutor(max_workers=2) as pool:
        crawl_f = pool.submit(run_crawl, result, allow_external)
        dns_f = pool.submit(site_signals.dns_profile, result["hostname"]) if dns_ok else None
        crawl = crawl_f.result()
        try:
            profile = dns_f.result() if dns_f else None
        except Exception:
            profile = {"status": "unavailable"}
    merge_crawl(result, crawl)
    enrich(result, allow_external, profile=profile)
    return result


def enrich(result, allow_external, dns_query=None, profile=None):
    """Add extra risk findings and collect positive evidence (before policy is applied)."""
    live = result.get("live_checks") or {}
    crawl = result.get("crawl") or {}
    evidence = []
    findings = site_signals.host_findings(result.get("hostname"))
    f, e = site_signals.tls_signals(live.get("tls", {}))
    findings += f; evidence += e
    f, e = site_signals.age_signals(live.get("registration", {}))
    findings += f; evidence += e
    if live.get("tls", {}).get("status") == "valid":
        evidence.append(("https", 8, "Valid HTTPS certificate."))
    if profile is None and allow_external and live.get("dns", {}).get("status") == "resolved":
        profile = site_signals.dns_profile(result["hostname"], **({"query": dns_query} if dns_query else {}))
    if profile is not None:
        result["dns_profile"] = profile
        f, e = site_signals.dns_findings(profile)
        findings += f; evidence += e
    evidence += site_signals.header_evidence(crawl.get("headers"))
    ran = [x for x in result.get("threat_feeds", []) if x.get("status") in {"listed", "not_listed"}]
    clean = [x for x in ran if x["status"] == "not_listed"]
    if len(clean) >= 2 and len(clean) == len(ran):
        evidence.append(("feeds", 10, f"Not listed by {len(clean)} threat databases."))
    elif len(clean) == 1 and len(ran) == 1:
        evidence.append(("feeds", 5, "Not listed by the threat database that responded."))
    rep = live.get("reputation", {})
    if rep.get("status") == "available" and not rep.get("malicious") and not rep.get("suspicious") and rep.get("harmless", 0) > 0:
        evidence.append(("vt", 5, "Security vendors report it as harmless."))
    pos = set(crawl.get("positives", [])) if crawl.get("status") == "ok" else set()
    pages = len(pos & {"privacy", "terms", "contact", "about", "refund"})
    if pages >= 3:
        evidence.append(("policies", 8, "Page links privacy, terms and contact information."))
    elif pages:
        evidence.append(("policies", 3, "Page links some contact or policy information."))
    registrable = lc.split_host(result.get("hostname") or "")[0]
    official = False
    for site in lc.load_protected_sites():
        if registrable in site["domains"] or any((result.get("hostname") or "").endswith("." + d) for d in site["domains"]):
            evidence.append(("official", 25, f"Recognised official domain of {site['name']}."))
            official = True
            break
    if not official:
        known = site_signals.popularity(result.get("hostname"))
        if known:
            evidence.append(("popular", known["points"], known["text"]))
    _add_findings(result, findings)
    result["evidence"] = [{"id": i, "points": p, "text": t} for i, p, t in evidence]
    return result


def _key_of(title, names):
    return next((k for k, v in names.items() if v == title), "")


def _status(findings):
    points = [f.get("points", 0) for f in findings]
    if any(p >= 25 for p in points):
        return "danger"
    if any(p > 0 for p in points):
        return "review"
    return "clear"


def _is_private_host(hostname):
    import ipaddress
    host = (hostname or "").strip("[]").lower()
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".local") or host.endswith(".internal"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return not ip.is_global


def _drivers(findings, evidence, limit=10):
    """What moved the trust score, largest first: risks pull it down, evidence pushes it up."""
    items = [{"kind": "risk", "points": f["points"], "text": f["title"]}
             for f in findings if f.get("points", 0) > 0]
    items += [{"kind": "good", "points": e["points"], "text": e["text"]} for e in evidence if e.get("points", 0) > 0]
    items.sort(key=lambda d: (-d["points"], d["kind"]))
    return items[:limit]


def _range(position, missing, risk, feed_hit):
    """Plausible range on the risk scale (100 - trust). Each check that did not run could still move the result:
    mostly towards more risk, a little towards less. A listed threat feed is hard evidence, so it keeps the low end up."""
    up, down = 7 * missing, 3 * missing
    low = max(0, position - down)
    if feed_hit or risk >= 61:
        low = max(low, 61 if feed_hit else min(position, 61))
    high = min(100, position + up)
    return {"low": low, "high": high, "wide": (high - low) >= 12}


def _unverified(result, stages, crawl, feeds, live):
    """Checks that could not run. Unknown is never treated as safe, so say what is missing and what it changes."""
    out = []
    by_key = {s["key"]: s for s in stages}
    reg = live.get("registration", {})
    if by_key["server"]["status"] == "skipped":
        out.append({"what": "DNS and HTTPS details", "why": "Could not be read, so the certificate and server were not checked."})
    if reg.get("status") != "available":
        out.append({"what": "Domain age", "why": "The registration lookup returned nothing, so age could not count for or against the site."})
    if by_key["threats"]["status"] == "skipped":
        out.append({"what": "Threat databases", "why": "None could be queried (offline or not configured), so a clean result here means nothing."})
    else:
        failed = sorted({x.get("provider", "A database") for x in feeds if x.get("status") not in {"listed", "not_listed", "not_configured", None}})
        if failed:
            out.append({"what": ", ".join(failed), "why": "Did not answer. The other databases still ran."})
    if by_key["content"]["status"] == "skipped":
        out.append({"what": "Page content", "why": crawl.get("note") or "The page was not read, so forms and wording were not reviewed."})
    chain = result.get("redirect_chain") or {}
    if chain.get("status") not in {None, "complete", "not_configured"} and result.get("redirect_chain"):
        out.append({"what": "Short-link destination", "why": "The link could not be followed to where it leads."})
    if (result.get("dns_profile") or {}).get("status") == "unavailable":
        out.append({"what": "Mail and name-server records", "why": "The DNS record lookup failed; this only affects the evidence in the site's favour."})
    return out


def _explain(result, stages, unverified):
    """Plain-language reasons: why this rating, why it is not fully trusted, why it is not rated higher."""
    score = result.get("score", 0)
    flags = sorted([f for s in stages for f in s["red_flags"]], key=lambda f: -f["points"])
    ran = [s for s in stages if s["ran"]]
    if score >= 61:
        headline = f"Likely unsafe because the red flags add up to {score} points (61 or more is High)."
    elif score >= 31:
        headline = f"Use caution because the red flags add up to {score} points (31 to 60 is Medium)."
    else:
        headline = f"No strong red flags: the risk adds up to {score} points (30 or less is Low)."
    because = [f"{f['title']} (+{f['points']})" for f in flags[:3]]
    not_safe = []
    if len(ran) < len(stages):
        not_safe.append(f"{len(stages) - len(ran)} of {len(stages)} checks did not run.")
    for u in unverified:
        not_safe.append(u["what"] + ": " + u["why"])
    good = sum(len(s["good"]) for s in stages)
    not_safe.append(f"{good} good sign(s) were found. A site is never called safe because nothing was flagged; the score stops at 95.")
    not_higher = []
    for s in stages:
        if s["level"] in {"Low", "Medium"}:
            not_higher.append(f"{s['title']} stays {s['level']}. {s['why']}")
    if not any(f.get("title", "").startswith("Listed by") for s in stages for f in s["findings"]):
        not_higher.append("No threat database lists this address.")
    return {"headline": headline, "because": because, "not_safe": not_safe, "not_higher": not_higher[:6]}


def build_review(result, allow_external=True):
    live = result.get("live_checks") or {}
    crawl = result.get("crawl") or {"status": "disabled"}
    chain = result.get("redirect_chain") or {}
    feeds = result.get("threat_feeds") or []
    groups = {key: [] for key, _, _ in STAGES}
    for f in result.get("findings", []):
        groups[stage_of(f)].append(f)

    dns, tls = live.get("dns", {}), live.get("tls", {})
    reg, rep = live.get("registration", {}), live.get("reputation", {})
    shortened = any(f["title"] == "Known URL shortener" for f in groups["address"])
    checked_feeds = [x for x in feeds if x.get("status") in {"listed", "not_listed"}]
    if rep.get("status") == "available":
        checked_feeds = checked_feeds + [rep]

    stages = []
    for key, title, icon in STAGES:
        found = groups[key]
        status, summary, ran = _status(found), "", True
        if key == "address":
            if shortened:
                summary = ("Short link followed to its final destination (" + str(len(chain.get("chain", []))) + " addresses)."
                           if chain.get("status") == "complete"
                           else "Short link; its destination could not be followed, so it was reviewed as written.")
            else:
                summary = "Reviewed the URL for phishing patterns." if found else "No phishing-style patterns in the URL."
        elif key == "server":
            ran = dns.get("status") == "resolved" or tls.get("status") in {"valid", "invalid"}
            if not ran:
                status, summary = "skipped", "DNS and HTTPS details were not available."
            else:
                bits = []
                bits.append("DNS resolves to public addresses" if dns.get("status") == "resolved" else "DNS not confirmed")
                bits.append({"valid": "valid HTTPS certificate", "invalid": "HTTPS certificate failed verification"}.get(tls.get("status"), "HTTPS not confirmed"))
                summary = "; ".join(bits).capitalize() + "."
        elif key == "threats":
            ran = bool(checked_feeds)
            if not ran:
                status, summary = "skipped", ("No threat database answered. Add a free key below to enable more of them."
                                              if feeds else "No threat database could be queried (external checks are off).")
            else:
                listed = [x for x in feeds if x.get("status") == "listed"]
                if listed:
                    status = "danger"
                names = ", ".join(sorted({x.get("provider", "database") for x in checked_feeds}))
                summary = (f"Listed by {len({x['provider'] for x in listed})} database(s)." if listed
                           else f"Not listed by {len(checked_feeds)} database(s): {names}.")
        elif key == "authenticity":
            age = reg.get("registered_days_ago") if reg.get("status") == "available" else None
            lead = "Brand imitation signs found. " if found else "No brand imitation found. "
            summary = lead + (f"Domain registered {age} days ago." if age is not None else "Domain age unavailable.")
        else:
            ran = crawl.get("status") == "ok"
            if not ran:
                status = "skipped"
                summary = crawl.get("note") or ("Page reading is turned off." if crawl.get("status") == "disabled" else "Page was not read.")
            else:
                summary = f"Read {len(crawl['pages'])} page(s) without running scripts." + ("" if found else " No scam or phishing signs found.")
        stages.append({"key": key, "title": title, "icon": icon, "status": status, "summary": summary,
                       "findings": found, "ran": ran})

    # Per-check rating: how much red-flag weight the check carries, and which good signs belong to it.
    good_by_stage = {key: [] for key, _, _ in STAGES}
    for item in result.get("evidence", []):
        good_by_stage[EVIDENCE_STAGE.get(item.get("id"), "address")].append(item)
    for st in stages:
        flags = [f for f in st["findings"] if f.get("points", 0) > 0]
        weight = sum(f["points"] for f in flags)
        st["red_flags"] = sorted(flags, key=lambda f: -f["points"])
        st["good"] = good_by_stage[st["key"]]
        if not st["ran"]:
            st["level"] = "Not checked"
        elif weight >= 25:
            st["level"] = "High"
        elif weight >= 10:
            st["level"] = "Medium"
        else:
            st["level"] = "Low"
        if st["key"] == "threats" and st["ran"] and any(x.get("status") == "listed" for x in feeds):
            st["level"] = "High"
            st["why"] = "High because at least one threat database lists this address. Listings can be outdated, so check the match before trusting the site."
        st["tone"] = {"High": "danger", "Medium": "review", "Low": "clear"}.get(st["level"], "skipped")
        if st["level"] == "Not checked":
            st["why"] = "This check did not run, so it neither adds risk nor counts as clean."
        else:
            words = {"High": "High needs 25 points or more.", "Medium": "Medium needs 10 to 24 points.", "Low": "Low is under 10 points."}
            if flags:
                st["why"] = f"{st['level']} because its red flags add up to {weight} points. {words[st['level']]}"
            else:
                st["why"] = f"Low because no red flag was found here. {('It has ' + str(len(st['good'])) + ' good sign(s).') if st['good'] else ''}".strip()

    ran_count = sum(1 for s in stages if s["ran"])
    confidence = "High" if ran_count >= 5 or (ran_count >= 4 and crawl.get("status") == "ok") else "Medium" if ran_count >= 3 else "Low"
    risk = result["score"]
    ev = result.get("evidence", [])
    ev_points = min(65, sum(e["points"] for e in ev))
    trust = max(0, min(100, 35 + ev_points - risk))
    if risk >= 61:
        trust = min(trust, 25)
    elif risk >= 31:
        trust = min(trust, 59)
    trust = min(trust, {"Low": 55, "Medium": 80}.get(confidence, 100))
    feed_hit = any(x.get("status") == "listed" for x in feeds)
    if result.get("policy", {}).get("action") == "allow":
        ev = ev + [{"id": "allowed", "points": 25, "text": "Allowed by your administrator's allow list."}]
        ev_points = min(65, sum(e["points"] for e in ev))
        trust = max(0, min(100, 35 + ev_points - risk))
    trust = min(trust, 95)  # no site earns a perfect score: absence of evidence of harm is not proof
    private = _is_private_host(result.get("hostname"))
    if private:
        verdict, tone, trust = "Not a public website", "neutral", min(trust, 50)
    elif result.get("policy", {}).get("action") == "block" or risk >= 61:
        verdict, tone, trust = "Likely unsafe", "danger", min(trust, 25)
    elif risk >= 31:
        verdict, tone = "Use caution", "warning"
    elif trust >= 80:
        verdict, tone = "Looks legitimate", "ok"
    elif trust >= 60:
        verdict, tone = "Probably fine", "ok"
    else:
        verdict, tone = "Unverified: not enough evidence", "neutral"
    headline, action = ("This address is on your own computer or a private network.",
                        "It is not a public website, so a public-trust score does not apply. Only open it if you set it up yourself.") if private else {
        "danger": ("Don't trust this site.", "Don't enter passwords or payment details. If you already did, change that password now."),
        "warning": ("This site has warning signs.", "Only continue if you are sure of the address. Safer: type the official address yourself."),
        "ok": ("No warning signs, and it has a track record.", "Still make sure the address is the one you meant to visit."),
        "neutral": ("We couldn't confirm this site.", "Don't enter passwords or card details until you can verify who runs it."),
    }[tone]
    top = sorted((f for f in result["findings"] if f.get("points", 0) > 0), key=lambda f: -f["points"])[:3]
    stage_order = {key: i for i, (key, _, _) in enumerate(STAGES)}
    stage_names = {key: title for key, title, _ in STAGES}
    red_flags = []
    for f in result["findings"]:
        if f.get("points", 0) <= 0 and f.get("severity") not in {"High", "Medium"}:
            continue
        if f.get("points", 0) <= 0 and not f.get("title", "").startswith("Corroborated"):
            continue
        key = stage_of(f)
        red_flags.append({
            "title": f["title"], "description": f.get("description", ""), "points": f.get("points", 0),
            "severity": f.get("severity", "Medium"), "check": stage_names.get(key, key), "check_key": key,
            "where": f.get("page") or result.get("url"),
        })
    red_flags.sort(key=lambda f: (stage_order.get(_key_of(f["check"], stage_names), 99), -f["points"]))
    flag_groups = []
    for key, title, _ in STAGES:
        items = [f for f in red_flags if f["check_key"] == key]
        if items:
            flag_groups.append({"key": key, "title": title, "items": items, "count": len(items)})
    drivers = _drivers(result["findings"], ev)
    unverified = _unverified(result, stages, crawl, feeds, live)
    why = _explain(result, stages, unverified)
    review = {
        "headline": headline, "action": action, "trust_score": trust, "risk_score": risk, "verdict": verdict, "tone": tone,
        "band": {"danger": "high", "warning": "medium", "neutral": "medium"}.get(tone, "low"), "confidence": confidence, "stages_run": ran_count, "stages_total": len(stages),
        "stages": stages, "feed_hit": feed_hit,
        "top_reasons": [f["title"] for f in top],
        "positives": crawl.get("positives", []) if crawl.get("status") == "ok" else [],
        "evidence": ev, "drivers": drivers, "unverified": unverified, "why": why,
        "red_flags": red_flags, "flag_groups": flag_groups,
        "range": _range(100 - trust, len(unverified), risk, feed_hit),
    }
    result["review"] = review
    return review


def crawl_target(result):
    chain = result.get("redirect_chain") or {}
    return (chain.get("final_url") if chain.get("status") == "complete" else None) or result.get("url")


def run_crawl(result, allow_external, fetch=None):
    if not allow_external:
        return {"status": "disabled", "pages": [], "findings": [], "positives": [], "points": 0,
                "note": "External lookups are turned off, so the page was not read."}
    try:
        return content_analyzer.analyze_site(crawl_target(result), **({"fetch": fetch} if fetch else {}))
    except Exception:
        return {"status": "unreachable", "pages": [], "findings": [], "positives": [], "points": 0,
                "note": "The page could not be read."}
