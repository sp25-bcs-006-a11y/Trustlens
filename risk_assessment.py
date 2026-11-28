"""Context-aware extension risk.

Two different questions are answered separately:

  ACCESS  - how much can this extension do? (permissions, host access, combinations)
            A VPN legitimately has very high access. This is a fact, not a verdict.
  RISK    - how likely is it to hurt you? Starts from access, then:
              * discounts access that matches the extension's purpose,
              * adds evidence of behaviour (package code, data flow, store record, updates),
              * applies floors: some categories always need trust; some behaviours are damning.

Everything is explained: each adjustment is listed with its effect, and what could not be
verified is stated, so the number is never presented as more certain than it is.
"""

import consequences

# how much of a permission's weight is waved through when it fits the purpose
FIT_DISCOUNT = {"Expected": 0.75, "Plausible": 0.40, "Unexpected": 0.0}
# how far we believe the purpose (a guess from the name is weaker than the user choosing it)
PURPOSE_TRUST = {("declared", "explicit"): 1.0, ("inferred", "high"): 0.85, ("inferred", "medium"): 0.60}
EXPOSURE_SCALE = 0.62          # unjustified access counts for 62% of its raw points in the risk
BASE_RISK_CAP = 62

# categories where the extension sees everything by design: never Low, "trust required"
TRUST_REQUIRED = {"vpn_proxy": "A VPN or proxy carries all of your traffic, so you must trust the provider.",
                  "password_manager": "A password manager holds every credential you own, so you must trust the publisher.",
                  "crypto_wallet": "A wallet controls funds, so you must trust the publisher."}
TRUST_FLOOR = 31
# With no purpose given, broad permissions count at this share: "unknown" is not "bad".
UNKNOWN_PURPOSE_WEIGHT = 0.75
# Without the package code, a manifest alone cannot prove misuse. Its score stops at Medium
# unless hard evidence (code behaviour, a threat-feed match) raises it.
MANIFEST_ONLY_CEILING = 60
# A self-described purpose is only partly believed when the code has not been read.
UNREAD_CODE_PURPOSE_DISCOUNT = 0.7

# behaviours found in code that are damning whatever the purpose
CODE_FLOORS = {"known_exfil": 75, "miner": 75, "dataflow_exfil": 75, "remote_code": 61, "decode_run": 61, "bundled_binary": 45}
# code patterns that are expected for some purposes (counted at 30% there)
EXPECTED_IN = {
    "password_grab": {"password_manager"},
    "form_hook": {"password_manager", "shopping_coupons", "social_media", "writing_assistant"},
    "cookie_theft": {"privacy", "developer_tools", "cookie_manager"},
    "history_harvest": {"privacy", "security_monitoring", "tab_manager"},
    "screenshot": {"screenshot_pdf"},
    "clipboard": {"password_manager", "productivity_notes", "screenshot_pdf", "developer_tools", "writing_assistant"},
    "keylogger": {"accessibility", "writing_assistant"},
}


def _band(score):
    return "Low" if score <= 30 else "Medium" if score <= 60 else "High"


def _access_label(score):
    return "Minimal" if score < 15 else "Limited" if score < 35 else "Broad" if score < 60 else "Very high"


def _signed(n):
    return f"+{n}" if n > 0 else str(n)


def assess(result, package_scan=None, store=None, version_diff=None):
    """Compute the assessment and write score/risk fields onto `result`. Safe to call again with more evidence."""
    bd = result["score_breakdown"]
    access = min(100, bd["permission_points"] + bd["combination_points"] + bd["manifest_points"])
    purpose = result["purpose"]
    pid = purpose["id"]
    trust = PURPOSE_TRUST.get((purpose["source"], purpose["confidence"]), 0.0)
    fits = {p["permission"]: p["fit"] for p in purpose["permission_fit"]}
    label = purpose["label"]

    code_known = package_scan is not None
    trust_factor = 1.0 if code_known else UNREAD_CODE_PURPOSE_DISCOUNT
    drivers = []          # {"text", "points", "kind"}
    exposure = 0.0
    raw_total = 0
    for row in result["required_rows"]:
        pts = row["points"]
        if not pts:
            continue
        raw_total += pts
        fit = fits.get(row["permission"], "Plausible")
        discount = FIT_DISCOUNT.get(fit, 0.0) * trust * trust_factor
        counted = pts * (1 - discount)
        if trust == 0:
            counted *= UNKNOWN_PURPOSE_WEIGHT
        exposure += counted
        if discount >= 0.3 and pts >= 10:
            drivers.append({"text": f"{row['permission']}: {fit.lower()} for {label.lower()}", "points": -round(pts * discount * EXPOSURE_SCALE), "kind": "lowers"})
        elif discount < 0.3 and pts >= 10:
            why = "purpose unknown" if trust == 0 else f"not expected for {label.lower()}"
            drivers.append({"text": f"{row['permission']}: {why}", "points": round(counted * EXPOSURE_SCALE), "kind": "raises"})
    for combo in result["combinations"]:
        perms = combo.get("matched_permissions") or []
        justified = trust > 0 and perms and all(fits.get(p) in ("Expected", "Plausible") for p in perms)
        discount = 0.5 * trust if justified else 0.0
        raw_total += combo["points"]
        exposure += combo["points"] * (1 - discount)
        if combo["points"] >= 10 and not justified:
            drivers.append({"text": combo["title"], "points": round(combo["points"] * EXPOSURE_SCALE), "kind": "raises"})
    for sig in result["manifest_signals"]:
        raw_total += sig["points"]
        exposure += sig["points"]
        if sig["points"] >= 8:
            drivers.append({"text": sig["title"], "points": round(sig["points"] * EXPOSURE_SCALE), "kind": "raises"})

    base = min(BASE_RISK_CAP, round(min(100, exposure) * EXPOSURE_SCALE))
    risk = float(base)
    floors = []   # (value, reason)

    # ---- evidence: package code ----
    code_pts = 0.0
    if code_known:
        for f in package_scan["findings"]:
            pts = f["points"] * (0.3 if pid in EXPECTED_IN.get(f["id"], ()) else 1.0)
            code_pts += pts
            if f["points"] >= 12:
                note = " (expected for this purpose, counted lightly)" if pid in EXPECTED_IN.get(f["id"], ()) else ""
                drivers.append({"text": f"Code: {f['title']}{note}", "points": round(pts), "kind": "raises"})
            if f["id"] in CODE_FLOORS:
                floors.append((CODE_FLOORS[f["id"]], f"Code evidence: {f['title'].lower()}."))
        code_pts = min(60, code_pts)
        risk += code_pts

    # ---- evidence: updates ----
    if version_diff and version_diff.get("points"):
        add = round(version_diff["points"] * 0.6)
        risk += add
        drivers.append({"text": "The latest update added access or new servers", "points": add, "kind": "raises"})

    # ---- evidence: referenced domains ----
    domain_score = result.get("domain_score", 0) or 0
    if domain_score >= 31:
        add = round(domain_score * 0.25)
        risk += add
        drivers.append({"text": "A domain it references looks suspicious", "points": add, "kind": "raises"})
    if result.get("critical_alerts") and any(isinstance(a, dict) for a in result["critical_alerts"]):
        floors.append((61, "A domain named in its manifest is listed by a threat feed."))

    # ---- evidence: store record ----
    store_known = bool(store and store.get("found", True) and store.get("profile"))
    if store_known:
        s = min(80, store.get("score", 0))
        if s >= 20:
            add = round(s * 0.25)
            risk += add
            drivers.append({"text": "Store record raises concerns (few users, stale, or changed publisher)", "points": add, "kind": "raises"})
        good = store.get("good") or []
        if good:
            cut = min(12, 4 * len(good))
            risk -= cut
            drivers.append({"text": "Store record shows an established extension", "points": -cut, "kind": "lowers"})

    # ---- floors ----
    floor_reason = None
    if pid in TRUST_REQUIRED and trust > 0 and access >= 40:
        floors.append((TRUST_FLOOR, TRUST_REQUIRED[pid]))
    final = max(0, min(100, round(risk)))
    for value, reason in sorted(floors, reverse=True):
        if final < value:
            final, floor_reason = value, reason
        elif floor_reason is None and value == TRUST_FLOOR:
            floor_reason = reason
    trust_required = pid in TRUST_REQUIRED and trust > 0 and access >= 40
    hard_evidence = any(v >= 61 for v, _ in floors if v != TRUST_FLOOR)
    ceiling_applied = False
    if not code_known and not hard_evidence and final > MANIFEST_ONLY_CEILING:
        final = MANIFEST_ONLY_CEILING
        ceiling_applied = True

    # ---- confidence and what we could not verify ----
    unverified = []
    pts_conf = 0
    if code_known:
        pts_conf += 1
    else:
        unverified.append("The package code was not read, so what it actually does is unknown (paste its ID or upload the package).")
    if store_known:
        pts_conf += 1
    else:
        unverified.append("The store record (users, publisher, age) was not checked.")
    if purpose["source"] == "declared" or (purpose["source"] == "inferred" and purpose["confidence"] == "high"):
        pts_conf += 1
    elif purpose["source"] == "inferred":
        unverified.append(f"Purpose was guessed from the name as {label}; choose the purpose to make the fit check reliable.")
    else:
        unverified.append("Purpose is unknown, so no permission was treated as justified. Choose the purpose for a fairer result.")
    if ceiling_applied:
        unverified.append("Only the permissions were judged. Without the code, the score stays at Medium at most, even though the permissions look broad.")
    if not version_diff or version_diff.get("first_seen"):
        unverified.append("No earlier version has been seen here, so changes between updates cannot be shown yet.")
    confidence = "High" if pts_conf >= 3 else "Medium" if pts_conf == 2 else "Low"

    # ---- plausible range: what the missing evidence could still change ----
    # A documented heuristic, not a statistical interval. Each missing check widens the band in the direction
    # it could move the score; hard evidence (code or feed floors) stops the low end from dropping below it.
    up = down = 0
    range_reasons = []
    if not code_known:
        up += 12
        down += 4
        range_reasons.append("The code was not read. It could reveal worse behaviour, or confirm it is harmless.")
    if not store_known:
        up += 6
        down += 2
        range_reasons.append("The store record was not checked.")
    if purpose["source"] == "unspecified":
        down += 10
        range_reasons.append("Its purpose is unknown, so no permission was treated as justified. A known purpose could lower the score.")
    elif purpose["source"] == "inferred" and purpose["confidence"] != "high":
        down += 5
        range_reasons.append("Its purpose was only guessed from the name.")
    hard_floor = max([v for v, _ in floors if v != TRUST_FLOOR] or [0])
    range_low = max(final - down, hard_floor, 0)
    range_high = min(100, final + up)
    unknown_state = pts_conf == 0 and final <= 30 and not floors

    # ---- plain verdict ----
    malicious_floor = any(v >= 61 for v, _ in floors if v != TRUST_FLOOR)
    if any(v >= 75 for v, _ in floors):
        headline, action = ("Its code matches data theft.", "Do not install it. If it is already installed, remove it and change passwords you used while it was active.")
    elif malicious_floor or final >= 61:
        if trust_required and not code_known and final < 70:
            headline, action = ("Very powerful, and some of its access is not explained by its purpose.", "Only use it if you fully trust the publisher; verify who makes it first.")
        else:
            headline, action = ("It asks for much more access than its purpose needs, or shows worrying behaviour.", "Avoid it unless the publisher can justify the access. Look for an alternative.")
    elif trust_required:
        headline, action = ("Powerful by design. Safe only if you trust the publisher.", "Use a well-known provider, check the publisher and reviews, and avoid free unknown ones.")
    elif final >= 31:
        headline, action = ("Some access deserves a closer look.", "Check that each flagged permission matches something the extension actually does for you.")
    else:
        headline, action = ("Limited access that fits its purpose.", "No warning signs found. Risk is low, not zero: only install from the official store.")

    if unknown_state:
        headline = "Nothing alarming, but too little was checked to call it low risk."
        action = "Add the package or its store ID and choose its purpose for a firmer answer."

    # ---- order drivers: biggest effect first ----
    drivers.sort(key=lambda d: -abs(d["points"]))
    assessment = {
        "access": {"score": access, "label": _access_label(access)},
        "risk": {"score": final, "level": _band(final)},
        "base_risk": base, "headline": headline, "action": action, "confidence": confidence,
        "trust_required": trust_required, "floor_reason": floor_reason,
        "purpose_trust": trust, "drivers": drivers[:8], "unverified": unverified,
        "range": {"low": range_low, "high": range_high, "reasons": range_reasons,
                  "wide": (range_high - range_low) >= 12},
        "unknown_state": unknown_state,
        "consequences": consequences.build(result),
        "evidence": {"code": code_known, "store": store_known, "version_diff": bool(version_diff and not version_diff.get("first_seen"))},
    }
    result["assessment"] = assessment
    result["access_score"] = access
    # keep the long-standing fields meaningful: score / risk_level are now the real risk
    result["score"] = final
    result["risk_level"] = _band(final)
    result["combined_score"] = final
    result["combined_risk_level"] = _band(final)
    return result
