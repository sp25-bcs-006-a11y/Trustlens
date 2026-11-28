
import csv
import datetime
import json
import logging
from logging.handlers import RotatingFileHandler
import math
import os
import re
import secrets
import threading
import time
from collections import deque
from functools import wraps
from html import escape
from io import BytesIO
from io import StringIO

from flask import Flask, g, jsonify, make_response, redirect, render_template, request, session, url_for
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
)
from werkzeug.exceptions import RequestEntityTooLarge
from analyzer import analyze_manifest, ManifestError
import audit
import breach_checker
import extension_fetch
import extension_scanner
import store_reputation
import database
import domain_monitor
import inventory
import lookalike_checker
import version_diff
import risk_assessment
import extension_model
import extension_signals
import website_review
import policy
from admin import create_blueprints, load_current_user, require_login_gate
from email_analyzer import MAX_EMAIL_BYTES, EmailAnalysisError, analyze_email
from password_checker import analyze_password, load_passphrase_words
from risk_rules import PURPOSE_PROFILES
from risk_engine import risk_level as band_for_score
from risk_engine import (
    apply_email_feed_evidence,
    combine_extension_domains,
    extract_manifest_domain_targets,
)
from threat_feeds import ThreatFeedRegistry, default_providers
from website_analyzer import analyze_website, analyze_website_url, WebsiteUrlError


def _positive_int_env(name, default):
    try:
        return max(1, int(os.environ.get(name, str(default))))
    except ValueError:
        return default


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY", secrets.token_hex(32))
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get(
    "FLASK_COOKIE_SECURE", ""
).strip().lower() in {"1", "true", "yes", "on"}
app.config["EXTENSIONGUARD_DB"] = os.environ.get(
    "EXTENSIONGUARD_DB", database.DEFAULT_DB_PATH
)
app.config["ANALYSIS_RATE_LIMIT"] = _positive_int_env(
    "EXTENSIONGUARD_ANALYSIS_RATE_LIMIT", 30
)
app.config["WEBSITE_RATE_LIMIT"] = _positive_int_env(
    "EXTENSIONGUARD_WEBSITE_RATE_LIMIT", 10
)
app.config["DISABLE_EXTERNAL_LOOKUPS"] = os.environ.get(
    "EXTENSIONGUARD_DISABLE_EXTERNAL", ""
).strip().lower() in {"1", "true", "yes", "on"}
app.config["LOGIN_RATE_LIMIT"] = _positive_int_env("EXTENSIONGUARD_LOGIN_RATE_LIMIT", 10)
app.config["API_RATE_LIMIT"] = _positive_int_env("EXTENSIONGUARD_API_RATE_LIMIT", 120)
app.config["REQUIRE_LOGIN"] = os.environ.get("EXTENSIONGUARD_REQUIRE_LOGIN", "").strip().lower() in {"1", "true", "yes", "on"}
app.config["SESSION_IDLE_SECONDS"] = 30 * 60
app.config["RATE_LIMIT_WINDOW_SECONDS"] = 60

_log_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs")
os.makedirs(_log_dir, exist_ok=True)
_logger = logging.getLogger("extensionguard")
_logger.setLevel(logging.INFO)
_logger.propagate = False
if not any(getattr(handler, "baseFilename", None) == os.path.join(_log_dir, "app.log") for handler in _logger.handlers):
    _handler = RotatingFileHandler(
        os.path.join(_log_dir, "app.log"),
        maxBytes=1_000_000,
        backupCount=3,
        encoding="utf-8",
    )
    _handler.setFormatter(logging.Formatter("%(message)s"))
    _logger.addHandler(_handler)


def _log_event(level, event, **fields):
    payload = {"event": event, **fields}
    _logger.log(level, json.dumps(payload, separators=(",", ":"), sort_keys=True))


_rate_windows = {}
_rate_lock = threading.Lock()

EMAIL_SAMPLE_FILES = {
    "legitimate": ("Legitimate example", "legitimate.eml"),
    "suspicious": ("Suspicious example", "suspicious.eml"),
    "phishing": ("Phishing example", "phishing.eml"),
}


def rate_limit(category, all_methods=False):
    """Apply a per-process sliding-window limit to POST requests."""
    def decorate(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if (request.method != "POST" and not all_methods) or (
                app.config.get("TESTING")
                and not app.config.get("ENABLE_RATE_LIMITING", False)
            ):
                return view(*args, **kwargs)
            config_key = {"website": "WEBSITE_RATE_LIMIT", "login": "LOGIN_RATE_LIMIT",
                          "api": "API_RATE_LIMIT"}.get(category, "ANALYSIS_RATE_LIMIT")
            limit = max(1, int(app.config[config_key]))
            window = max(1, int(app.config["RATE_LIMIT_WINDOW_SECONDS"]))
            now = time.monotonic()
            client_ip = request.remote_addr or "unknown"
            key = (category, client_ip)
            with _rate_lock:
                timestamps = _rate_windows.setdefault(key, deque())
                while timestamps and timestamps[0] <= now - window:
                    timestamps.popleft()
                if len(_rate_windows) > 1000:
                    expired_before = now - window
                    for stored_key, stored_timestamps in list(_rate_windows.items()):
                        while stored_timestamps and stored_timestamps[0] <= expired_before:
                            stored_timestamps.popleft()
                        if not stored_timestamps:
                            _rate_windows.pop(stored_key, None)
                    timestamps = _rate_windows.setdefault(key, deque())
                if len(timestamps) >= limit:
                    retry_after = max(1, math.ceil(window - (now - timestamps[0])))
                    _log_event(logging.WARNING, "rate_limit", category=category, path=request.path)
                    if request.path.startswith("/api/"):
                        response = jsonify({"error": "Too many requests. Slow down and retry later."})
                        response.status_code = 429
                    else:
                        response = make_response(
                            render_template(
                                "error.html",
                                message="Too many requests. Please wait a moment and try again.",
                            ),
                            429,
                        )
                    response.headers["Retry-After"] = str(retry_after)
                    return response
                timestamps.append(now)
            return view(*args, **kwargs)
        return wrapped
    return decorate

try:
    database.init_db(app.config["EXTENSIONGUARD_DB"])
except Exception:
    _log_event(logging.WARNING, "database_init_failed")


def _record_scan_safely(tool, subject, score, risk_level, summary):
    try:
        database.record_scan(
            tool, subject, score, risk_level, summary,
            path=app.config["EXTENSIONGUARD_DB"],
        )
    except Exception:
        _log_event(logging.WARNING, "database_write_failed", tool=tool)


def _assess_extension(manifest, purpose_profile=None):
    result = analyze_manifest(manifest, purpose_profile=purpose_profile)
    targets = extract_manifest_domain_targets(manifest)
    domain_checks = []
    eligible_targets = []
    for target in targets:
        hostname = target["hostname"]
        url_host = f"[{hostname}]" if ":" in hostname else hostname
        try:
            heuristic = analyze_website_url(f"https://{url_host}/")
        except WebsiteUrlError:
            domain_checks.append({
                "hostname": hostname,
                "sources": target["sources"],
                "external_eligible": False,
                "heuristic_score": 0,
                "findings": [{
                    "title": "Host could not be validated for URL heuristics",
                    "severity": "Informational",
                    "points": 0,
                }],
                "threat_feeds": [],
            })
            continue
        domain_checks.append({
            "hostname": hostname,
            "sources": target["sources"],
            "external_eligible": target["external_eligible"],
            "heuristic_score": heuristic["score"],
            "findings": [
                {
                    "title": finding["title"],
                    "severity": finding["severity"],
                    "points": finding["points"],
                }
                for finding in heuristic["findings"]
            ],
            "threat_feeds": [],
        })
        if target["external_eligible"]:
            eligible_targets.append({
                "hostname": hostname,
                "url": f"https://{url_host}/",
            })

    if eligible_targets:
        registry = ThreatFeedRegistry(
            providers=default_providers(db_path=app.config["EXTENSIONGUARD_DB"]),
            db_path=app.config["EXTENSIONGUARD_DB"],
        )
        feed_groups = registry.lookup_many(
            eligible_targets,
            allow_external=not app.config["DISABLE_EXTERNAL_LOOKUPS"],
        )
        feed_by_host = {
            target["hostname"]: feeds
            for target, feeds in zip(eligible_targets, feed_groups)
        }
        for domain in domain_checks:
            domain["threat_feeds"] = feed_by_host.get(domain["hostname"], [])
    result = combine_extension_domains(result, domain_checks)
    return risk_assessment.assess(result)


def _merge_code_scan(result, scan):
    """Fold the static code-scan points into the extension result."""
    result["code_scan"] = {k: scan[k] for k in ("files_scanned", "findings", "hosts", "points", "notes", "dataflow") if k in scan}
    if not scan["points"]:
        return
    result["code_points"] = scan["points"]
    if any(item["points"] >= 30 for item in scan["findings"]):
        result["critical_alerts"] = list(result.get("critical_alerts", [])) + [
            "The package code contains patterns used by credential or data-stealing extensions."]


def _build_authenticity(extension_id, identity, check_store):
    """Package-identity check plus (optionally) store reputation, in one block for the results page."""
    block = {"extension_id": extension_id, "identity": identity, "store": None, "store_error": None}
    if check_store:
        try:
            block["store"] = store_reputation.check_extension(
                extension_id, allow_external=not app.config["DISABLE_EXTERNAL_LOOKUPS"],
                path=app.config["EXTENSIONGUARD_DB"])
        except store_reputation.StoreError as exc:
            block["store_error"] = str(exc)
    return block


def _render_email_page(**context):
    context["samples"] = {
        key: label for key, (label, _) in EMAIL_SAMPLE_FILES.items()
    }
    return render_template("email.html", **context)


def _load_email_sample(sample_key):
    sample = EMAIL_SAMPLE_FILES.get(sample_key)
    if sample is None:
        raise ValueError("Choose one of the provided email samples.")
    sample_path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "samples",
        "emails",
        sample[1],
    )
    with open(sample_path, encoding="utf-8") as sample_file:
        content = sample_file.read(MAX_EMAIL_BYTES + 1)
    if len(content.encode("utf-8")) > MAX_EMAIL_BYTES:
        raise ValueError("The selected email sample exceeds the analysis limit.")
    return content


def _pdf_paragraph(value, style):
    return Paragraph(escape(str(value)), style)


def build_pdf_report(result):
    buffer = BytesIO()
    document = SimpleDocTemplate(
        buffer, pagesize=A4, rightMargin=18 * mm, leftMargin=18 * mm,
        topMargin=18 * mm, bottomMargin=18 * mm, title="Extension Security Report",
        pageCompression=0,
    )
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="ReportTitle", parent=styles["Title"], alignment=TA_CENTER,
        textColor=colors.HexColor("#142547"), fontSize=20, spaceAfter=8,
    ))
    styles.add(ParagraphStyle(
        name="ReportBody", parent=styles["BodyText"], fontSize=9, leading=13,
        textColor=colors.HexColor("#35445d"),
    ))
    styles.add(ParagraphStyle(
        name="ReportSection", parent=styles["Heading2"], fontSize=12,
        textColor=colors.HexColor("#1f4d91"), spaceBefore=12, spaceAfter=6,
    ))
    body = styles["ReportBody"]
    story = [
        Paragraph("Browser Extension Permission Risk Analyzer", styles["ReportTitle"]),
        Paragraph("Permission-based security assessment · not a malware verdict", body),
        Spacer(1, 8 * mm),
    ]
    summary = [
        [_pdf_paragraph("Extension", body), _pdf_paragraph(result["name"], body)],
        [_pdf_paragraph("Version", body), _pdf_paragraph(result["version"], body)],
        [_pdf_paragraph("Purpose context", body), _pdf_paragraph(
            f'{result["purpose"]["label"]} ({result["purpose"]["source"]})', body
        )],
        [_pdf_paragraph("Analysis date", body), _pdf_paragraph(result["analyzed_at"], body)],
        [_pdf_paragraph("Overall risk score", body), _pdf_paragraph(f'{result["score"]} / 100', body)],
        [_pdf_paragraph("Risk level", body), _pdf_paragraph(result["risk_level"], body)],
    ]
    summary_table = Table(summary, colWidths=[42 * mm, 125 * mm], hAlign="LEFT")
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#edf3fc")),
        ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor("#23395d")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#dce4ef")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))
    story.extend([summary_table, Paragraph("Score explanation", styles["ReportSection"])])
    story.append(_pdf_paragraph(
        f'The score adds required permission points ({result["score_breakdown"]["permission_points"]}), '
        f'combination points ({result["score_breakdown"]["combination_points"]}), '
        f'manifest-signal points ({result["score_breakdown"]["manifest_points"]}), and '
        f'purpose-mismatch points ({result["score_breakdown"]["purpose_penalty"]}), then subtracts '
        f'an explicit-purpose bonus ({result["score_breakdown"]["purpose_bonus"]}) and caps the result at 100. '
        f'This manifest has {result["counts"]["required"]} required permission(s) '
        f'and {result["counts"]["optional"]} optional permission(s). Optional permissions '
        "are listed separately and excluded from the score. Scores measure declared access "
        "under this prototype's rules; they do not prove malicious behavior. "
        f'{result["purpose"]["fit_summary"]}. {result["purpose"]["heuristic_note"]}',
        body,
    ))
    if result.get("domain_checks"):
        story.append(Paragraph("Referenced-domain review", styles["ReportSection"]))
        story.append(_pdf_paragraph(
            "The combined score uses the higher of the permission-only score and the weighted result "
            "(70% permission score, 30% highest domain score). A threat-feed match applies a minimum "
            "High-risk score of 61. Hostnames only are assessed; page content is not downloaded.",
            body,
        ))
        domain_rows = [[
            _pdf_paragraph("Hostname", body),
            _pdf_paragraph("Source", body),
            _pdf_paragraph("Offline score", body),
            _pdf_paragraph("Domain score", body),
            _pdf_paragraph("Feed matches", body),
        ]]
        for domain in result["domain_checks"]:
            listed = [
                item["provider"]
                for item in domain.get("threat_feeds", [])
                if item.get("status") == "listed"
            ]
            domain_rows.append([
                _pdf_paragraph(domain["hostname"], body),
                _pdf_paragraph(", ".join(domain["sources"]), body),
                _pdf_paragraph(domain["heuristic_score"], body),
                _pdf_paragraph(domain["score"], body),
                _pdf_paragraph(", ".join(listed) or "None", body),
            ])
        story.append(Table(
            domain_rows,
            colWidths=[48 * mm, 43 * mm, 25 * mm, 25 * mm, 26 * mm],
            repeatRows=1,
            hAlign="LEFT",
            style=TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#142547")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#dce4ef")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]),
        ))
    story.append(Paragraph("Detected permissions", styles["ReportSection"]))
    data = [[
        _pdf_paragraph("Status", body), _pdf_paragraph("Category", body),
        _pdf_paragraph("Permission", body), _pdf_paragraph("Purpose fit", body),
        _pdf_paragraph("Risk", body),
        _pdf_paragraph("Points", body),
    ]]
    for status, rows in (("Required", result["required_rows"]), ("Optional", result["optional_rows"])):
        for row in rows:
            data.append([
                _pdf_paragraph(status, body), _pdf_paragraph(row["category"], body),
                _pdf_paragraph(row["permission"], body),
                _pdf_paragraph(
                    f'{row["purpose_fit"]}: {row["purpose_reason"]}', body
                ),
                _pdf_paragraph(row["risk"], body),
                _pdf_paragraph(row["points"], body),
            ])
    if len(data) == 1:
        data.append([_pdf_paragraph("None", body), "", "", "", "", ""])
    permissions_table = Table(
        data, colWidths=[17 * mm, 34 * mm, 39 * mm, 48 * mm, 16 * mm, 13 * mm],
        repeatRows=1, hAlign="LEFT",
    )
    permissions_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#142547")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#dce4ef")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f7f9fc")]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(permissions_table)
    if result["findings"]:
        story.append(Paragraph("Combination and manifest findings", styles["ReportSection"]))
        finding_rows = [[
            _pdf_paragraph("Finding", body),
            _pdf_paragraph("Severity", body),
            _pdf_paragraph("Points", body),
        ]]
        finding_rows.extend([
            _pdf_paragraph(
                item["title"]
                + (
                    f' — indicative mapping: {item["mitre_tag"]} {item["mitre_name"]}'
                    if item.get("mitre_tag")
                    else ""
                ),
                body,
            ),
            _pdf_paragraph(item["severity"], body),
            _pdf_paragraph(item["points"], body),
        ] for item in result["findings"])
        story.append(Table(
            finding_rows,
            colWidths=[120 * mm, 27 * mm, 20 * mm],
            repeatRows=1,
            hAlign="LEFT",
            style=TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#142547")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#dce4ef")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]),
        ))
    story.append(Paragraph("Security recommendations", styles["ReportSection"]))
    story.extend(Paragraph(f"• {escape(item)}", body) for item in result["recommendations"])

    def add_footer(canvas, _doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#748198"))
        canvas.drawString(18 * mm, 10 * mm, "Permission risk assessment · Review access before installing")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {canvas.getPageNumber()}")
        canvas.restoreState()

    document.build(story, onFirstPage=add_footer, onLaterPages=add_footer)
    buffer.seek(0)
    return buffer.getvalue()


def build_dashboard_pdf(data, selected_tool):
    buffer = BytesIO()
    document = SimpleDocTemplate(
        buffer, pagesize=A4, rightMargin=18 * mm, leftMargin=18 * mm,
        topMargin=18 * mm, bottomMargin=18 * mm, title="ExtensionGuard Dashboard",
    )
    styles = getSampleStyleSheet()
    body = styles["BodyText"]
    section = styles["Heading2"]
    story = [
        Paragraph("ExtensionGuard Scan Dashboard", styles["Title"]),
        _pdf_paragraph(
            f'Period: last {data["days"]} days · Tool: {selected_tool or "All tools"} · '
            f'Generated: {time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())}',
            body,
        ),
        Spacer(1, 5 * mm),
        Paragraph("Overview", section),
    ]
    overview = [
        [_pdf_paragraph("Metric", body), _pdf_paragraph("Value", body)],
        [_pdf_paragraph("Scans", body), _pdf_paragraph(data["total"], body)],
        [
            _pdf_paragraph("Average score", body),
            _pdf_paragraph(
                f'{data["average_score"]:.2f}' if data["average_score"] is not None else "N/A",
                body,
            ),
        ],
    ]
    overview_table = Table(overview, colWidths=[72 * mm, 95 * mm], hAlign="LEFT")
    overview_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#edf3fc")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#dce4ef")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(overview_table)

    for heading, values in (
        ("Scans by tool", data["by_tool"]),
        ("Scans by risk level", data["by_risk_level"]),
        ("Daily activity (UTC)", data["activity"]),
    ):
        story.append(Paragraph(heading, section))
        rows = [[_pdf_paragraph("Category", body), _pdf_paragraph("Count", body)]]
        rows.extend(
            [_pdf_paragraph(label, body), _pdf_paragraph(count, body)]
            for label, count in values.items()
        )
        table = Table(rows, colWidths=[72 * mm, 95 * mm], hAlign="LEFT")
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#edf3fc")),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#dce4ef")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 7),
            ("RIGHTPADDING", (0, 0), (-1, -1), 7),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        story.append(table)

    story.append(Paragraph("Security posture", section))
    posture_finding = (
        data["posture_top_finding"]["title"]
        if data["posture_top_finding"]
        else "No finding recorded"
    )
    story.append(_pdf_paragraph(
        f'{data["high_risk_last_7_days"]} High-risk result(s) in the last 7 days; '
        f'most common finding among those results: {posture_finding}.',
        body,
    ))

    story.append(Paragraph("Top findings", section))
    finding_rows = [[
        _pdf_paragraph("Finding", body),
        _pdf_paragraph("Scans", body),
    ]]
    finding_rows.extend([
        _pdf_paragraph(item["title"], body),
        _pdf_paragraph(item["count"], body),
    ] for item in data["top_findings"])
    if len(finding_rows) == 1:
        finding_rows.append([_pdf_paragraph("No finding titles", body), ""])
    story.append(Table(finding_rows, colWidths=[120 * mm, 47 * mm], hAlign="LEFT"))

    story.append(Paragraph("Highest-risk scans", section))
    highest_rows = [[
        _pdf_paragraph("Tool", body),
        _pdf_paragraph("Subject", body),
        _pdf_paragraph("Score", body),
        _pdf_paragraph("Level", body),
    ]]
    highest_rows.extend([
        _pdf_paragraph(row["tool"], body),
        _pdf_paragraph(row["subject"], body),
        _pdf_paragraph(row["score"], body),
        _pdf_paragraph(row["risk_level"], body),
    ] for row in data["highest_risk_scans"])
    if len(highest_rows) == 1:
        highest_rows.append([_pdf_paragraph("No scans in this period", body), "", "", ""])
    story.append(Table(
        highest_rows,
        colWidths=[30 * mm, 92 * mm, 20 * mm, 25 * mm],
        repeatRows=1,
        hAlign="LEFT",
    ))

    story.append(Paragraph("Recent scans", section))
    recent_rows = [[
        _pdf_paragraph("Date (UTC)", body),
        _pdf_paragraph("Tool", body),
        _pdf_paragraph("Subject", body),
        _pdf_paragraph("Score", body),
        _pdf_paragraph("Level", body),
    ]]
    recent_rows.extend([
        _pdf_paragraph(row["created_at"], body),
        _pdf_paragraph(row["tool"], body),
        _pdf_paragraph(row["subject"], body),
        _pdf_paragraph(row["score"], body),
        _pdf_paragraph(row["risk_level"], body),
    ] for row in data["recent_scans"])
    if len(recent_rows) == 1:
        recent_rows.append([_pdf_paragraph("No scans in this period", body), "", "", "", ""])
    recent_table = Table(
        recent_rows,
        colWidths=[39 * mm, 25 * mm, 55 * mm, 18 * mm, 30 * mm],
        repeatRows=1,
        hAlign="LEFT",
    )
    recent_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#142547")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#dce4ef")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(recent_table)
    story.append(Spacer(1, 4 * mm))
    story.append(_pdf_paragraph(
        "Dashboard scores summarize tool-specific signals and are not proof that an item is safe or malicious.",
        body,
    ))
    document.build(story)
    buffer.seek(0)
    return buffer.getvalue()


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    connect = "'self'"
    if request.path.startswith("/tools/breach-checker") and not app.config["DISABLE_EXTERNAL_LOOKUPS"]:
        connect += " https://api.xposedornot.com"      # only the breach page may call the breach service from the browser
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self'; script-src 'self'; "
        f"connect-src {connect}; "
        "img-src 'self' data:; font-src 'self'; object-src 'none'; "
        "base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    )
    if response.status_code >= 400:
        _log_event(
            logging.WARNING,
            "request_error",
            method=request.method,
            path=request.path,
            status=response.status_code,
        )
    if (request.endpoint or "").startswith(("admin.", "api.")):
        response.headers["Cache-Control"] = "no-store"
    if request.endpoint in {
        "analyze", "website_analyzer", "password_checker", "email_analyzer", "lookalike_checker", "breach_checker_page", "store_reputation_page",
        "history_detail", "history", "history_export", "dashboard",
        "dashboard_export", "dashboard_pdf"
    }:
        if (
            request.endpoint in {"password_checker", "email_analyzer", "breach_checker_page"}
            or request.method == "POST"
            or request.endpoint in {
                "history_detail", "history", "dashboard",
                "dashboard_export", "dashboard_pdf",
            }
        ):
            response.headers["Cache-Control"] = "no-store"
    return response


_admin_bp, _api_bp = create_blueprints(rate_limit, lambda url: run_website_check(url))
app.register_blueprint(_admin_bp)
app.register_blueprint(_api_bp)
@app.before_request
def allow_package_uploads():
    """Extension packages may be up to 8 MB; every other request keeps the 1 MB limit."""
    if request.method == "POST" and request.path in {"/analyze", "/tools/extension-analyzer"}:
        request.max_content_length = extension_scanner.MAX_PACKAGE_BYTES + 64 * 1024


_watch_hours = os.environ.get("EXTENSIONGUARD_WATCH_INTERVAL_HOURS", "0")
if _watch_hours.isdigit() and int(_watch_hours) > 0 and not os.environ.get("EXTENSIONGUARD_DISABLE_EXTERNAL"):
    domain_monitor.start_scheduler(int(_watch_hours), app.config["EXTENSIONGUARD_DB"])


app.before_request(load_current_user)
app.before_request(require_login_gate)


@app.before_request
def enforce_csrf():
    if request.method != "POST" or request.path.startswith("/api/v1/"):
        return None
    expected = session.get("_csrf_token")
    supplied = request.form.get("csrf_token", "")
    if not expected or not supplied or not secrets.compare_digest(expected, supplied):
        _log_event(
            logging.WARNING,
            "csrf_failure",
            method=request.method,
            path=request.path,
        )
        return render_template(
            "error.html",
            message="Your form could not be verified. Reload the page and try again.",
        ), 400
    return None


@app.context_processor
def inject_csrf_token():
    def csrf_token():
        token = session.get("_csrf_token")
        if token is None:
            token = secrets.token_urlsafe(32)
            session["_csrf_token"] = token
        return token
    return {
        "csrf_token": csrf_token,
        "purpose_profiles": PURPOSE_PROFILES,
        "current_user": g.get("user"),
        "external_disabled": app.config["DISABLE_EXTERNAL_LOOKUPS"],
    }


@app.route("/")
def index():
    return render_template("index.html")


@app.get("/privacy")
def privacy():
    return render_template("privacy.html")


def _policy_summary(result):
    decision = result.get("policy")
    if not decision:
        return {}
    return {"policy": {"action": decision["action"], "entry": decision["value"][:100]}}


def run_website_check(url):
    """Website checker + allow/block policy; shared by the web page and the API."""
    result = analyze_website(
        url,
        reputation_api_key=(
            None
            if app.config["DISABLE_EXTERNAL_LOOKUPS"]
            else os.environ.get("VIRUSTOTAL_API_KEY")
        ),
        allow_external=not app.config["DISABLE_EXTERNAL_LOOKUPS"],
        db_path=app.config["EXTENSIONGUARD_DB"],
    )
    allow_external = not app.config["DISABLE_EXTERNAL_LOOKUPS"]
    website_review.run_parallel(result, allow_external)
    decision = policy.match_domain(result["hostname"], path=app.config["EXTENSIONGUARD_DB"])
    if decision:
        policy.apply_policy(result, decision)
    result["findings"].sort(key=lambda item: (-item.get("points", 0), item["title"]))
    website_review.build_review(result, allow_external)
    return result


def _website_response(website_url):
    try:
        result = run_website_check(website_url)
    except WebsiteUrlError as exc:
        return render_template("website.html", error=str(exc), website_url=website_url), 400
    previous = None
    try:
        previous = database.last_scan("website", result["hostname"], path=app.config["EXTENSIONGUARD_DB"])
    except Exception:
        previous = None
    _record_scan_safely(
        "website",
        result["hostname"],
        result["score"],
        result["risk_level"],
        {
            "top_findings": [finding["title"] for finding in result["findings"][:5]],
            "trust_score": result["review"]["trust_score"],
            "verdict": result["review"]["verdict"],
            **_policy_summary(result),
        },
    )
    return render_template("website.html", result=result, website_url=result["url"], previous=previous)


@app.route("/website-analyzer", methods=["GET", "POST"])
@app.route("/tools/website-checker", methods=["GET", "POST"])
@rate_limit("website")
def website_analyzer():
    if request.method == "GET":
        return render_template("website.html", website_url=request.args.get("url", "")[:2000])
    return _website_response(request.form.get("website_url", ""))


_EMAIL_LIKE = re.compile(r"^[^@\s/:]+@[^@\s/:]+\.[^@\s/:]{2,}$")


@app.route("/check", methods=["GET", "POST"])
@rate_limit("website")
def check_everything():
    """One box: a link or domain gets the full website review; an email address gets a breach check."""
    if request.method == "GET":
        return render_template("check.html", value=request.args.get("v", "")[:2000],
                               external_disabled=app.config["DISABLE_EXTERNAL_LOOKUPS"])
    value = (request.form.get("value") or "").strip()
    if not value:
        return render_template("check.html", error="Enter a link, a domain or an email address."), 400
    if _EMAIL_LIKE.match(value):
        provider = breach_checker.provider_name()
        external_disabled = app.config["DISABLE_EXTERNAL_LOOKUPS"]
        if external_disabled:
            return render_template("breach.html", external_disabled=True, provider=provider,
                                   error="External lookups are disabled, so breach checks are unavailable."), 400
        if not request.form.get("consent"):
            return render_template("check.html", value=value, need_consent=True,
                                   error="That looks like an email address. Tick the box to allow sending it to the breach service."), 400
        try:
            result = breach_checker.check_email(value)
        except breach_checker.BreachCheckError as exc:
            return render_template("breach.html", external_disabled=False, provider=provider, email=value, error=str(exc)), 400
        return render_template("breach.html", external_disabled=False, provider=provider, result=result,
                               email_for_fallback=value if result.get("browser_fallback") else None)
    return _website_response(value)


@app.route("/tools/lookalike-checker", methods=["GET", "POST"])
@rate_limit("website")
def lookalike_checker_page():
    if request.method == "GET":
        return render_template("lookalike.html")
    url = request.form.get("website_url", "")
    claimed = request.form.get("claimed_domain", "")
    try:
        result = lookalike_checker.analyze_lookalike(
            url,
            claimed_domain=claimed,
            allow_external=not app.config["DISABLE_EXTERNAL_LOOKUPS"],
            db_path=app.config["EXTENSIONGUARD_DB"],
        )
    except (WebsiteUrlError, lookalike_checker.LookalikeError) as exc:
        return render_template("lookalike.html", error=str(exc), website_url=url, claimed_domain=claimed), 400
    decision = policy.match_domain(result["hostname"], path=app.config["EXTENSIONGUARD_DB"])
    if decision:
        policy.apply_policy(result, decision)
        result["findings"].sort(key=lambda item: (-item.get("points", 0), item["title"]))
    _record_scan_safely(
        "lookalike",
        result["hostname"],
        result["score"],
        result["risk_level"],
        {
            "top_findings": [finding["title"] for finding in result["findings"][:5]],
            "matched_site": (result["matched_site"] or {}).get("name"),
            "critical_alerts": result["critical_alerts"],
            **_policy_summary(result),
        },
    )
    return render_template("lookalike.html", result=result, website_url=result["url"],
                           claimed_domain=claimed)


@app.route("/tools/store-reputation", methods=["GET", "POST"])
@rate_limit("website")
def store_reputation_page():
    external_disabled = app.config["DISABLE_EXTERNAL_LOOKUPS"]
    if request.method == "GET":
        return render_template("store.html", external_disabled=external_disabled,
                               extension=(request.args.get("id") or "")[:120])
    value = request.form.get("extension", "")
    try:
        manual = None
        if request.form.get("mode") == "manual":
            manual = store_reputation.manual_profile(request.form)
        result = store_reputation.check_extension(
            value, allow_external=not external_disabled, manual=manual,
            path=app.config["EXTENSIONGUARD_DB"],
        )
    except store_reputation.StoreError as exc:
        return render_template("store.html", external_disabled=external_disabled, extension=value[:120],
                               error=str(exc), show_manual=True), 400
    result = dict(result)
    decision = policy.match_extension(result["extension_id"], (result["profile"] or {}).get("name"),
                                      path=app.config["EXTENSIONGUARD_DB"])
    if decision:
        result["policy"] = decision
    return render_template("store.html", external_disabled=external_disabled, extension=value[:120], result=result)


@app.route("/tools/breach-checker", methods=["GET", "POST"])
@rate_limit("website")
def breach_checker_page():
    external_disabled = app.config["DISABLE_EXTERNAL_LOOKUPS"]
    provider = breach_checker.provider_name()
    if request.method == "GET":
        return render_template("breach.html", external_disabled=external_disabled, provider=provider)
    email_value = request.form.get("email", "")
    if external_disabled:
        return render_template("breach.html", external_disabled=True, provider=provider,
                               error="External lookups are disabled, so breach checks are unavailable."), 400
    if not request.form.get("consent"):
        return render_template("breach.html", external_disabled=False, provider=provider, email=email_value,
                               error="Please confirm the box: the address is sent to the breach service."), 400
    try:
        result = breach_checker.check_email(email_value)
    except breach_checker.BreachCheckError as exc:
        return render_template("breach.html", external_disabled=False, provider=provider,
                               email=email_value, error=str(exc)), 400
    # Deliberately not saved to history or logs: the address is personal data.
    return render_template("breach.html", external_disabled=False, provider=provider, result=result,
                           email_for_fallback=email_value if result.get("browser_fallback") else None)


@app.route("/tools/breach-checker/browser", methods=["POST"])
@rate_limit("website")
def breach_from_browser():
    """Fallback: the browser asked the breach service itself (this server is blocked); we parse and display it."""
    provider = breach_checker.provider_name()
    email_value = request.form.get("email", "")
    if app.config["DISABLE_EXTERNAL_LOOKUPS"] or not request.form.get("consent"):
        return render_template("breach.html", external_disabled=app.config["DISABLE_EXTERNAL_LOOKUPS"], provider=provider,
                               email=email_value, error="Lookups are disabled or the consent box was not ticked."), 400
    try:
        result = breach_checker.check_email_from_browser(
            email_value, request.form.get("check_status"), request.form.get("check_json", ""),
            request.form.get("analytics_json", ""))
    except breach_checker.BreachCheckError as exc:
        return render_template("breach.html", external_disabled=False, provider=provider, email=email_value, error=str(exc)), 400
    return render_template("breach.html", external_disabled=False, provider=provider, result=result)


@app.route("/tools/breach-checker/diagnose", methods=["POST"])
@rate_limit("website")
def breach_diagnose():
    """Probe each breach service from this server so the person can see exactly which one fails and why."""
    external_disabled = app.config["DISABLE_EXTERNAL_LOOKUPS"]
    provider = breach_checker.provider_name()
    if external_disabled:
        return render_template("breach.html", external_disabled=True, provider=provider,
                               error="External lookups are disabled, so nothing can be tested."), 400
    return render_template("breach.html", external_disabled=False, provider=provider,
                           diagnosis=breach_checker.diagnose())


@app.route("/tools/password-checker", methods=["GET", "POST"])
@rate_limit("analysis")
def password_checker():
    external_disabled = app.config["DISABLE_EXTERNAL_LOOKUPS"]
    passphrase_words = load_passphrase_words()
    if request.method == "GET":
        return render_template(
            "password.html",
            external_disabled=external_disabled,
            passphrase_words=passphrase_words,
        )

    if request.form.get("action") != "check":
        return render_template(
            "password.html",
            error="Choose a password to check.",
            external_disabled=external_disabled,
            passphrase_words=passphrase_words,
        ), 400
    try:
        result = analyze_password(
            request.form.get("password", ""),
            check_breach=request.form.get("check_breach") == "on",
            external_disabled=external_disabled,
        )
    except ValueError as exc:
        return render_template(
            "password.html",
            error=str(exc),
            external_disabled=external_disabled,
            passphrase_words=passphrase_words,
        ), 400

    risk_score = 100 - result["strength"]
    risk_level = "Low" if risk_score <= 30 else "Medium" if risk_score <= 60 else "High"
    history_findings = [
        finding["title"]
        for finding in result["findings"]
        if finding.get("severity") in {"Critical", "High", "Medium"}
    ]
    _record_scan_safely(
        "password",
        "Password check",
        risk_score,
        risk_level,
        {"top_findings": history_findings[:5]},
    )
    return render_template(
        "password.html",
        result=result,
        external_disabled=external_disabled,
        passphrase_words=passphrase_words,
    )


@app.route("/tools/email-analyzer", methods=["GET", "POST"])
@rate_limit("analysis")
def email_analyzer():
    if request.method == "GET":
        sample_key = request.args.get("sample")
        sample_text = ""
        if sample_key:
            try:
                sample_text = _load_email_sample(sample_key)
            except ValueError as exc:
                return _render_email_page(error=str(exc)), 400
            except OSError:
                _log_event(logging.ERROR, "email_sample_unavailable")
                return _render_email_page(error="The selected sample could not be loaded."), 500
        return _render_email_page(sample_text=sample_text, selected_sample=sample_key)

    uploaded = request.files.get("email_file")
    if uploaded is not None and uploaded.filename:
        message = uploaded.read(MAX_EMAIL_BYTES + 1)
        if len(message) > MAX_EMAIL_BYTES:
            return _render_email_page(
                error="The email exceeds the 1 MB analysis limit.",
            ), 400
    else:
        message = request.form.get("email_text", "")

    online_feeds_requested = request.form.get("online_feed_check") == "on"
    online_feeds_enabled = (
        online_feeds_requested and not app.config["DISABLE_EXTERNAL_LOOKUPS"]
    )
    try:
        result = analyze_email(message, include_link_targets=True)
    except EmailAnalysisError as exc:
        return _render_email_page(error=str(exc)), 400

    link_targets = result.pop("link_targets", [])
    registry = ThreatFeedRegistry(
        providers=default_providers(db_path=app.config["EXTENSIONGUARD_DB"]),
        db_path=app.config["EXTENSIONGUARD_DB"],
    )
    online_targets = link_targets[:10] if online_feeds_enabled else []
    remaining_targets = link_targets[len(online_targets):]
    feed_results = (
        registry.lookup_many(
            online_targets,
            allow_external=online_feeds_enabled,
        )
        if online_targets
        else []
    )
    if remaining_targets:
        feed_results.extend(
            registry.lookup_many(remaining_targets, allow_external=False)
        )

    for index, link in enumerate(result["links"]):
        provider_results = feed_results[index] if index < len(feed_results) else []
        link["threat_feeds"] = provider_results

    for attachment in result["attachments"]:
        attachment["threat_feeds"] = [
            item
            for item in registry.lookup_hash_from_cache(attachment["sha256"])
            if item.get("status") == "listed"
        ]
    apply_email_feed_evidence(result)
    for link in result["links"]:
        decision = policy.match_domain(link["hostname"], path=app.config["EXTENSIONGUARD_DB"])
        if decision and decision["action"] == "block":
            policy.apply_policy(result, decision)
            result["findings"].sort(key=lambda item: (-item.get("points", 0), item["title"]))
            break
    result["online_feeds_requested"] = online_feeds_requested
    result["online_feeds_enabled"] = online_feeds_enabled
    result["online_feed_limit_reached"] = (
        online_feeds_enabled and len(link_targets) > 10
    )
    result["highest_risk_link"] = max(
        result["links"], key=lambda item: item["score"], default=None
    )

    _record_scan_safely(
        "email",
        "Email analysis",
        result["score"],
        result["risk_level"],
        {
            "counts": {
                "findings": len(result["findings"]),
                "links": result["link_count"],
                "attachments": len(result["attachments"]),
            },
            "top_findings": [finding["title"] for finding in result["findings"][:5]],
            "combined_score": result["combined_score"],
            "combined_risk_level": result["combined_risk_level"],
            "critical_alerts": result["critical_alerts"],
            **_policy_summary(result),
        },
    )
    return _render_email_page(result=result)


def _dashboard_filters():
    selected_tool = request.args.get("tool") or None
    if selected_tool not in database.ALLOWED_TOOLS:
        selected_tool = None
    try:
        days = int(request.args.get("days", "30"))
    except ValueError:
        days = 30
    if days not in {7, 30, 90}:
        days = 30
    return selected_tool, days


@app.get("/dashboard")
def dashboard():
    selected_tool, days = _dashboard_filters()
    data = database.dashboard_stats(
        selected_tool,
        days,
        path=app.config["EXTENSIONGUARD_DB"],
    )
    counts = data["by_risk_level"]
    total_rated = sum(counts.values())
    health = None
    if total_rated:
        pct = round(100 * (counts.get("Low", 0) + 0.5 * counts.get("Medium", 0)) / total_rated)
        tone = "low" if pct >= 75 else "medium" if pct >= 50 else "high"
        health = {"pct": pct, "tone": tone, "total": total_rated, "high": counts.get("High", 0),
                  "title": {"low": "Your recent checks look healthy.", "medium": "Your recent checks show some concerns.",
                            "high": "Your recent checks show many risky results."}[tone]}
    return render_template(
        "dashboard.html",
        health=health,
        device_alerts=inventory.alert_count(path=app.config["EXTENSIONGUARD_DB"]),
        recent_device_alerts=inventory.recent_alerts(path=app.config["EXTENSIONGUARD_DB"]),
        data=data,
        tool=selected_tool,
        days=days,
        tool_max=max(data["by_tool"].values()) or 1,
        risk_max=max(data["by_risk_level"].values()) or 1,
        activity_max=max(data["activity"].values()) or 1,
    )


@app.get("/health")
def health_check():
    """Liveness and readiness for hosting platforms and monitors. No secrets, no personal data."""
    try:
        with database.connection(app.config["EXTENSIONGUARD_DB"]) as conn:
            conn.execute("SELECT 1").fetchone()
        db_ok = True
    except Exception:
        db_ok = False
    body = {"status": "ok" if db_ok else "degraded", "database": "ok" if db_ok else "unavailable",
            "external_lookups": not app.config["DISABLE_EXTERNAL_LOOKUPS"]}
    return jsonify(body), (200 if db_ok else 503)


@app.get("/dashboard/export.csv")
def dashboard_export():
    selected_tool, days = _dashboard_filters()
    data = database.dashboard_stats(
        selected_tool,
        days,
        path=app.config["EXTENSIONGUARD_DB"],
    )
    output = StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(["Metric", "Category", "Value"])
    writer.writerow(["Total scans", "", _safe_csv_cell(data["total"])])
    writer.writerow([
        "Average score",
        "",
        _safe_csv_cell(
            f'{data["average_score"]:.2f}' if data["average_score"] is not None else "N/A"
        ),
    ])
    for metric, values in (
        ("Scans by tool", data["by_tool"]),
        ("Scans by risk level", data["by_risk_level"]),
        ("Daily activity (UTC)", data["activity"]),
    ):
        for category, count in values.items():
            writer.writerow([
                metric,
                _safe_csv_cell(category),
                _safe_csv_cell(count),
            ])
    posture_finding = (
        data["posture_top_finding"]["title"]
        if data["posture_top_finding"]
        else "No finding recorded"
    )
    writer.writerow([
        "High-risk results (last 7 days)",
        "",
        _safe_csv_cell(data["high_risk_last_7_days"]),
    ])
    writer.writerow([
        "Most common High-risk finding",
        "",
        _safe_csv_cell(posture_finding),
    ])
    for finding in data["top_findings"]:
        writer.writerow([
            "Top finding",
            _safe_csv_cell(finding["title"]),
            _safe_csv_cell(finding["count"]),
        ])
    for scan in data["highest_risk_scans"]:
        writer.writerow([
            "Highest-risk scan",
            _safe_csv_cell(f'{scan["tool"]}: {scan["subject"]}'),
            _safe_csv_cell(f'{scan["score"]}/100 {scan["risk_level"]}'),
        ])
    response = make_response(output.getvalue())
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = 'attachment; filename="extensionguard-dashboard.csv"'
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/dashboard/report.pdf")
def dashboard_pdf():
    selected_tool, days = _dashboard_filters()
    data = database.dashboard_stats(
        selected_tool,
        days,
        path=app.config["EXTENSIONGUARD_DB"],
    )
    response = make_response(build_dashboard_pdf(data, selected_tool))
    response.headers["Content-Type"] = "application/pdf"
    response.headers["Content-Disposition"] = 'attachment; filename="extensionguard-dashboard.pdf"'
    response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/analyze", methods=["GET", "POST"])
@app.route("/tools/extension-analyzer", methods=["GET", "POST"])
@rate_limit("analysis")
def analyze():
    if request.method == "GET":
        ref = request.args.get("ext", "")[:300]
        return render_template("upload.html", prefill_ref=ref if re.fullmatch(r"[a-p]{32}", ref) else "")

    package_scan = None
    package_identity = None
    extension_ref_id = None
    blob = None
    try:
        mode = request.form.get("mode", "upload")
        if mode == "store":
            if app.config["DISABLE_EXTERNAL_LOOKUPS"]:
                raise ManifestError("External lookups are disabled, so extensions cannot be downloaded. Upload its files instead.")
            try:
                extension_ref_id = store_reputation.extract_extension_id(request.form.get("extension_ref", ""))
                blob = extension_fetch.fetch_crx(extension_ref_id)
                package_scan = extension_scanner.scan_package(blob)
            except (store_reputation.StoreError, extension_fetch.FetchError, extension_scanner.PackageError) as exc:
                raise ManifestError(str(exc))
            manifest = package_scan["manifest"]
            package_identity = extension_fetch.crx_identity(blob, extension_ref_id)
        elif mode == "manual":
            raw = request.form.get("manual_permissions", "")
            permissions = [item.strip() for item in raw.split(",") if item.strip()]
            if not permissions:
                raise ManifestError("Enter at least one permission, separated by commas.")
            host_permissions = [
                item for item in permissions
                if "://" in item or item.startswith("<all_urls")
            ]
            api_permissions = [item for item in permissions if item not in host_permissions]
            manifest = {
                "manifest_version": 3,
                "name": request.form.get("manual_name", "").strip() or "Manual permission test",
                "version": "1.0",
                "permissions": api_permissions,
                "host_permissions": host_permissions,
            }
        else:
            uploaded = request.files.get("manifest")
            if uploaded is None or not uploaded.filename:
                raise ManifestError("Choose a manifest.json file or an extension package (.zip / .crx).")
            filename = uploaded.filename.lower()
            if filename.endswith((".zip", ".crx")):
                blob = uploaded.read(extension_scanner.MAX_PACKAGE_BYTES + 1)
                try:
                    package_scan = extension_scanner.scan_package(blob)
                except extension_scanner.PackageError as exc:
                    raise ManifestError(str(exc))
                manifest = package_scan["manifest"]
            elif filename.endswith(".json"):
                raw_bytes = uploaded.read(1_048_577)
                if len(raw_bytes) > 1_048_576:
                    raise RequestEntityTooLarge()
                if not raw_bytes.strip():
                    raise ManifestError("The uploaded file is empty.")
                try:
                    manifest = json.loads(raw_bytes.decode("utf-8-sig"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    raise ManifestError("The uploaded file is not valid UTF-8 JSON.")
            else:
                raise ManifestError("Only manifest.json, .zip or .crx files are accepted.")
        purpose_profile = request.form.get("purpose_profile") or None
        result = _assess_extension(manifest, purpose_profile=purpose_profile)
        if package_scan:
            _merge_code_scan(result, package_scan)
        history_id = extension_ref_id or (request.form.get("extension_id") or "").strip().lower()
        if not history_id and blob is not None:
            try:
                history_id = (extension_fetch.crx_identity(blob, None) or {}).get("package_id") or ""
            except Exception:
                history_id = ""
        try:
            change = version_diff.record_and_diff(
                history_id, manifest, package_scan, blob, path=app.config["EXTENSIONGUARD_DB"])
        except Exception:
            change = None
        if change:
            result["version_diff"] = change
        try:
            model = extension_model.load()
            if model:
                feats = extension_signals.features(manifest, package_scan)
                prob = extension_model.predict(model, feats)
                result["model_estimate"] = {
                    "probability": round(prob * 100), "n_train": model.get("n_train"),
                    "n_malicious": model.get("n_malicious"), "has_code": package_scan is not None,
                    "reasons": extension_model.explain(model, feats)}
        except Exception:
            pass
        if package_identity is not None:
            result["authenticity"] = _build_authenticity(
                extension_ref_id, package_identity, check_store=request.form.get("check_store") == "on")
        store_block = (result.get("authenticity") or {}).get("store")
        risk_assessment.assess(result, package_scan=package_scan, store=store_block, version_diff=result.get("version_diff"))
        decision = policy.match_extension(
            extension_ref_id or (request.form.get("extension_id") or "").strip(), result["name"],
            path=app.config["EXTENSIONGUARD_DB"],
        )
        if decision:
            policy.apply_policy(result, decision)
        finding_titles = [item["title"] for item in result["findings"]]
        if result.get("code_scan"):
            finding_titles = [f'Code: {item["title"]}' for item in result["code_scan"]["findings"]] + finding_titles
        finding_titles.extend(
            f'High-impact permission: {row["permission"]}'
            for row in result["required_rows"]
            if row["risk"] == "High"
        )
        _record_scan_safely(
            "extension",
            result["name"],
            result["score"],
            result["risk_level"],
            {
                "counts": result["counts"],
                "top_findings": list(dict.fromkeys(finding_titles))[:5],
                "combined_score": result["combined_score"],
                "combined_risk_level": result["combined_risk_level"],
                "permission_score": result["permission_score"],
                "highest_domain_score": result["domain_score"],
                "domains_checked": len(result["domain_checks"]),
                "critical_alerts": result["critical_alerts"],
                **_policy_summary(result),
            },
        )
        return render_template("results.html", result=result)
    except ManifestError as exc:
        return render_template("upload.html", error=str(exc)), 400
    except RequestEntityTooLarge:
        return render_template("upload.html", error="The file exceeds the 1 MB upload limit."), 413


def _compare_side(uploaded, purpose_profile):
    """Score one uploaded manifest.json or package the same way the single checker does."""
    if uploaded is None or not uploaded.filename:
        raise ManifestError("Choose a manifest.json or package for both extensions.")
    name = uploaded.filename.lower()
    package_scan = None
    if name.endswith((".zip", ".crx")):
        blob = uploaded.read(extension_scanner.MAX_PACKAGE_BYTES + 1)
        try:
            package_scan = extension_scanner.scan_package(blob)
        except extension_scanner.PackageError as exc:
            raise ManifestError(str(exc))
        manifest = package_scan["manifest"]
    elif name.endswith(".json"):
        raw = uploaded.read(1_048_577)
        if len(raw) > 1_048_576:
            raise ManifestError("A manifest is larger than the 1 MB limit.")
        try:
            manifest = json.loads(raw.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ManifestError("A manifest is not valid UTF-8 JSON.")
    else:
        raise ManifestError("Only manifest.json, .zip or .crx files can be compared.")
    result = _assess_extension(manifest, purpose_profile=purpose_profile)
    if package_scan:
        _merge_code_scan(result, package_scan)
    risk_assessment.assess(result, package_scan=package_scan)
    return result


def _compare_verdict(a, b):
    """Plain comparison. It says which access is more reliably explained, never which extension is safe."""
    diff = a["score"] - b["score"]
    if abs(diff) < 8:
        return "Similar risk", "Both extensions land in a similar place. Compare what each one needs for its job instead.", "unknown"
    lower, higher = (b, a) if diff > 0 else (a, b)
    return (f"{lower['name']} is lower risk",
            f"Its risk score is {abs(diff)} points lower. This is a comparison of the checked permissions and evidence, not proof that either one is safe.",
            "low")


@app.route("/tools/compare-extensions", methods=["GET", "POST"])
@rate_limit("analysis")
def compare_extensions():
    if request.method == "GET":
        return render_template("compare.html")
    purpose = request.form.get("purpose_profile") or None
    try:
        left = _compare_side(request.files.get("manifest_a"), purpose)
        right = _compare_side(request.files.get("manifest_b"), purpose)
    except ManifestError as exc:
        return render_template("compare.html", error=str(exc)), 400
    title, text, tone = _compare_verdict(left, right)
    return render_template("compare.html", left=left, right=right, verdict_title=title, verdict_text=text, verdict_tone=tone)


@app.post("/report")
@app.post("/tools/extension-analyzer/report")
@rate_limit("analysis")
def download_report():
    try:
        manifest = json.loads(request.form.get("manifest_json", ""))
        result = _assess_extension(
            manifest,
            purpose_profile=request.form.get("purpose_profile") or None,
        )
    except (json.JSONDecodeError, ManifestError):
        return render_template(
            "upload.html", error="The report request did not contain a valid Manifest V3 document."
        ), 400
    response = make_response(build_pdf_report(result))
    response.headers["Content-Type"] = "application/pdf"
    response.headers["Content-Disposition"] = 'attachment; filename="extension-security-report.pdf"'
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/history")
def history():
    selected_tool = request.args.get("tool") or None
    if selected_tool not in database.ALLOWED_TOOLS:
        selected_tool = None
    requested_risk_level = request.args.get("risk_level", "").lower()
    risk_levels = {"low": "Low", "medium": "Medium", "high": "High"}
    selected_risk_level = risk_levels.get(requested_risk_level)
    try:
        page = max(1, int(request.args.get("page", "1")))
    except ValueError:
        page = 1
    page_size = 20
    rows = database.list_scans(
        selected_tool,
        limit=page_size + 1,
        offset=(page - 1) * page_size,
        path=app.config["EXTENSIONGUARD_DB"],
        risk_level=selected_risk_level,
    )
    has_next = len(rows) > page_size
    return render_template(
        "history.html",
        scans=rows[:page_size],
        tool=selected_tool,
        risk_level=selected_risk_level,
        page=page,
        has_next=has_next,
    )


@app.get("/history/<int:scan_id>")
def history_detail(scan_id):
    scan = database.get_scan(scan_id, path=app.config["EXTENSIONGUARD_DB"])
    if scan is None:
        return render_template("history_detail.html", scan=None), 404
    scan["summary"] = json.loads(scan["summary_json"])
    return render_template("history_detail.html", scan=scan)


@app.post("/history/<int:scan_id>/delete")
def history_delete(scan_id):
    database.delete_scan(scan_id, path=app.config["EXTENSIONGUARD_DB"])
    return make_response("", 303, {"Location": "/history"})


@app.post("/history/clear")
def history_clear():
    database.clear_history(path=app.config["EXTENSIONGUARD_DB"])
    return make_response("", 303, {"Location": "/history"})


def _safe_csv_cell(value):
    text = str(value)
    if text.startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


@app.get("/history/export.csv")
def history_export():
    output = StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(["Date (UTC)", "Tool", "Subject", "Score", "Risk level", "Summary"])
    offset = 0
    while True:
        batch = database.list_scans(
            limit=200, offset=offset, path=app.config["EXTENSIONGUARD_DB"]
        )
        if not batch:
            break
        for scan in batch:
            writer.writerow([
                _safe_csv_cell(scan["created_at"]),
                _safe_csv_cell(scan["tool"]),
                _safe_csv_cell(scan["subject"]),
                _safe_csv_cell(scan["score"]),
                _safe_csv_cell(scan["risk_level"]),
                _safe_csv_cell(scan["summary_json"]),
            ])
        offset += len(batch)
    response = make_response(output.getvalue())
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = 'attachment; filename="extensionguard-history.csv"'
    response.headers["Cache-Control"] = "no-store"
    return response


def _error_page(status, title, message):
    if request.path.startswith("/api/"):
        return jsonify({"error": title}), status
    return render_template("error.html", title=title, message=message, status=status), status


@app.errorhandler(404)
def not_found(_error):
    return _error_page(404, "Page not found", "That address doesn't lead anywhere. It may have moved, or it was mistyped.")


@app.errorhandler(405)
def wrong_method(_error):
    return _error_page(405, "That page can't be opened this way", "Go back to the tool and submit the form from there.")


@app.errorhandler(500)
def server_error(_error):
    return _error_page(500, "Something went wrong on our side", "The check did not finish and nothing was saved. Try again; if it keeps happening, look at the server log.")


@app.template_filter("reference")
def reference_filter(value):
    """A short, stable report reference, for example EG-3F9A21."""
    import hashlib
    digest = hashlib.sha256(str(value).encode("utf-8")).hexdigest()
    return "EG-" + digest[:6].upper()


@app.template_filter("stamp")
def stamp_filter(value):
    """'2026-11-21T12:09:37.45+00:00' -> '21 Nov 2026, 12:09 UTC'."""
    try:
        parsed = datetime.datetime.fromisoformat(str(value))
        return parsed.strftime("%d %b %Y, %H:%M UTC")
    except (ValueError, TypeError):
        return value or ""


@app.errorhandler(413)
def too_large(_error):
    if request.path == "/tools/email-analyzer":
        return _render_email_page(error="The email exceeds the 1 MB analysis limit."), 413
    return render_template("upload.html", error="The file exceeds the 1 MB upload limit."), 413


if __name__ == "__main__":
    # Debug mode is intentionally disabled for safer local demonstrations.
    app.run(host="127.0.0.1", port=5000, debug=False)
