"""Login, admin pages (lists, users, audit, tokens, inventory) and the companion API."""

import csv
import io
import json
import time
from functools import wraps
from urllib.parse import urlsplit

from flask import (Blueprint, current_app, g, jsonify, make_response, redirect,
                   render_template, request, session, url_for)

import accounts
import audit
import database
import domain_monitor
import inventory
import lookalike_checker
import policy

SESSION_IDLE_SECONDS = 30 * 60
API_MAX_BODY = 256 * 1024
PUBLIC_ENDPOINTS = {"admin.login", "static", "privacy"}


def _db():
    return current_app.config["EXTENSIONGUARD_DB"]


def _actor():
    return g.user["username"] if getattr(g, "user", None) else "anonymous"


def _safe_cell(value):
    text = str(value if value is not None else "")
    return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


def _csv_response(rows, header, filename):
    out = io.StringIO(newline="")
    writer = csv.writer(out)
    writer.writerow(header)
    for row in rows:
        writer.writerow([_safe_cell(cell) for cell in row])
    response = make_response(out.getvalue())
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    response.headers["Cache-Control"] = "no-store"
    return response


def _safe_next(target):
    """Only allow same-site relative redirects."""
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return None
    return target if not urlsplit(target).netloc else None


def load_current_user():
    """before_request: restore the user from the session, enforce idle timeout."""
    g.user = None
    user_id = session.get("user_id")
    if user_id is None:
        return None
    now = time.time()
    if now - session.get("last_seen", 0) > current_app.config.get("SESSION_IDLE_SECONDS", SESSION_IDLE_SECONDS):
        session.clear()
        return None
    user = accounts.get_user(user_id, path=_db())
    if user is None or not user["active"]:
        session.clear()
        return None
    session["last_seen"] = now
    g.user = user
    return None


def require_login_gate():
    """before_request: optional site-wide login (EXTENSIONGUARD_REQUIRE_LOGIN=1)."""
    if not current_app.config.get("REQUIRE_LOGIN") or g.get("user"):
        return None
    if request.endpoint in PUBLIC_ENDPOINTS or (request.path or "").startswith(("/api/v1/", "/static/")):
        return None
    if request.method == "GET":
        return redirect(url_for("admin.login", next=request.full_path.rstrip("?")))
    return render_template("error.html", message="Please sign in first."), 401


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not g.get("user"):
            if request.method == "GET":
                return redirect(url_for("admin.login", next=request.full_path.rstrip("?")))
            return render_template("error.html", message="Please sign in first."), 401
        if g.user["must_change_password"] and request.endpoint != "admin.change_password":
            return redirect(url_for("admin.change_password"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if g.user["role"] != "admin":
            return render_template("error.html", message="You do not have permission to open that page."), 403
        return view(*args, **kwargs)
    return wrapped


def _ct_limited(ct):
    """Wrap a certificate lookup so one scan makes at most 20 outbound requests."""
    if ct is None:
        return None
    budget = {"left": 20}

    def limited(candidate):
        if budget["left"] <= 0:
            return False
        budget["left"] -= 1
        return ct(candidate)
    return limited


def create_blueprints(rate_limit, website_check):
    admin_bp = Blueprint("admin", __name__)
    api_bp = Blueprint("api", __name__, url_prefix="/api/v1")

    # ---------------------------------------------------------------- account
    @admin_bp.route("/login", methods=["GET", "POST"])
    @rate_limit("login")
    def login():
        no_accounts = accounts.user_count(path=_db()) == 0
        next_url = _safe_next(request.values.get("next"))
        if request.method == "GET":
            return render_template("admin_login.html", next_url=next_url, no_accounts=no_accounts)
        username = request.form.get("username", "")
        user, code = accounts.authenticate(username, request.form.get("password", ""), path=_db())
        if user is None or code != "ok":
            audit.record("anonymous", "login_locked" if code == "locked" else "login_failure",
                         username[:64], path=_db())
            return render_template("admin_login.html", next_url=next_url, no_accounts=no_accounts,
                                   error="The username or password is not correct, or the account is temporarily locked."), 401
        session.clear()  # rotate the session on login
        session["user_id"] = user["id"]
        session["last_seen"] = time.time()
        audit.record(user["username"], "login_success", user["username"], path=_db())
        if user["must_change_password"]:
            return redirect(url_for("admin.change_password"))
        return redirect(next_url or url_for("admin.admin_home" if user["role"] == "admin" else "dashboard"))

    @admin_bp.post("/logout")
    def logout():
        if g.get("user"):
            audit.record(g.user["username"], "logout", g.user["username"], path=_db())
        session.clear()
        return redirect(url_for("index"))

    @admin_bp.route("/account/password", methods=["GET", "POST"])
    @login_required
    @rate_limit("login")
    def change_password():
        if request.method == "GET":
            return render_template("admin_password.html")
        current = request.form.get("current_password", "")
        new = request.form.get("new_password", "")
        confirm = request.form.get("confirm_password", "")
        user, code = accounts.authenticate(g.user["username"], current, path=_db())
        if code != "ok":
            return render_template("admin_password.html", error="The current password is not correct."), 400
        if new != confirm:
            return render_template("admin_password.html", error="The new passwords do not match."), 400
        if new == current:
            return render_template("admin_password.html", error="Choose a password you have not used just now."), 400
        try:
            accounts.set_password(g.user["id"], new, path=_db())
        except accounts.AccountError as exc:
            return render_template("admin_password.html", error=str(exc)), 400
        audit.record(g.user["username"], "password_changed", g.user["username"], path=_db())
        return render_template("admin_password.html", done=True)

    # ------------------------------------------------------------------ admin
    @admin_bp.get("/admin")
    @admin_required
    def admin_home():
        db = _db()
        stats = {
            "lists": len(policy.list_entries(path=db)),
            "users": len(accounts.list_users(path=db)),
            "tokens": sum(1 for t in inventory.list_tokens(path=db) if not t["revoked_at"]),
            "devices": len({r["device_label"] for r in inventory.list_inventory(path=db)}),
            "alerts": inventory.alert_count(path=db),
            "audit": len(audit.list_entries(limit=500, path=db)),
            "lookalikes": domain_monitor.new_hit_count(path=db),
        }
        return render_template("admin_home.html", stats=stats, alerts=inventory.recent_alerts(path=db),
                               chain=audit.verify_chain(path=db))

    @admin_bp.get("/admin/lists")
    @admin_required
    def admin_lists():
        search = request.args.get("q", "")[:100]
        kind = request.args.get("kind") or None
        return render_template("admin_lists.html", entries=policy.list_entries(search, kind, path=_db()),
                               q=search, kind=kind, error=request.args.get("error"), notice=request.args.get("notice"))

    @admin_bp.post("/admin/lists/add")
    @admin_required
    def admin_lists_add():
        try:
            entry_id = policy.add_entry(
                request.form.get("kind", ""), request.form.get("value", ""), request.form.get("action", ""),
                g.user["username"], request.form.get("reason", ""), request.form.get("expires_at") or None,
                confirm_shared=request.form.get("confirm_shared") == "on", path=_db())
        except policy.PolicyError as exc:
            return redirect(url_for("admin.admin_lists", error=str(exc)))
        audit.record(g.user["username"], "list_add", f'{request.form.get("kind")}:{request.form.get("value", "")[:100]}',
                     {"action": request.form.get("action"), "id": entry_id}, path=_db())
        return redirect(url_for("admin.admin_lists", notice="Entry added."))

    @admin_bp.post("/admin/lists/<int:entry_id>/update")
    @admin_required
    def admin_lists_update(entry_id):
        try:
            changed = policy.update_entry(entry_id, request.form.get("action", ""), request.form.get("reason", ""),
                                          request.form.get("expires_at") or None, path=_db())
        except policy.PolicyError as exc:
            return redirect(url_for("admin.admin_lists", error=str(exc)))
        if changed:
            audit.record(g.user["username"], "list_update", str(entry_id),
                         {"action": request.form.get("action")}, path=_db())
        return redirect(url_for("admin.admin_lists", notice="Entry updated." if changed else None))

    @admin_bp.post("/admin/lists/<int:entry_id>/delete")
    @admin_required
    def admin_lists_delete(entry_id):
        removed = policy.delete_entry(entry_id, path=_db())
        if removed:
            audit.record(g.user["username"], "list_delete", f'{removed["kind"]}:{removed["value"][:100]}',
                         {"action": removed["action"]}, path=_db())
        return redirect(url_for("admin.admin_lists", notice="Entry deleted."))

    @admin_bp.post("/admin/lists/import")
    @admin_required
    def admin_lists_import():
        upload = request.files.get("csv_file")
        if upload is None or not upload.filename.lower().endswith(".csv"):
            return redirect(url_for("admin.admin_lists", error="Choose a .csv file."))
        raw = upload.read(1_048_577)
        if len(raw) > 1_048_576:
            return redirect(url_for("admin.admin_lists", error="The CSV is larger than 1 MB."))
        try:
            added, errors = policy.import_csv(raw.decode("utf-8-sig"), g.user["username"], path=_db())
        except (policy.PolicyError, UnicodeDecodeError) as exc:
            return redirect(url_for("admin.admin_lists", error=str(exc) if isinstance(exc, policy.PolicyError)
                                    else "The CSV must be UTF-8 text."))
        audit.record(g.user["username"], "list_import", upload.filename[:100], {"added": added}, path=_db())
        if errors and not added:
            return redirect(url_for("admin.admin_lists", error=" ".join(errors[:3])))
        return redirect(url_for("admin.admin_lists", notice=f"{added} entries imported."))

    @admin_bp.get("/admin/lists/export.csv")
    @admin_required
    def admin_lists_export():
        response = make_response(policy.export_csv(path=_db()))
        response.headers["Content-Type"] = "text/csv; charset=utf-8"
        response.headers["Content-Disposition"] = 'attachment; filename="extensionguard-lists.csv"'
        response.headers["Cache-Control"] = "no-store"
        return response

    @admin_bp.get("/admin/users")
    @admin_required
    def admin_users():
        return render_template("admin_users.html", users=accounts.list_users(path=_db()),
                               error=request.args.get("error"), notice=request.args.get("notice"))

    @admin_bp.post("/admin/users/create")
    @admin_required
    def admin_users_create():
        try:
            accounts.create_user(request.form.get("username", ""), request.form.get("password", ""),
                                 request.form.get("role", "viewer"), must_change=True, path=_db())
        except accounts.AccountError as exc:
            return redirect(url_for("admin.admin_users", error=str(exc)))
        audit.record(g.user["username"], "user_create", request.form.get("username", "")[:64],
                     {"role": request.form.get("role")}, path=_db())
        return redirect(url_for("admin.admin_users", notice="User created. They must change the password at first sign-in."))

    @admin_bp.post("/admin/users/<int:user_id>/update")
    @admin_required
    def admin_users_update(user_id):
        action = request.form.get("do")
        try:
            if action in {"enable", "disable"}:
                if user_id == g.user["id"] and action == "disable":
                    raise accounts.AccountError("You cannot disable your own account.")
                accounts.set_active(user_id, action == "enable", path=_db())
            elif action in {"admin", "viewer"}:
                accounts.set_role(user_id, action, path=_db())
            elif action == "reset":
                accounts.set_password(user_id, request.form.get("password", ""), must_change=True, path=_db())
            else:
                raise accounts.AccountError("Unknown action.")
        except accounts.AccountError as exc:
            return redirect(url_for("admin.admin_users", error=str(exc)))
        audit.record(g.user["username"], f"user_{action}", str(user_id), path=_db())
        return redirect(url_for("admin.admin_users", notice="User updated."))

    @admin_bp.get("/admin/audit")
    @admin_required
    def admin_audit():
        try:
            page = max(1, int(request.args.get("page", "1")))
        except ValueError:
            page = 1
        rows = audit.list_entries(limit=51, offset=(page - 1) * 50, path=_db())
        verify = audit.verify_chain(path=_db()) if request.args.get("verify") else None
        return render_template("admin_audit.html", entries=rows[:50], has_next=len(rows) > 50,
                               page=page, verify=verify)

    @admin_bp.get("/admin/audit/export.csv")
    @admin_required
    def admin_audit_export():
        rows = audit.list_entries(limit=500, path=_db())
        return _csv_response(
            [(r["id"], r["timestamp"], r["actor"], r["action"], r["target"], r["details_json"], r["entry_hash"])
             for r in rows],
            ["id", "timestamp", "actor", "action", "target", "details", "entry_hash"], "extensionguard-audit.csv")

    @admin_bp.route("/admin/tokens", methods=["GET", "POST"])
    @admin_required
    def admin_tokens():
        new_token = error = None
        if request.method == "POST":
            try:
                new_token = inventory.create_token(request.form.get("name", ""), g.user["username"], path=_db())
                audit.record(g.user["username"], "token_create", request.form.get("name", "")[:80], path=_db())
            except inventory.InventoryError as exc:
                error = str(exc)
        response = make_response(render_template("admin_tokens.html", tokens=inventory.list_tokens(path=_db()),
                                                 new_token=new_token, error=error))
        response.headers["Cache-Control"] = "no-store"
        return response

    @admin_bp.post("/admin/tokens/<int:token_id>/revoke")
    @admin_required
    def admin_tokens_revoke(token_id):
        if inventory.revoke_token(token_id, path=_db()):
            audit.record(g.user["username"], "token_revoke", str(token_id), path=_db())
        return redirect(url_for("admin.admin_tokens"))

    @admin_bp.get("/admin/inventory")
    @admin_required
    def admin_inventory():
        return render_template("admin_inventory.html", rows=inventory.list_inventory(path=_db()),
                               alerts=inventory.recent_alerts(path=_db()))

    @admin_bp.get("/admin/inventory/export.csv")
    @admin_required
    def admin_inventory_export():
        rows = inventory.list_inventory(path=_db(), include_removed=True)
        return _csv_response(
            [(r["device_label"], r["extension_id"], r["name"], r["version"], "yes" if r["enabled"] else "no",
              r["score"], r["risk_level"], r["last_seen"], "removed" if r["removed"] else "installed") for r in rows],
            ["device", "extension_id", "name", "version", "enabled", "score", "risk", "last_seen", "status"],
            "extensionguard-inventory.csv")

    @admin_bp.get("/admin/events")
    @admin_required
    def admin_events():
        severity = request.args.get("severity") if request.args.get("severity") in {"Info", "Medium", "High"} else None
        events = inventory.list_events(path=_db(), severity=severity)
        for event in events:
            event["before"] = json.loads(event["before_json"]) if event["before_json"] else None
            event["after"] = json.loads(event["after_json"]) if event["after_json"] else None
        return render_template("admin_events.html", events=events, severity=severity)

    # --------------------------------------------------------- domain watch
    @admin_bp.get("/admin/domains")
    @admin_required
    def admin_domains():
        status = request.args.get("status", "new")
        return render_template("admin_domains.html", domains=domain_monitor.list_domains(path=_db()),
                               hits=domain_monitor.list_hits(status, path=_db()), status=status,
                               error=request.args.get("error"), notice=request.args.get("notice"),
                               external_ok=not current_app.config["DISABLE_EXTERNAL_LOOKUPS"])

    @admin_bp.post("/admin/domains/add")
    @admin_required
    def admin_domains_add():
        try:
            _id, domain = domain_monitor.add_domain(request.form.get("domain", ""), g.user["username"], path=_db())
        except domain_monitor.MonitorError as exc:
            return redirect(url_for("admin.admin_domains", error=str(exc)))
        audit.record(g.user["username"], "watch_add", domain, path=_db())
        return redirect(url_for("admin.admin_domains", notice=f"Now watching {domain}. Press Scan to look for look-alikes."))

    @admin_bp.post("/admin/domains/<int:watch_id>/scan")
    @admin_required
    @rate_limit("website")
    def admin_domains_scan(watch_id):
        ct = None
        if not current_app.config["DISABLE_EXTERNAL_LOOKUPS"]:
            ct = domain_monitor.crtsh_recent
        try:
            result = domain_monitor.scan_domain(watch_id, ct_lookup=_ct_limited(ct), path=_db())
        except domain_monitor.MonitorError as exc:
            return redirect(url_for("admin.admin_domains", error=str(exc)))
        audit.record(g.user["username"], "watch_scan", result["domain"],
                     {"checked": result["checked"], "resolving": result["resolving"], "new": result["new_hits"]}, path=_db())
        return redirect(url_for("admin.admin_domains", notice=(
            f'Checked {result["checked"]} possible look-alikes of {result["domain"]}: '
            f'{result["resolving"]} exist in DNS, {result["new_hits"]} new.')))

    @admin_bp.post("/admin/domains/<int:watch_id>/delete")
    @admin_required
    def admin_domains_delete(watch_id):
        domain = domain_monitor.remove_domain(watch_id, path=_db())
        if domain:
            audit.record(g.user["username"], "watch_remove", domain, path=_db())
        return redirect(url_for("admin.admin_domains", notice="Stopped watching that domain."))

    @admin_bp.post("/admin/domains/hits/<int:hit_id>/<action>")
    @admin_required
    def admin_domains_hit(hit_id, action):
        status = {"dismiss": "dismissed", "reopen": "new", "block": "blocked"}.get(action)
        if status is None:
            return render_template("error.html", message="Unknown action."), 400
        try:
            hit = domain_monitor.set_hit_status(hit_id, status, path=_db())
            notice = {"dismissed": "Dismissed.", "new": "Moved back to new.", "blocked": "Added to the block list."}[status]
            if status == "blocked":
                try:
                    policy.add_entry("domain", hit["candidate"], "block", g.user["username"],
                                     "Look-alike of a watched domain", confirm_shared=False, path=_db())
                except policy.PolicyError as exc:
                    if "already" not in str(exc):
                        domain_monitor.set_hit_status(hit_id, "new", path=_db())
                        return redirect(url_for("admin.admin_domains", error=str(exc)))
        except domain_monitor.MonitorError as exc:
            return redirect(url_for("admin.admin_domains", error=str(exc)))
        audit.record(g.user["username"], f"watch_hit_{action}", hit["candidate"], path=_db())
        return redirect(url_for("admin.admin_domains", notice=notice))

    # -------------------------------------------------------------------- API
    def _json_error(message, status):
        response = jsonify({"error": message})
        response.status_code = status
        response.headers["Cache-Control"] = "no-store"
        return response

    @api_bp.before_request
    def api_auth():
        if request.content_length and request.content_length > API_MAX_BODY:
            return _json_error("Request body is too large (256 KB maximum).", 413)
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return _json_error("Missing bearer token.", 401)
        token = inventory.verify_token(header[7:].strip(), path=_db())
        if token is None:
            return _json_error("Invalid or revoked token.", 401)
        g.api_token = token
        return None

    @api_bp.post("/inventory")
    @rate_limit("api")
    def api_inventory():
        payload = request.get_json(silent=True)
        try:
            label, extensions = inventory.validate_inventory(payload)
        except inventory.InventoryError as exc:
            return _json_error(str(exc), 422)
        result = inventory.process_inventory(label, extensions, path=_db())
        response = jsonify(result)
        response.headers["Cache-Control"] = "no-store"
        return response

    @api_bp.post("/check-url")
    @rate_limit("api")
    def api_check_url():
        payload = request.get_json(silent=True)
        url = payload.get("url") if isinstance(payload, dict) else None
        if not isinstance(url, str) or not url.strip() or len(url) > 4096:
            return _json_error('"url" must be a non-empty string.', 422)
        try:
            result = website_check(url)
        except Exception as exc:  # WebsiteUrlError and friends: message is already user-safe
            if exc.__class__.__name__ == "WebsiteUrlError":
                return _json_error(str(exc), 422)
            raise
        decision = result.get("policy")
        titles = [f["title"] for f in result["findings"]]
        score, level = result["score"], result["risk_level"]
        look = None
        try:
            # offline comparison only: the API never fetches the page being checked
            look = lookalike_checker.analyze_lookalike(url, allow_external=False, db_path=_db())
        except Exception:  # look-alike is a bonus signal; never fail the whole check
            look = None
        if look and not decision:
            for finding in look["findings"]:
                if finding["title"] not in titles:
                    titles.append(finding["title"])
            if look["score"] > score:
                score, level = look["score"], look["risk_level"]
        response = jsonify({
            "hostname": result["hostname"], "score": score, "risk_level": level,
            "findings": titles[:10],
            "trust_score": (result.get("review") or {}).get("trust_score"),
            "verdict": (result.get("review") or {}).get("verdict"),
            "headline": (result.get("review") or {}).get("headline"),
            "lookalike_of": (look["matched_site"] or {}).get("name") if look and look.get("matched_site") else None,
            "blocked": bool(decision and decision["action"] == "block"),
            "allowed": bool(decision and decision["action"] == "allow"),
        })
        response.headers["Cache-Control"] = "no-store"
        return response

    @api_bp.get("/policy")
    @rate_limit("api", all_methods=True)
    def api_policy():
        entries = [{"kind": e["kind"], "value": e["value"], "action": e["action"]}
                   for e in policy.active_entries(path=_db())]
        response = jsonify({"entries": entries})
        response.headers["Cache-Control"] = "no-store"
        return response

    @api_bp.errorhandler(404)
    @api_bp.errorhandler(405)
    def api_http_error(error):
        return _json_error("Not found." if error.code == 404 else "Method not allowed.", error.code)

    return admin_bp, api_bp
