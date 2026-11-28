
import io
import json
import os
import tempfile
import time
import unittest
from collections import deque
from unittest.mock import ANY, patch

try:
    from app import app
except ImportError:
    app = None

@unittest.skipIf(app is None, "Install Flask with: pip install -r requirements.txt")
class FlaskRouteTests(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        app.config["ENABLE_RATE_LIMITING"] = False
        app.config["SESSION_COOKIE_SECURE"] = False
        app.config["DISABLE_EXTERNAL_LOOKUPS"] = False
        self.temp_dir = tempfile.TemporaryDirectory()
        app.config["EXTENSIONGUARD_DB"] = os.path.join(self.temp_dir.name, "test.db")
        import database
        database.init_db(app.config["EXTENSIONGUARD_DB"])
        self.client = app.test_client()

    def tearDown(self):
        self.temp_dir.cleanup()

    def csrf_token(self):
        self.client.get("/analyze")
        with self.client.session_transaction() as session:
            return session["_csrf_token"]

    def post(self, url, data=None, **kwargs):
        values = dict(data or {})
        values.setdefault("csrf_token", self.csrf_token())
        return self.client.post(url, data=values, **kwargs)

    def upload(self, payload, filename="manifest.json"):
        return self.post("/analyze", data={
            "mode": "upload",
            "manifest": (io.BytesIO(payload), filename)
        }, content_type="multipart/form-data")

    def test_home_and_upload_pages(self):
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertEqual(self.client.get("/analyze").status_code, 200)
        self.assertEqual(self.client.get("/website-analyzer").status_code, 200)
        canonical = self.client.get("/tools/website-checker")
        self.assertEqual(canonical.status_code, 200)
        self.assertIn(b"Live lookup privacy note", canonical.data)
        self.assertIn(b'action="/tools/website-checker"', canonical.data)
        self.assertEqual(self.client.get("/tools/extension-analyzer").status_code, 200)
        extension_page = self.client.get("/tools/extension-analyzer")
        for label in (
            "Productivity/Notes", "Ad blocker", "Password manager", "Developer tools",
            "Shopping/coupons", "Accessibility", "VPN/proxy", "Screenshot/PDF tools",
            "Social media", "Translation", "Download manager", "Security monitoring",
            "Privacy", "Other",
        ):
            self.assertIn(label.encode(), extension_page.data)
        self.assertIn(b"Auto-detect", extension_page.data)
        privacy = self.client.get("/privacy")
        self.assertEqual(privacy.status_code, 200)
        self.assertIn(b"OpenPhish Community Feed", privacy.data)
        self.assertIn(b"non-commercial use", privacy.data)

    def test_frontend_vendor_assets_are_served_locally(self):
        for path in (
            "/static/vendor/bootstrap/bootstrap.min.css",
            "/static/vendor/bootstrap/bootstrap.bundle.min.js",
            "/static/vendor/bootstrap-icons/bootstrap-icons.min.css",
            "/static/vendor/bootstrap-icons/fonts/bootstrap-icons.woff2",
        ):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)
                self.assertGreater(len(response.data), 100)
                response.close()
        homepage = self.client.get("/")
        self.assertNotIn(b"cdn.jsdelivr.net", homepage.data)
        homepage.close()

    def test_website_analyzer_post(self):
        with patch("app.analyze_website") as analyze:
            analyze.return_value = {
                "url": "http://example.com/login",
                "hostname": "example.com",
                "score": 35,
                "risk_level": "High",
                "findings": [{
                    "title": "Unencrypted connection",
                    "description": "HTTP is not encrypted.",
                    "points": 35,
                    "severity": "High",
                }],
                "recommendations": [],
                "live_checks": {
                    "dns": {"status": "unavailable", "detail": "No public DNS address was confirmed."},
                    "tls": {"status": "unavailable", "detail": "No TLS connection."},
                    "registration": {"status": "unavailable", "detail": "No RDAP data."},
                    "reputation": {
                        "status": "not_configured",
                        "detail": "Optional VirusTotal lookup is not configured.",
                    },
                },
                "threat_feeds": [{
                    "provider": "Google Safe Browsing",
                    "status": "listed",
                    "category": "SOCIAL_ENGINEERING",
                    "detail": "A provider match.",
                    "reference": "https://developers.google.com/safe-browsing",
                    "last_checked": "2026-02-01T00:00:00+00:00",
                    "data_sent": "Sanitized URL.",
                }],
            }
            response = self.post("/tools/website-checker", data={
                "website_url": "https://user:secret@example.com/login?token=hidden#fragment",
            })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertIn(b"Unencrypted connection", response.data)
        self.assertIn(b"Trust score", response.data)
        self.assertIn(b"Google Safe Browsing is a trademark of Google LLC", response.data)
        analyze.assert_called_once_with(
            "https://user:secret@example.com/login?token=hidden#fragment",
            reputation_api_key=ANY,
            allow_external=True,
            db_path=app.config["EXTENSIONGUARD_DB"],
        )
        import database
        scans = database.list_scans(path=app.config["EXTENSIONGUARD_DB"])
        self.assertEqual(scans[0]["subject"], "example.com")
        self.assertNotIn("secret", scans[0]["summary_json"])
        self.assertNotIn("hidden", scans[0]["summary_json"])

    def test_website_analyzer_rejects_invalid_url(self):
        response = self.post("/website-analyzer", data={
            "website_url": "javascript:alert(1)",
        })
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"Use a website URL", response.data)

    def test_external_lookup_switch_disables_website_reputation(self):
        app.config["DISABLE_EXTERNAL_LOOKUPS"] = True
        analysis = {
            "url": "https://example.com", "hostname": "example.com",
            "score": 0, "risk_level": "Low", "findings": [],
            "recommendations": [], "live_checks": {
                "dns": {"status": "unavailable", "detail": "No DNS"},
                "tls": {"status": "unavailable", "detail": "No TLS"},
                "registration": {"status": "unavailable", "detail": "No RDAP"},
                "reputation": {"status": "not_configured", "detail": "Not configured"},
            },
        }
        with patch("app.analyze_website", return_value=analysis) as analyze:
            response = self.post(
                "/tools/website-checker",
                data={"website_url": "https://example.com"},
            )
        self.assertEqual(response.status_code, 200)
        analyze.assert_called_once_with(
            "https://example.com",
            reputation_api_key=None,
            allow_external=False,
            db_path=app.config["EXTENSIONGUARD_DB"],
        )

    def test_valid_manifest_upload(self):
        payload = json.dumps({
            "manifest_version": 3, "name": "Test extension",
            "version": "1.0", "permissions": ["storage"]
        }).encode()
        response = self.upload(payload)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Extension permission report", response.data)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        import database
        scans = database.list_scans(path=app.config["EXTENSIONGUARD_DB"])
        self.assertEqual(scans[0]["subject"], "Test extension")
        self.assertIn('"counts"', scans[0]["summary_json"])
        self.assertNotIn('"source_manifest"', scans[0]["summary_json"])

    def test_manifest_upload_applies_selected_purpose_and_displays_score_breakdown(self):
        manifest = json.dumps({
            "manifest_version": 3,
            "name": "Team Password Vault",
            "description": "A password manager with user-triggered form filling.",
            "version": "1.0",
            "permissions": ["storage", "activeTab", "scripting", "tabs", "identity"],
        }).encode()
        response = self.post(
            "/analyze",
            data={
                "mode": "upload",
                "purpose_profile": "password_manager",
                "manifest": (io.BytesIO(manifest), "manifest.json"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Password manager", response.data)
        self.assertIn(b"Access level:", response.data)
        self.assertIn(b"What moved the risk", response.data)

    def test_manifest_result_shows_purpose_fit_and_indicative_mapping_badges(self):
        response = self.post("/analyze", data={
            "mode": "upload",
            "purpose_profile": "privacy",
            "manifest": (io.BytesIO(json.dumps({
            "manifest_version": 3,
            "name": "Broad access test",
            "permissions": ["storage", "cookies"],
            "host_permissions": ["<all_urls>"],
            }).encode()), "manifest.json"),
        }, content_type="multipart/form-data")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Purpose fit", response.data)
        self.assertIn(b"Expected", response.data)
        self.assertIn(b"indicative mapping", response.data)
        self.assertIn(b"T1539", response.data)
        self.assertIn(b"not on code behaviour", response.data)

    def test_manifest_signal_sample_is_rendered(self):
        path = os.path.join(os.path.dirname(__file__), "..", "samples", "manifest_signals.json")
        with open(path, "rb") as manifest_file:
            response = self.post(
                "/analyze",
                data={
                    "mode": "upload",
                    "purpose_profile": "auto",
                    "manifest": (io.BytesIO(manifest_file.read()), "manifest.json"),
                },
                content_type="multipart/form-data",
            )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Websites can broadly connect to this extension", response.data)
        self.assertIn(b"Manifest signals", response.data)

    def test_extension_domain_checks_are_capped_and_critical_matches_are_compact(self):
        class FakeRegistry:
            def __init__(self):
                self.targets = []
                self.allow_external = None

            def lookup_many(self, targets, allow_external=True):
                self.targets = targets
                self.allow_external = allow_external
                groups = []
                for index, _target in enumerate(targets):
                    groups.append([{
                        "provider": "URLhaus",
                        "status": "listed" if index == 0 else "not_listed",
                        "match_type": "exact_url",
                    }])
                return groups

        hosts = [f"site{index}.com" for index in range(12)]
        payload = json.dumps({
            "manifest_version": 3,
            "name": "Domain test extension",
            "version": "1.0",
            "permissions": ["storage"],
            "host_permissions": [f"https://{host}/*" for host in hosts],
            "homepage_url": "https://safe.com/guide?token=private-value",
        }).encode()
        registry = FakeRegistry()
        with patch("app.ThreatFeedRegistry", return_value=registry):
            response = self.upload(payload)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(registry.targets), 10)
        self.assertTrue(registry.allow_external)
        self.assertIn(b"Manifest-referenced domains", response.data)
        self.assertIn(b"Critical feed match", response.data)

        import database
        scan = database.list_scans(
            tool="extension", path=app.config["EXTENSIONGUARD_DB"]
        )[0]
        summary = json.loads(scan["summary_json"])
        self.assertEqual(scan["risk_level"], "High")
        self.assertEqual(summary["combined_score"], scan["score"])
        self.assertEqual(summary["critical_alerts"], [{
            "hostname": hosts[0],
            "finding_title": "Threat feed listed a manifest-referenced domain",
        }])
        self.assertNotIn("private-value", scan["summary_json"])
        self.assertNotIn("source_manifest", scan["summary_json"])

    def test_manifest_domain_feed_lookups_respect_external_disable_flag(self):
        class FakeRegistry:
            def __init__(self):
                self.allow_external = None

            def lookup_many(self, targets, allow_external=True):
                self.allow_external = allow_external
                return [[{"provider": "URLhaus", "status": "not_listed"}] for _ in targets]

        app.config["DISABLE_EXTERNAL_LOOKUPS"] = True
        payload = json.dumps({
            "manifest_version": 3,
            "name": "Offline domain test",
            "version": "1.0",
            "permissions": ["storage"],
            "host_permissions": ["https://service.example.com/*"],
        }).encode()
        registry = FakeRegistry()
        with patch("app.ThreatFeedRegistry", return_value=registry):
            response = self.upload(payload)
        self.assertEqual(response.status_code, 200)
        self.assertFalse(registry.allow_external)

    def test_analysis_continues_when_history_database_write_fails(self):
        payload = json.dumps({
            "manifest_version": 3, "name": "Test extension",
            "version": "1.0", "permissions": ["storage"]
        }).encode()
        with patch("app.database.record_scan", side_effect=OSError("database unavailable")):
            response = self.upload(payload)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Extension permission report", response.data)

    def test_website_analysis_continues_when_history_database_write_fails(self):
        analysis = {
            "url": "https://example.com", "hostname": "example.com",
            "score": 0, "risk_level": "Low", "findings": [],
            "recommendations": [], "live_checks": {
                "dns": {"status": "unavailable", "detail": "No DNS"},
                "tls": {"status": "unavailable", "detail": "No TLS"},
                "registration": {"status": "unavailable", "detail": "No RDAP"},
                "reputation": {"status": "not_configured", "detail": "Not configured"},
            },
        }
        with patch("app.analyze_website", return_value=analysis), patch(
            "app.database.record_scan", side_effect=OSError("database unavailable")
        ):
            response = self.post(
                "/tools/website-checker",
                data={"website_url": "https://example.com"},
            )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Trust score", response.data)

    def test_history_csv_protects_formula_cells(self):
        import database
        database.record_scan(
            "website", "+SUM(1,1)", 0, "Low",
            {"top_findings": ["HYPERLINK"]}, path=app.config["EXTENSIONGUARD_DB"],
        )
        response = self.client.get("/history/export.csv")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"'+SUM", response.data)

    def test_post_without_csrf_token_is_rejected(self):
        response = self.client.post("/analyze", data={
            "mode": "manual", "manual_permissions": "storage",
        })
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"form could not be verified", response.data)

    def test_security_headers_and_cookie_flags(self):
        response = self.client.get("/analyze")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
        self.assertEqual(response.headers["Permissions-Policy"], "camera=(), microphone=(), geolocation=()")
        self.assertEqual(response.headers["Cross-Origin-Opener-Policy"], "same-origin")
        self.assertIn("default-src 'self'", response.headers["Content-Security-Policy"])
        self.assertNotIn("unsafe-inline", response.headers["Content-Security-Policy"])
        cookie = response.headers["Set-Cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        app.config["SESSION_COOKIE_SECURE"] = True
        secure_response = app.test_client().get("/website-analyzer")
        self.assertIn("Secure", secure_response.headers["Set-Cookie"])

    def test_rate_limit_returns_429_and_retry_after(self):
        app.config["ENABLE_RATE_LIMITING"] = True
        app.config["ANALYSIS_RATE_LIMIT"] = 1
        import app as app_module
        with app_module._rate_lock:
            app_module._rate_windows.clear()
        data = {"mode": "manual", "manual_permissions": "storage"}
        self.assertEqual(self.post("/analyze", data=data).status_code, 200)
        limited = self.post("/analyze", data=data)
        self.assertEqual(limited.status_code, 429)
        self.assertGreaterEqual(int(limited.headers["Retry-After"]), 1)

    def test_website_checker_uses_its_separate_limit(self):
        app.config["ENABLE_RATE_LIMITING"] = True
        app.config["WEBSITE_RATE_LIMIT"] = 1
        import app as app_module
        with app_module._rate_lock:
            app_module._rate_windows.clear()
        with patch("app.analyze_website") as analyze:
            analyze.return_value = {
                "url": "https://example.com", "hostname": "example.com",
                "score": 0, "risk_level": "Low", "findings": [],
                "recommendations": [], "live_checks": {
                    "dns": {"status": "unavailable", "detail": "No DNS"},
                    "tls": {"status": "unavailable", "detail": "No TLS"},
                    "registration": {"status": "unavailable", "detail": "No RDAP"},
                    "reputation": {"status": "not_configured", "detail": "Not configured"},
                },
            }
            data = {"website_url": "https://example.com"}
            self.assertEqual(self.post("/tools/website-checker", data=data).status_code, 200)
            limited = self.post("/tools/website-checker", data=data)
        self.assertEqual(limited.status_code, 429)

    def test_rate_limiter_purges_stale_client_windows_when_dictionary_grows(self):
        app.config["ENABLE_RATE_LIMITING"] = True
        import app as app_module
        stale = time.monotonic() - app.config["RATE_LIMIT_WINDOW_SECONDS"] - 1
        with app_module._rate_lock:
            app_module._rate_windows.clear()
            for index in range(1001):
                app_module._rate_windows[("analysis", f"stale-{index}")] = deque([stale])

        response = self.post("/analyze", data={
            "mode": "manual",
            "manual_permissions": "storage",
        })
        self.assertEqual(response.status_code, 200)
        with app_module._rate_lock:
            self.assertEqual(len(app_module._rate_windows), 1)
            self.assertIn(("analysis", "127.0.0.1"), app_module._rate_windows)

    def test_history_routes_render_detail_and_allow_delete_and_clear(self):
        import database
        scan_id = database.record_scan(
            "extension", "History demo", 15, "Low",
            {"counts": {"required": 1}, "top_findings": ["storage"]},
            path=app.config["EXTENSIONGUARD_DB"],
        )
        listing = self.client.get("/history")
        self.assertEqual(listing.status_code, 200)
        self.assertIn(b"History demo", listing.data)
        detail = self.client.get("/history/%d" % scan_id)
        self.assertEqual(detail.status_code, 200)
        self.assertIn(b"storage", detail.data)
        deleted = self.post("/history/%d/delete" % scan_id)
        self.assertEqual(deleted.status_code, 303)
        self.assertIsNone(database.get_scan(scan_id, app.config["EXTENSIONGUARD_DB"]))
        self.post("/history/clear")

    def test_invalid_json_upload(self):
        response = self.upload(b"{not-json")
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"not valid UTF-8 JSON", response.data)

    def test_non_json_extension_rejected(self):
        response = self.upload(b'{"manifest_version":3,"name":"x"}', "manifest.txt")
        self.assertEqual(response.status_code, 400)

    def test_empty_manifest_rejected(self):
        response = self.upload(b"{}")
        self.assertEqual(response.status_code, 400)

    def test_manual_permission_form(self):
        response = self.post("/analyze", data={
            "mode": "manual", "manual_permissions": "tabs, storage"
        })
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Extension permission report", response.data)
        self.assertIn(b"permissionSearch", response.data)
        self.assertIn(b"riskFilter", response.data)
        self.assertIn(b"Save PDF report", response.data)

    def test_manual_host_pattern_and_invalid_pattern(self):
        response = self.post("/analyze", data={
            "mode": "manual",
            "manual_permissions": "https://example.com/*",
        })
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Host / Website Access", response.data)

        invalid = self.post("/analyze", data={
            "mode": "manual",
            "manual_permissions": "https://example.com",
        })
        self.assertEqual(invalid.status_code, 400)
        self.assertIn(b"Invalid host permission pattern", invalid.data)

    def test_valid_json_upload_includes_optional_permissions_separately(self):
        response = self.upload(json.dumps({
            "manifest_version": 3,
            "name": "Optional demo",
            "version": "1.0",
            "permissions": ["storage"],
            "optional_permissions": ["history"],
        }).encode())
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Optional", response.data)
        self.assertIn(b"not scored", response.data)

    def test_invalid_host_pattern_upload_is_rejected(self):
        response = self.upload(json.dumps({
            "manifest_version": 3,
            "name": "Bad host",
            "host_permissions": ["https://example.com"],
        }).encode())
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"Invalid host permission pattern", response.data)

    def test_pdf_report_download(self):
        payload = json.dumps({
            "manifest_version": 3,
            "name": "PDF demo",
            "version": "2.0",
            "permissions": ["cookies"],
            "host_permissions": ["<all_urls>"],
        })
        response = self.post("/report", data={
            "manifest_json": payload,
            "purpose_profile": "password_manager",
        })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "application/pdf")
        self.assertTrue(response.data.startswith(b"%PDF"))
        self.assertIn(b"Purpose fit", response.data)
        self.assertIn(b"indicative mapping", response.data)
        self.assertIn(b"T1539", response.data)
        self.assertIn("attachment", response.headers["Content-Disposition"])

    def test_invalid_pdf_request_is_rejected(self):
        response = self.post("/report", data={"manifest_json": "{invalid"})
        self.assertEqual(response.status_code, 400)

    def test_upload_size_limit(self):
        response = self.upload(b" " * (1024 * 1024 + 10))
        self.assertEqual(response.status_code, 413)

if ___app__ if False else False:
    pass

if __name__ == "__main__":
    unittest.main()
