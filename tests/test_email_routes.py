import io
import json
import os
import tempfile
import unittest
from unittest.mock import patch

try:
    from app import app
except ImportError:
    app = None


@unittest.skipIf(app is None, "Install Flask with: pip install -r requirements.txt")
class EmailRouteTests(unittest.TestCase):
    class _ListedRegistry:
        def __init__(self, names=None, hash_matches=False):
            self.names = names or ["Test Feed"]
            self.hash_matches = hash_matches
            self.calls = []
            self.hashes = []

        def lookup_many(self, targets, allow_external=True):
            self.calls.append((targets, allow_external))
            return [[{
                "provider": name,
                "status": "listed",
                "category": "phishing",
                "detail": "Exact URL match: provider match.",
                "match_type": "exact_url",
                "reference": "https://feed.example/",
                "last_checked": "2026-02-01T00:00:00+00:00",
                "data_sent": "Sanitized URL.",
                "cached": False,
            } for name in self.names] for _ in targets]

        def lookup_hash_from_cache(self, value):
            self.hashes.append(value)
            if not self.hash_matches:
                return []
            return [{
                "provider": "Hash Feed",
                "status": "listed",
                "detail": "Cached match.",
            }]

    def setUp(self):
        app.config["TESTING"] = True
        app.config["ENABLE_RATE_LIMITING"] = False
        app.config["DISABLE_EXTERNAL_LOOKUPS"] = False
        self.temp_dir = tempfile.TemporaryDirectory()
        app.config["EXTENSIONGUARD_DB"] = os.path.join(self.temp_dir.name, "email.db")
        import database
        database.init_db(app.config["EXTENSIONGUARD_DB"])
        self.client = app.test_client()

    def tearDown(self):
        self.temp_dir.cleanup()

    def csrf_token(self):
        self.client.get("/tools/email-analyzer")
        with self.client.session_transaction() as session:
            return session["_csrf_token"]

    def post(self, data=None, **kwargs):
        values = dict(data or {})
        values.setdefault("csrf_token", self.csrf_token())
        return self.client.post("/tools/email-analyzer", data=values, **kwargs)

    def sample_message(self):
        return (
            "From: Example Brand Support <alerts@sender.example.invalid>\n"
            "Reply-To: account-recovery@external.example.invalid\n"
            "Authentication-Results: mx.example.invalid; spf=fail; dkim=none; dmarc=fail\n"
            "Subject: URGENT: Verify your account\n"
            "Content-Type: text/plain; charset=utf-8\n\n"
            "Enter your password: https://example-brand-login.example.invalid/verify-account?token=private-value"
        )

    def test_email_page_and_home_navigation(self):
        response = self.client.get("/tools/email-analyzer")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Email source or headers", response.data)
        self.assertIn(b"Upload .eml", response.data)
        self.assertIn(b"/tools/email-analyzer", self.client.get("/").data)
        self.assertIn(b"What it can check", self.client.get("/").data)
        self.assertEqual(self.client.get("/tools/email-analyzer").headers["Cache-Control"], "no-store")

    def test_sample_selector_loads_only_whitelisted_eml_files(self):
        response = self.client.get("/tools/email-analyzer?sample=legitimate")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'name="email_text"', response.data)
        self.assertIn(b"Weekly project notes", response.data)
        self.assertIn(b'btn btn-sm btn-primary" href="/tools/email-analyzer?sample=legitimate', response.data)

        rejected = self.client.get("/tools/email-analyzer?sample=..%2F..%2Fapp.py")
        self.assertEqual(rejected.status_code, 400)
        self.assertNotIn(b"app.py", rejected.data)

    def test_post_analyzes_locally_and_saves_only_compact_history(self):
        message = self.sample_message()
        response = self.post({"email_text": message})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertIn(b"Email risk indicator", response.data)
        self.assertNotIn(b"alerts@sender.example.invalid", response.data)
        self.assertNotIn(b"private-value", response.data)

        import database
        scans = database.list_scans(tool="email", path=app.config["EXTENSIONGUARD_DB"])
        self.assertEqual(len(scans), 1)
        scan = scans[0]
        self.assertEqual(scan["subject"], "Email analysis")
        self.assertNotIn("sender.example.invalid", scan["summary_json"])
        self.assertNotIn("private-value", scan["summary_json"])
        summary = json.loads(scan["summary_json"])
        self.assertEqual(set(summary), {
            "counts", "top_findings", "combined_score",
            "combined_risk_level", "critical_alerts",
        })
        self.assertEqual(summary["critical_alerts"], [])
        self.assertIn("email", self.client.get("/history?tool=email").data.decode("utf-8").lower())

    def test_online_link_checks_require_consent_and_are_capped_at_ten(self):
        links = " ".join(
            f"https://site{index}.example.invalid/login?token=private{index}"
            for index in range(12)
        )
        message = (
            "From: Sender <sender@example.invalid>\n"
            "Date: Tue, 20 Jan 2026 10:00:00 +0000\n"
            "Message-ID: <test@example.invalid>\n"
            "Authentication-Results: mx.example.invalid; spf=pass; dkim=pass; dmarc=pass\n"
            "Subject: Notes\nContent-Type: text/plain; charset=utf-8\n\n"
            + links
        )
        registry = self._ListedRegistry(["Test Feed"])
        with patch("app.ThreatFeedRegistry", return_value=registry):
            response = self.post({
                "email_text": message,
                "online_feed_check": "on",
            })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(registry.calls), 2)
        self.assertEqual(len(registry.calls[0][0]), 10)
        self.assertTrue(registry.calls[0][1])
        self.assertEqual(len(registry.calls[1][0]), 2)
        self.assertFalse(registry.calls[1][1])
        self.assertIn(b"Threat feed listed an email link", response.data)
        self.assertNotIn(b"private0", response.data)
        import database
        scans = database.list_scans(tool="email", path=app.config["EXTENSIONGUARD_DB"])
        self.assertEqual(scans[0]["risk_level"], "High")
        self.assertNotIn("private0", scans[0]["summary_json"])
        summary = json.loads(scans[0]["summary_json"])
        self.assertEqual(len(summary["critical_alerts"]), 12)
        self.assertTrue(all(
            set(alert) == {"hostname", "finding_title"}
            for alert in summary["critical_alerts"]
        ))

    def test_email_online_checks_without_checkbox_are_local_only(self):
        message = (
            "From: Sender <sender@example.invalid>\n"
            "Date: Tue, 20 Jan 2026 10:00:00 +0000\n"
            "Message-ID: <test@example.invalid>\n"
            "Content-Type: text/plain; charset=utf-8\n\n"
            "Visit https://example.invalid/path?secret=hidden"
        )
        registry = self._ListedRegistry()
        with patch("app.ThreatFeedRegistry", return_value=registry):
            response = self.post({"email_text": message})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(registry.calls), 1)
        self.assertFalse(registry.calls[0][1])
        self.assertNotIn(b"secret=hidden", response.data)

    def test_external_disable_overrides_email_online_consent(self):
        app.config["DISABLE_EXTERNAL_LOOKUPS"] = True
        message = (
            "From: Sender <sender@example.invalid>\n"
            "Date: Tue, 20 Jan 2026 10:00:00 +0000\n"
            "Message-ID: <test@example.invalid>\n"
            "Content-Type: text/plain; charset=utf-8\n\n"
            "Visit https://example.invalid/path"
        )
        registry = self._ListedRegistry()
        with patch("app.ThreatFeedRegistry", return_value=registry):
            response = self.post({
                "email_text": message,
                "online_feed_check": "on",
            })
        self.assertEqual(response.status_code, 200)
        self.assertFalse(registry.calls[0][1])
        self.assertIn(b"disabled by application configuration", response.data)

    def test_cached_attachment_hash_match_creates_critical_finding(self):
        message = (
            "From: Sender <sender@example.invalid>\n"
            "Date: Tue, 20 Jan 2026 10:00:00 +0000\n"
            "Message-ID: <test@example.invalid>\n"
            "MIME-Version: 1.0\n"
            "Content-Type: multipart/mixed; boundary=\"hash-boundary\"\n\n"
            "--hash-boundary\nContent-Type: text/plain\n\nNotes.\n"
            "--hash-boundary\nContent-Type: application/octet-stream\n"
            "Content-Disposition: attachment; filename=\"notes.txt\"\n"
            "Content-Transfer-Encoding: base64\n\ncGF5bG9hZA==\n"
            "--hash-boundary--\n"
        )
        registry = self._ListedRegistry(hash_matches=True)
        with patch("app.ThreatFeedRegistry", return_value=registry):
            response = self.post({"email_text": message})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Attachment hash matched a threat-feed cache", response.data)
        self.assertEqual(len(registry.hashes), 1)
        self.assertEqual(len(registry.hashes[0]), 64)
        import database
        scans = database.list_scans(tool="email", path=app.config["EXTENSIONGUARD_DB"])
        self.assertNotIn(registry.hashes[0], scans[0]["summary_json"])
        summary = json.loads(scans[0]["summary_json"])
        self.assertEqual(summary["critical_alerts"], [{
            "hostname": "Attachment",
            "finding_title": "Attachment hash matched a threat-feed cache",
        }])

    def test_uploaded_eml_is_analyzed_without_echoing_file_contents(self):
        message = self.sample_message().encode("utf-8")
        response = self.post(
            {"email_file": (io.BytesIO(message), "message.eml")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Reply-to domain differs from sender", response.data)
        self.assertNotIn(b"private-value", response.data)

    def test_filename_and_display_name_are_html_escaped(self):
        message = (
            'From: "<script>alert(1)</script>" <sender@company.example>\n'
            'Date: Tue, 20 Jan 2026 10:00:00 +0000\n'
            'Message-ID: <xss@company.example>\n'
            'Authentication-Results: mx.company.example; spf=pass; dkim=pass; dmarc=pass\n'
            'MIME-Version: 1.0\n'
            'Content-Type: multipart/mixed; boundary="xss-boundary"\n\n'
            '--xss-boundary\nContent-Type: text/plain\n\nHello.\n'
            '--xss-boundary\nContent-Type: text/plain\n'
            'Content-Disposition: attachment; filename="<img src=x onerror=alert(1)>.txt"\n\n'
            'payload\n--xss-boundary--\n'
        )
        response = self.post({"email_text": message})
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b"<script>alert(1)</script>", response.data)
        self.assertNotIn(b"<img src=x onerror=alert(1)>", response.data)
        self.assertIn(b"&lt;script&gt;alert(1)&lt;/script&gt;", response.data)
        self.assertIn(b"&lt;img src=x onerror=alert(1)&gt;", response.data)

    def test_email_post_without_csrf_is_rejected(self):
        response = self.client.post(
            "/tools/email-analyzer",
            data={"email_text": self.sample_message()},
        )
        self.assertEqual(response.status_code, 400)
        self.assertNotIn(b"alerts@sender.example.invalid", response.data)

    def test_empty_email_is_rejected_without_echoing_content(self):
        response = self.post({"email_text": ""})
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"Paste or upload an email message", response.data)

    def test_database_failure_does_not_log_email_content_or_break_analysis(self):
        message = self.sample_message()
        with patch("app.database.record_scan", side_effect=OSError("database unavailable")), patch(
            "app._log_event"
        ) as log_event:
            response = self.post({"email_text": message})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Email risk indicator", response.data)
        self.assertNotIn("private-value", repr(log_event.call_args))
        self.assertNotIn("alerts@sender.example.invalid", repr(log_event.call_args))

    def test_oversized_email_returns_email_specific_error(self):
        response = self.post({"email_text": "x" * (1024 * 1024)})
        self.assertEqual(response.status_code, 413)
        self.assertIn(b"email exceeds", response.data.lower())


if __name__ == "__main__":
    unittest.main()
