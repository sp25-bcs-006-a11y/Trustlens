import csv
import io
import os
import re
import tempfile
import unittest

try:
    from app import app
except ImportError:
    app = None


@unittest.skipIf(app is None, "Install Flask with: pip install -r requirements.txt")
class DashboardRouteTests(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        app.config["ENABLE_RATE_LIMITING"] = False
        self.temp_dir = tempfile.TemporaryDirectory()
        app.config["EXTENSIONGUARD_DB"] = os.path.join(self.temp_dir.name, "dashboard.db")
        import database
        database.init_db(app.config["EXTENSIONGUARD_DB"])
        self.client = app.test_client()

    def tearDown(self):
        self.temp_dir.cleanup()

    def add_sample_scans(self):
        import database
        database.record_scan(
            "extension", "Calendar extension", 25, "Low",
            {"counts": {"required": 1}, "top_findings": ["storage"]},
            path=app.config["EXTENSIONGUARD_DB"],
        )
        database.record_scan(
            "website", "example.invalid", 70, "High",
            {"top_findings": ["Possible brand impersonation"]},
            path=app.config["EXTENSIONGUARD_DB"],
        )
        database.record_scan(
            "password", "Password check", 0, "Low",
            {"top_findings": ["Common or predictable password"]},
            path=app.config["EXTENSIONGUARD_DB"],
        )
        database.record_scan(
            "email", "Email analysis", 80, "High",
            {"top_findings": ["Reply-to domain differs from sender"]},
            path=app.config["EXTENSIONGUARD_DB"],
        )

    def test_dashboard_renders_filtered_aggregates_and_history_links(self):
        self.add_sample_scans()
        response = self.client.get("/dashboard?tool=email&days=7")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertIn(b"Your scan activity at a glance", response.data)
        self.assertIn(b"Email", response.data)
        self.assertIn(b"Email analysis", response.data)
        self.assertIn(b'value="7" selected', response.data)
        self.assertIn(b"/history?tool=email", response.data)
        self.assertIn(b"Security posture", response.data)
        self.assertIn(b"1 High-risk result", response.data)
        self.assertIn(b"Top findings", response.data)
        self.assertIn(b"Highest-risk scans", response.data)
        self.assertIn(b'href="/history?risk_level=Low"', response.data)
        self.assertIn(b'href="/history?tool=extension"', response.data)
        self.assertIn(b"/history/", response.data)
        document = response.data.decode("utf-8")
        self.assertNotIn(" style=", document.lower())
        self.assertIsNone(re.search(r"<script(?![^>]*\bsrc=)[^>]*>", document, re.IGNORECASE))

    def test_dashboard_empty_state_and_subject_escaping(self):
        empty_response = self.client.get("/dashboard")
        self.assertEqual(empty_response.status_code, 200)
        self.assertIn(b"No finding titles are recorded", empty_response.data)
        self.assertIn(b"No scans match these filters", empty_response.data)

        import database
        database.record_scan(
            "website",
            "<script>alert(1)</script>",
            99,
            "High",
            {"top_findings": ["Potential fraud"]},
            path=app.config["EXTENSIONGUARD_DB"],
        )
        response = self.client.get("/dashboard")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b"<script>alert(1)</script>", response.data)
        self.assertIn(b"&lt;script&gt;alert(1)&lt;/script&gt;", response.data)

    def test_dashboard_lists_compact_recent_extension_and_email_alerts(self):
        import database
        extension_id = database.record_scan(
            "extension",
            "Calendar extension",
            72,
            "High",
            {
                "top_findings": ["Threat feed listed a manifest-referenced domain"],
                "critical_alerts": [{
                    "hostname": "bad.example.com",
                    "finding_title": "Threat feed listed a manifest-referenced domain",
                }],
            },
            path=app.config["EXTENSIONGUARD_DB"],
        )
        database.record_scan(
            "email",
            "Email analysis",
            90,
            "High",
            {
                "top_findings": ["Threat feed listed an email link"],
                "critical_alerts": [{
                    "hostname": "<img src=x onerror=alert(1)>",
                    "finding_title": "Threat feed listed an email link",
                }],
            },
            path=app.config["EXTENSIONGUARD_DB"],
        )
        data = database.dashboard_stats(path=app.config["EXTENSIONGUARD_DB"])
        self.assertEqual(data["critical_alert_count"], 2)
        self.assertEqual(len(data["critical_alerts"]), 2)

        response = self.client.get("/dashboard?tool=website&days=30")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Critical alerts", response.data)
        self.assertIn(b"bad.example.com", response.data)
        self.assertIn(b"Threat feed listed an email link", response.data)
        self.assertIn(f'href="/history/{extension_id}"'.encode(), response.data)
        self.assertNotIn(b"<img src=x onerror=alert(1)>", response.data)
        self.assertIn(b"&lt;img src=x onerror=alert(1)&gt;", response.data)

    def test_history_risk_level_filter_is_supported(self):
        self.add_sample_scans()
        high_only = self.client.get("/history?risk_level=high")
        self.assertEqual(high_only.status_code, 200)
        self.assertIn(b"example.invalid", high_only.data)
        self.assertIn(b"Email analysis", high_only.data)
        self.assertNotIn(b"Calendar extension", high_only.data)
        self.assertIn(b'value="High" selected', high_only.data)

    def test_invalid_dashboard_filters_fall_back_to_all_tools_and_30_days(self):
        self.add_sample_scans()
        response = self.client.get("/dashboard?tool=unknown&days=365")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Scans in period", response.data)
        self.assertIn(b"All tools", response.data)
        self.assertIn(b'value="30" selected', response.data)

    def test_dashboard_csv_export_contains_filtered_aggregates(self):
        self.add_sample_scans()
        response = self.client.get("/dashboard/export.csv?tool=email&days=7")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Content-Type"], "text/csv; charset=utf-8")
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        rows = list(csv.reader(io.StringIO(response.data.decode("utf-8"))))
        self.assertIn(["Total scans", "", "1"], rows)
        self.assertIn(["Scans by tool", "email", "1"], rows)
        self.assertNotIn(["Scans by tool", "website", "1"], rows)
        self.assertIn(["High-risk results (last 7 days)", "", "1"], rows)
        self.assertIn(["Top finding", "Reply-to domain differs from sender", "1"], rows)
        self.assertIn(["Highest-risk scan", "email: Email analysis", "80/100 High"], rows)

    def test_dashboard_pdf_export_is_generated_and_not_cached(self):
        self.add_sample_scans()
        response = self.client.get("/dashboard/report.pdf?days=30")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Content-Type"], "application/pdf")
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertTrue(response.data.startswith(b"%PDF-"))

    def test_home_and_history_link_to_dashboard(self):
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertIn(b"/dashboard", self.client.get("/").data)
        self.assertIn(b"/dashboard", self.client.get("/history").data)


if __name__ == "__main__":
    unittest.main()
