import io
import json
import os
import re
import tempfile
import unittest

import app as a
import database


class UiFeatureTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        path = os.path.join(self.tmp.name, "t.db")
        database.init_db(path)
        a.app.config.update(EXTENSIONGUARD_DB=path, TESTING=True)
        self.c = a.app.test_client()
        self.path = path

    def token(self, url="/tools/extension-analyzer"):
        return re.search(r'name="csrf_token" value="([^"]+)"', self.c.get(url).get_data(as_text=True)).group(1)

    def test_health_endpoint(self):
        r = self.c.get("/health")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["status"], "ok")

    def test_dashboard_empty_and_with_data(self):
        self.assertIn("No checks recorded yet", self.c.get("/dashboard").get_data(as_text=True))
        for subject, score, level in (("a.com", 5, "Low"), ("b.com", 20, "Low"), ("c.com", 80, "High")):
            database.record_scan("website", subject, score, level, {}, path=self.path)
        html = self.c.get("/dashboard").get_data(as_text=True)
        self.assertIn("Health", html)
        self.assertIn("c.com", html)   # still listed in the existing recent-scans table

    def test_extension_result_has_verdict_and_collapsible_table(self):
        vpn = {"manifest_version": 3, "name": "SuperVPN", "version": "1", "description": "fast vpn proxy",
               "permissions": ["proxy", "webRequest", "storage"], "host_permissions": ["<all_urls>"]}
        r = self.c.post("/analyze", data={"csrf_token": self.token(), "mode": "upload",
                        "manifest": (io.BytesIO(json.dumps(vpn).encode()), "manifest.json")},
                        content_type="multipart/form-data")
        html = r.get_data(as_text=True)
        self.assertEqual(r.status_code, 200)
        self.assertIn('class="verdict verdict-', html)
        self.assertIn("<details", html)

    def test_email_page_shows_verdict(self):
        r = self.c.post("/tools/email-analyzer", data={"csrf_token": self.token("/tools/email-analyzer"),
                        "email_text": open("samples/emails/phishing.eml", encoding="utf-8").read()})
        html = r.get_data(as_text=True)
        self.assertEqual(r.status_code, 200)
        self.assertIn("verdict", html)


if __name__ == "__main__":
    unittest.main()
