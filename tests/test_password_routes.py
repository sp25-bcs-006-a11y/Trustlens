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
class PasswordRouteTests(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        app.config["ENABLE_RATE_LIMITING"] = False
        app.config["DISABLE_EXTERNAL_LOOKUPS"] = False
        self.temp_dir = tempfile.TemporaryDirectory()
        app.config["EXTENSIONGUARD_DB"] = os.path.join(self.temp_dir.name, "password.db")
        import database
        database.init_db(app.config["EXTENSIONGUARD_DB"])
        self.client = app.test_client()

    def tearDown(self):
        self.temp_dir.cleanup()

    def post(self, password, check_breach=False):
        self.client.get("/tools/password-checker")
        with self.client.session_transaction() as session:
            token = session["_csrf_token"]
        return self.client.post("/tools/password-checker", data={
            "csrf_token": token,
            "action": "check",
            "password": password,
            "check_breach": "on" if check_breach else "",
        })

    def test_password_page_and_home_navigation(self):
        response = self.client.get("/tools/password-checker")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'type="password"', response.data)
        self.assertIn(b'autocomplete="off"', response.data)
        self.assertIn(b"Check breach database", response.data)
        self.assertIn(b"Generate passphrase", response.data)
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertIn(b"What it can check", self.client.get("/").data)
        self.assertIn(b"/tools/password-checker", self.client.get("/").data)

    def test_password_is_not_echoed_or_stored_in_history_or_logs(self):
        password = "Unique-local-secret-834!not-for-output"
        response = self.post(password)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertNotIn(password.encode("utf-8"), response.data)

        import database
        scans = database.list_scans(path=app.config["EXTENSIONGUARD_DB"])
        self.assertEqual(len(scans), 1)
        scan = scans[0]
        self.assertEqual(scan["tool"], "password")
        self.assertEqual(scan["subject"], "Password check")
        self.assertNotIn(password, scan["summary_json"])
        self.assertNotIn(password, scan["subject"])
        summary = json.loads(scan["summary_json"])
        self.assertEqual(set(summary), {"top_findings"})
        self.assertNotIn("Good password length", summary["top_findings"])
        self.assertNotIn("length", " ".join(summary["top_findings"]).lower())

        with patch("app.database.record_scan", side_effect=OSError("database unavailable")), patch(
            "app._log_event"
        ) as log_event:
            failed_write = self.post(password)
        self.assertEqual(failed_write.status_code, 200)
        self.assertNotIn(password, repr(log_event.call_args))

    def test_external_lookup_environment_switch_overrides_checkbox(self):
        app.config["DISABLE_EXTERNAL_LOOKUPS"] = True
        with patch("password_checker._request_pwned_range") as request_range:
            response = self.post("some-check-password", check_breach=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"External lookups are disabled", response.data)
        request_range.assert_not_called()

    def test_password_post_without_csrf_is_rejected(self):
        response = self.client.post("/tools/password-checker", data={
            "action": "check", "password": "do-not-echo",
        })
        self.assertEqual(response.status_code, 400)
        self.assertNotIn(b"do-not-echo", response.data)

    def test_blank_password_is_rejected_without_echoing_form_data(self):
        response = self.post("")
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"Enter a password to check", response.data)
        self.assertNotIn(b'name="password" value=""', response.data)


if __name__ == "__main__":
    unittest.main()
