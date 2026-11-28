import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

import database


class ScanDatabaseTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.temp_dir.name, "history.db")
        database.init_db(self.path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_record_list_and_get_scan(self):
        scan_id = database.record_scan(
            "extension", "Notes helper", 15, "Low",
            {"counts": {"required": 2}, "top_findings": ["storage"]},
            path=self.path,
        )
        self.assertEqual(database.get_scan(scan_id, self.path)["subject"], "Notes helper")
        self.assertEqual(len(database.list_scans(path=self.path)), 1)
        self.assertEqual(len(database.list_scans(tool="website", path=self.path)), 0)

    def test_list_scans_filters_by_risk_level_and_tool(self):
        database.record_scan("website", "low.example", 10, "Low", {}, path=self.path)
        database.record_scan("website", "high.example", 80, "High", {}, path=self.path)
        database.record_scan("email", "Email analysis", 70, "High", {}, path=self.path)
        self.assertEqual(
            [row["subject"] for row in database.list_scans(risk_level="High", path=self.path)],
            ["Email analysis", "high.example"],
        )
        self.assertEqual(
            [row["subject"] for row in database.list_scans(
                tool="website", risk_level="High", path=self.path
            )],
            ["high.example"],
        )
        self.assertEqual(database.list_scans(risk_level="Unknown", path=self.path), [])

    def test_password_history_migration_removes_legacy_finding_titles(self):
        scan_id = database.record_scan(
            "password",
            "Password check",
            0,
            "Low",
            {"top_findings": ["Good password length"]},
            path=self.path,
        )
        with database.connection(self.path) as conn:
            conn.execute("UPDATE schema_version SET version = 1")
        database.init_db(self.path)
        migrated = database.get_scan(scan_id, self.path)
        self.assertNotIn("Good password length", migrated["summary_json"])
        self.assertEqual(
            json.loads(migrated["summary_json"]),
            {},
        )

    def test_delete_and_clear_history(self):
        first = database.record_scan("website", "example.com", 0, "Low", {}, path=self.path)
        second = database.record_scan("extension", "Demo", 35, "Medium", {}, path=self.path)
        self.assertTrue(database.delete_scan(first, self.path))
        self.assertFalse(database.delete_scan(first, self.path))
        self.assertEqual(database.clear_history(self.path), 1)
        self.assertIsNone(database.get_scan(second, self.path))

    def test_scan_stats(self):
        database.record_scan("extension", "One", 10, "Low", {}, path=self.path)
        database.record_scan("website", "two.example", 70, "High", {}, path=self.path)
        stats = database.scan_stats(self.path)
        self.assertEqual(stats["total"], 2)
        self.assertEqual(stats["by_tool"], {"extension": 1, "website": 1})
        self.assertEqual(stats["by_risk_level"], {"Low": 1, "High": 1})
        self.assertEqual(stats["average_score"], 40)
        self.assertEqual(sum(stats["last_7_days"].values()), 2)
        self.assertEqual(len(stats["last_7_days"]), 7)

    def test_feed_cache_round_trip_clear_and_schema_version(self):
        database.set_feed_cache(
            "Unit Test",
            "a" * 64,
            "listed",
            '{"category":"phishing"}',
            datetime.now(timezone.utc).isoformat(),
            300,
            path=self.path,
        )
        cached = database.get_feed_cache("Unit Test", "a" * 64, path=self.path)
        self.assertEqual(cached["status"], "listed")
        self.assertEqual(cached["ttl_seconds"], 300)
        self.assertEqual(
            database.get_feed_cache_by_key("a" * 64, path=self.path)[0]["provider"],
            "Unit Test",
        )
        self.assertEqual(database.clear_cache(path=self.path), 1)
        self.assertIsNone(database.get_feed_cache("Unit Test", "a" * 64, path=self.path))
        with database.connection(self.path) as conn:
            version = conn.execute("SELECT MAX(version) FROM schema_version").fetchone()[0]
        self.assertEqual(version, 7)

    def test_feed_cache_rejects_invalid_status_and_ttl(self):
        with self.assertRaises(ValueError):
            database.set_feed_cache(
                "Unit Test", "b" * 64, "unknown", "{}", "now", 60, path=self.path
            )
        with self.assertRaises(ValueError):
            database.set_feed_cache(
                "Unit Test", "b" * 64, "listed", "{}", "now", -1, path=self.path
            )

    def test_dashboard_stats_apply_tool_and_period_filters(self):
        old_scan = database.record_scan("extension", "Old", 10, "Low", {}, path=self.path)
        with database.connection(self.path) as conn:
            old_date = (datetime.now(timezone.utc) - timedelta(days=40)).isoformat()
            conn.execute("UPDATE scans SET created_at = ? WHERE id = ?", (old_date, old_scan))
        database.record_scan(
            "website", "example.com", 35, "Medium",
            {"top_findings": ["Possible brand impersonation"]},
            path=self.path,
        )
        database.record_scan(
            "email", "Email analysis", 80, "High",
            {"top_findings": ["Reply-to domain differs from sender"]},
            path=self.path,
        )
        database.record_scan("password", "Password check", 0, "Low", {}, path=self.path)

        all_tools = database.dashboard_stats(days=30, path=self.path)
        self.assertEqual(all_tools["total"], 3)
        self.assertEqual(all_tools["by_tool"]["email"], 1)
        self.assertEqual(all_tools["by_tool"]["password"], 1)
        self.assertEqual(all_tools["by_tool"]["extension"], 0)
        self.assertEqual(all_tools["by_risk_level"]["High"], 1)
        self.assertEqual(len(all_tools["activity"]), 30)
        self.assertEqual(sum(all_tools["activity"].values()), 3)
        self.assertLessEqual(len(all_tools["recent_scans"]), 10)
        self.assertEqual(all_tools["high_risk_last_7_days"], 1)
        self.assertEqual(all_tools["posture_top_finding"]["title"], "Reply-to domain differs from sender")
        self.assertIn("Possible brand impersonation", {
            item["title"] for item in all_tools["top_findings"]
        })
        self.assertEqual(all_tools["highest_risk_scans"][0]["subject"], "Email analysis")

        email_only = database.dashboard_stats(tool="email", days=7, path=self.path)
        self.assertEqual(email_only["total"], 1)
        self.assertEqual(email_only["by_tool"]["email"], 1)
        self.assertEqual(email_only["by_tool"]["website"], 0)
        self.assertEqual(sum(email_only["activity"].values()), 1)
        self.assertEqual(email_only["top_findings"][0]["title"], "Reply-to domain differs from sender")
        self.assertEqual(email_only["high_risk_last_7_days"], 1)

    def test_dashboard_stats_reject_invalid_filter_values(self):
        with self.assertRaises(ValueError):
            database.dashboard_stats(tool="unknown", path=self.path)
        with self.assertRaises(ValueError):
            database.dashboard_stats(days=365, path=self.path)


if __name__ == "__main__":
    unittest.main()
