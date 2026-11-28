"""Calibration scenarios for the context-aware risk model."""
import unittest

import analyzer
import risk_assessment as ra

BASE = {"manifest_version": 3, "version": "1"}


def run(name, desc, perms, hosts=None, purpose="auto", **kw):
    m = {**BASE, "name": name, "description": desc, "permissions": perms}
    if hosts:
        m["host_permissions"] = hosts
    return ra.assess(analyzer.analyze_manifest(m, purpose_profile=purpose), **kw)["assessment"]


VPN = ["proxy", "webRequest", "webRequestBlocking", "storage", "tabs", "privacy"]


class Scenarios(unittest.TestCase):
    def test_notes_app_is_low(self):
        a = run("Notes", "Simple notes", ["storage"])
        self.assertEqual(a["risk"]["level"], "Low")

    def test_vpn_has_very_high_access_but_only_medium_risk(self):
        a = run("SuperVPN", "Fast VPN proxy", VPN, ["<all_urls>"])
        self.assertEqual(a["access"]["label"], "Very high")
        self.assertEqual(a["risk"]["level"], "Medium")
        self.assertTrue(a["trust_required"])
        self.assertEqual(a["confidence"], "Low")

    def test_vpn_with_unrelated_data_access_is_medium_without_code(self):
        # The manifest alone cannot prove misuse, so it stays at Medium and says what would decide it.
        a = run("SuperVPN", "Fast VPN proxy", VPN + ["cookies", "history", "nativeMessaging"], ["<all_urls>"])
        self.assertEqual(a["risk"]["level"], "Medium")
        self.assertLessEqual(a["risk"]["score"], ra.MANIFEST_ONLY_CEILING)
        self.assertTrue(any("without the code" in u.lower() for u in a["unverified"]))

    def test_same_extension_reaches_high_only_with_code_evidence(self):
        m = {**BASE, "name": "SuperVPN", "description": "Fast VPN proxy", "permissions": VPN + ["cookies", "history"], "host_permissions": ["<all_urls>"]}
        scan = {"findings": [{"id": "known_exfil", "title": "Sends browsing data to a server", "points": 40, "severity": "High"}],
                "files": 1, "bytes": 1}
        a = ra.assess(analyzer.analyze_manifest(m, purpose_profile="auto"), package_scan=scan)["assessment"]
        self.assertEqual(a["risk"]["level"], "High")

    def test_unknown_purpose_powerful_is_not_waved_through_but_not_high_alone(self):
        a = run("Helper", "helps you", ["cookies", "webRequest", "history", "tabs"], ["<all_urls>"])
        self.assertEqual(a["risk"]["level"], "Medium")
        self.assertGreaterEqual(a["risk"]["score"], 31)
        self.assertTrue(any("purpose" in u.lower() for u in a["unverified"]))

    def test_password_manager_never_low_when_powerful(self):
        a = run("Vault", "password manager", ["storage", "activeTab", "scripting", "tabs"], ["<all_urls>"], "password_manager")
        self.assertGreaterEqual(a["risk"]["score"], 31)

    def test_ad_blocker_is_low(self):
        a = run("Block Ads", "ad blocker", ["declarativeNetRequest", "storage"], ["<all_urls>"], "ad_blocker")
        self.assertEqual(a["risk"]["level"], "Low")

    def test_dataflow_exfil_forces_high(self):
        scan = {"findings": [{"id": "dataflow_exfil", "title": "Reads cookies and sends them to a third party", "points": 35}], "points": 35}
        a = run("Notes", "Simple notes", ["storage"], package_scan=scan)
        self.assertGreaterEqual(a["risk"]["score"], 75)
        self.assertEqual(a["risk"]["level"], "High")

    def test_established_vpn_store_record_lowers_but_keeps_floor(self):
        store = {"found": True, "profile": {"users": 5000000}, "score": 0, "good": ["a", "b", "c"]}
        a = run("SuperVPN", "Fast VPN proxy", VPN, ["<all_urls>"], store=store)
        self.assertGreaterEqual(a["risk"]["score"], 31)
        self.assertLessEqual(a["risk"]["score"], 60)
        self.assertEqual(a["risk"]["level"], "Medium")
        self.assertEqual(a["confidence"], "Medium")

    def test_assess_is_idempotent(self):
        r = analyzer.analyze_manifest({**BASE, "name": "SuperVPN", "description": "vpn", "permissions": VPN, "host_permissions": ["<all_urls>"]})
        first = ra.assess(r)["assessment"]["risk"]["score"]
        self.assertEqual(ra.assess(r)["assessment"]["risk"]["score"], first)


if __name__ == "__main__":
    unittest.main()


class ReliabilityRules(unittest.TestCase):
    """The manifest alone is never enough for High; unknown purpose is a gap, not a verdict."""

    def test_unknown_purpose_weighs_less_than_a_declared_mismatch(self):
        unknown = run("Tabs", "tab tool", ["tabs", "cookies"], ["<all_urls>"], "auto")["risk"]["score"]
        mismatch = run("Shop", "Coupons", ["tabs", "cookies"], ["<all_urls>"], "shopping_coupons")["risk"]["score"]
        self.assertLessEqual(unknown, mismatch + 5)

    def test_ceiling_note_only_when_it_actually_capped(self):
        low = run("Notes", "notes", ["storage"])
        self.assertFalse(any("without the code" in u.lower() for u in low["unverified"]))

    def test_unread_code_discounts_self_described_purpose(self):
        self.assertLess(ra.UNREAD_CODE_PURPOSE_DISCOUNT, 1.0)
        self.assertLessEqual(ra.MANIFEST_ONLY_CEILING, 60)


class EvaluationHarnessTests(unittest.TestCase):
    def test_harness_counts_false_alarms_and_misses(self):
        import os, tempfile, json, io, contextlib
        import evaluate_risk as ev
        with tempfile.TemporaryDirectory() as d:
            json.dump({**BASE, "name": "N", "description": "notes", "permissions": ["storage"]}, open(os.path.join(d, "n.json"), "w"))
            json.dump({**BASE, "name": "C", "description": "coupons", "permissions": ["cookies", "history", "webRequest", "tabs"], "host_permissions": ["<all_urls>"]}, open(os.path.join(d, "c.json"), "w"))
            csv_path = os.path.join(d, "labels.csv")
            open(csv_path, "w").write("name,label,manifest,purpose\nN,safe,n.json,\nC,unsafe,c.json,\n")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                ev.main(csv_path)
            text = out.getvalue()
            self.assertIn("False alarms (safe rated High): 0 of 1", text)
            self.assertIn("Misses (unsafe rated Low): 0 of 1", text)


class SensitiveSiteScriptTests(unittest.TestCase):
    def ids(self, matches):
        m = {**BASE, "name": "X", "description": "x", "permissions": ["storage"],
             "content_scripts": [{"matches": matches, "js": ["a.js"]}]}
        return [s["id"] for s in analyzer.analyze_manifest(m)["manifest_signals"]]

    def test_bank_and_payment_pages_are_flagged(self):
        self.assertIn("sensitive_site_scripts", self.ids(["https://www.paypal.com/*"]))
        self.assertIn("sensitive_site_scripts", self.ids(["https://secure.chase.com/*"]))

    def test_lookalikes_and_ordinary_sites_are_not(self):
        self.assertNotIn("sensitive_site_scripts", self.ids(["https://paypal-login.evil.xyz/*"]))
        self.assertNotIn("sensitive_site_scripts", self.ids(["https://example.com/*"]))

    def test_scores_into_access_and_is_explained(self):
        a = run("Helper", "helper", ["storage"], None)  # plain baseline without the rule
        m = {**BASE, "name": "Pay Helper", "description": "helper", "permissions": ["storage"],
             "content_scripts": [{"matches": ["https://www.paypal.com/*"], "js": ["a.js"]}]}
        r = ra.assess(analyzer.analyze_manifest(m))
        self.assertGreater(r["access_score"], a["access"]["score"])
        self.assertIn("Content scripts run on banking, payment or email sites",
                      [m["title"] for m in r["manifest_signals"]])
