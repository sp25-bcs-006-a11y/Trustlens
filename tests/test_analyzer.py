
import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from analyzer import PermissionJudgement, analyze_manifest, ManifestError
from risk_rules import (
    COMBINATION_RULES,
    PURPOSE_PROFILES,
    api_rule,
    load_combination_rules,
    load_purpose_profiles,
)

SAMPLES = ROOT / "samples"

class AnalyzerTests(unittest.TestCase):
    def load_sample(self, name):
        return json.loads((SAMPLES / name).read_text(encoding="utf-8"))

    def test_low_sample(self):
        result = analyze_manifest(self.load_sample("low_risk.json"))
        self.assertEqual((result["score"], result["risk_level"]), (10, "Low"))

    def test_medium_sample(self):
        result = analyze_manifest(self.load_sample("medium_risk.json"))
        self.assertEqual((result["score"], result["risk_level"]), (35, "Medium"))

    def test_high_sample(self):
        result = analyze_manifest(self.load_sample("high_risk.json"))
        self.assertEqual((result["score"], result["risk_level"]), (100, "High"))
        self.assertEqual(result["score_breakdown"]["permission_points"], 90)
        self.assertEqual(result["score_breakdown"]["combination_points"], 27)
        self.assertEqual(result["score_breakdown"]["uncapped_score"], 117)
        self.assertIn(
            "Sensitive data access combined with broad website access",
            [item["title"] for item in result["combinations"]],
        )

    def test_invalid_json_is_rejected_by_json_parser(self):
        with self.assertRaises(json.JSONDecodeError):
            json.loads("{invalid")

    def test_empty_manifest_rejected(self):
        with self.assertRaises(ManifestError):
            analyze_manifest({})

    def test_missing_permission_fields_allowed(self):
        result = analyze_manifest({"manifest_version": 3, "name": "No permissions"})
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["counts"]["required"], 0)

    def test_duplicates_count_once(self):
        result = analyze_manifest({"manifest_version": 3, "name": "Duplicates",
                                   "permissions": ["tabs", "tabs", "storage"]})
        self.assertEqual(result["score"], 20)
        self.assertEqual(result["counts"]["required"], 2)

    def test_unknown_is_unclassified(self):
        result = analyze_manifest({"manifest_version": 3, "name": "Unknown",
                                   "permissions": ["madeUpPermission"]})
        self.assertEqual(result["counts"]["unclassified"], 1)
        self.assertEqual(result["score"], 0)

    def test_optional_not_in_main_score(self):
        result = analyze_manifest({"manifest_version": 3, "name": "Optional",
                                   "permissions": ["storage"],
                                   "optional_permissions": ["history"]})
        self.assertEqual(result["score"], 5)
        self.assertEqual(result["counts"]["optional"], 1)
        self.assertEqual(result["optional_rows"][0]["risk"], "High")

    def test_all_urls_is_high(self):
        result = analyze_manifest({"manifest_version": 3, "name": "Broad",
                                   "host_permissions": ["<all_urls>"]})
        self.assertEqual(result["score"], 25)
        self.assertEqual(result["required_rows"][0]["risk"], "High")

    def test_supported_host_patterns_have_expected_scope_scores(self):
        manifest = {
            "manifest_version": 3, "name": "Host examples",
            "host_permissions": [
                "https://example.com/*",
                "https://*.example.org/*",
                "*://*/*",
            ],
        }
        result = analyze_manifest(manifest)
        self.assertEqual([row["points"] for row in result["required_rows"]], [5, 15, 25])
        self.assertEqual(result["score"], 45)
        self.assertEqual(
            {row["category"] for row in result["required_rows"]},
            {"Host / Website Access"},
        )

    def test_invalid_host_patterns_are_rejected(self):
        invalid_patterns = [
            "https://example.com",
            "https://*.com/*",
            "ftp://example.com/*",
            "https://example.com:443/*",
            "https://example.com/path with space",
            "file://example.com/*",
        ]
        for pattern in invalid_patterns:
            with self.subTest(pattern=pattern):
                with self.assertRaises(ManifestError):
                    analyze_manifest({
                        "manifest_version": 3, "name": "Invalid host",
                        "host_permissions": [pattern],
                    })

    def test_optional_host_is_excluded_from_score(self):
        result = analyze_manifest({
            "manifest_version": 3, "name": "Optional host",
            "optional_host_permissions": ["https://*.example.com/*"],
        })
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["optional_rows"][0]["risk"], "Medium")

    def test_categories_and_recommendations_follow_detected_permissions(self):
        result = analyze_manifest({
            "manifest_version": 3, "name": "Privacy review",
            "permissions": ["history", "cookies", "tabs", "downloads"],
        })
        self.assertEqual(len(result["categories"]["Browsing Access"]["required"]), 2)
        self.assertEqual(len(result["categories"]["User Data Access"]["required"]), 1)
        self.assertEqual(len(result["categories"]["Browser Management"]["required"]), 1)
        self.assertTrue(any("browsing activity" in item for item in result["recommendations"]))
        self.assertTrue(any("cookie" in item.lower() for item in result["recommendations"]))

    def test_expanded_permissions_are_classified_with_explanations(self):
        result = analyze_manifest({
            "manifest_version": 3,
            "name": "System integration",
            "permissions": ["nativeMessaging", "clipboardRead", "webNavigation"],
        })
        by_name = {row["permission"]: row for row in result["required_rows"]}
        self.assertEqual(by_name["nativeMessaging"]["risk"], "High")
        self.assertEqual(by_name["clipboardRead"]["risk"], "High")
        self.assertEqual(by_name["webNavigation"]["risk"], "Medium")
        self.assertTrue(all(row["explanation"] and row["concern"] for row in by_name.values()))
        self.assertEqual(result["counts"]["unclassified"], 0)

    def test_requested_permissions_have_rules_and_enterprise_family_is_supported(self):
        names = [
            "proxy", "sessions", "browsingData", "pageCapture", "geolocation",
            "unlimitedStorage", "sidePanel", "background", "tts", "contextMenus",
            "idle", "power", "declarativeNetRequestFeedback", "tabGroups",
            "readingList", "search", "webAuthenticationProxy", "enterprise.deviceAttributes",
        ]
        result = analyze_manifest({
            "manifest_version": 3,
            "name": "Permission inventory",
            "permissions": names,
        })
        by_name = {row["permission"]: row for row in result["required_rows"]}
        self.assertEqual(result["counts"]["unclassified"], 0)
        for name in names:
            with self.subTest(permission=name):
                self.assertIn(by_name[name]["risk"], {"Low", "Medium", "High"})
                self.assertTrue(by_name[name]["explanation"])
                self.assertTrue(by_name[name]["concern"])
        self.assertEqual(api_rule("unknown.permission")["risk"], "Unclassified")

    def test_combination_rules_include_new_signals_and_indicative_mitre_tags(self):
        cases = [
            (["history", "tabs"], "history_identity_broad_hosts", "T1589"),
            (["pageCapture"], "screen_clipboard_capture", "T1113"),
            (["downloads", "nativeMessaging"], "silent_downloader", "T1105"),
        ]
        for permissions, rule_id, tag in cases:
            with self.subTest(rule=rule_id):
                manifest = {
                    "manifest_version": 3,
                    "name": "Combination test",
                    "permissions": permissions,
                    "host_permissions": ["<all_urls>"],
                }
                result = analyze_manifest(manifest)
                finding = next(
                    item for item in result["combinations"]
                    if item["id"] == rule_id
                )
                self.assertEqual(finding["mitre_tag"], tag)
        wildcard = analyze_manifest({
            "manifest_version": 3,
            "name": "Wildcard combination test",
            "permissions": ["history", "tabs"],
            "host_permissions": ["https://*.example.com/*"],
        })
        self.assertIn(
            "history_identity_broad_hosts",
            {item["id"] for item in wildcard["combinations"]},
        )
        existing_tags = {
            rule["id"]: rule["mitre_tag"]
            for rule in COMBINATION_RULES
        }
        self.assertEqual(existing_tags["sensitive_data_broad_hosts"], "T1539")
        self.assertEqual(existing_tags["network_control_broad_hosts"], "T1557")
        self.assertEqual(existing_tags["script_injection_broad_hosts"], "T1059.007")
        self.assertEqual(existing_tags["debugger_management"], "T1176")

    def test_all_purpose_profiles_are_loaded_and_permissions_get_a_fit_reason(self):
        expected_labels = {
            "Productivity/Notes", "Ad blocker", "Password manager", "Developer tools",
            "Shopping/coupons", "Accessibility", "VPN/proxy", "Screenshot/PDF tools",
            "Social media", "Translation", "Download manager", "Security monitoring",
            "Privacy", "Other",
            "Writing assistant", "Tab manager", "Email/calendar helper", "Crypto wallet",
            "New tab / weather", "Cookie manager", "Dark mode / page style", "Video enhancer",
        }
        self.assertEqual(
            {profile["label"] for profile in PURPOSE_PROFILES.values()},
            expected_labels,
        )
        result = analyze_manifest({
            "manifest_version": 3,
            "name": "Notes",
            "permissions": ["storage", "history", "activeTab"],
        }, purpose_profile="productivity_notes")
        by_name = {row["permission"]: row for row in result["required_rows"]}
        self.assertEqual(by_name["storage"]["purpose_fit"], "Expected")
        self.assertEqual(by_name["history"]["purpose_fit"], "Unexpected")
        self.assertTrue(by_name["history"]["purpose_reason"])
        self.assertEqual(
            result["purpose"]["fit_summary"],
            "1 of 3 permissions look unnecessary for this purpose",
        )
        self.assertIn("not on code behaviour", result["purpose"]["heuristic_note"])
        optional = analyze_manifest({
            "manifest_version": 3,
            "name": "Notes",
            "permissions": ["storage"],
            "optional_permissions": ["history"],
        }, purpose_profile="productivity_notes")
        self.assertEqual(optional["optional_rows"][0]["purpose_fit"], "Unexpected")

    def test_rule_data_loaders_reject_malformed_files(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = pathlib.Path(temp_dir) / "bad.json"
            path.write_text('{"unexpected": true}', encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "Invalid combination rules"):
                load_combination_rules(str(path))
            with self.assertRaisesRegex(RuntimeError, "Invalid purpose profiles"):
                load_purpose_profiles(str(path))

    def test_optional_judgement_hook_is_disabled_by_default_and_receives_only_allowed_inputs(self):
        class CaptureJudgement(PermissionJudgement):
            def __init__(self):
                self.arguments = None

            def judge(self, permissions, description):
                self.arguments = (permissions, description)
                return {"review": "Consider reducing permissions."}

        hook = CaptureJudgement()
        manifest = {
            "manifest_version": 3,
            "name": "Private extension title",
            "description": "A test description.",
            "permissions": ["storage", "tabs"],
        }
        with patch.dict(os.environ, {}, clear=True):
            disabled = analyze_manifest(manifest, judgement_hook=hook)
        self.assertIsNone(disabled["optional_judgement"])
        self.assertIsNone(hook.arguments)

        with patch.dict(os.environ, {"EXTENSIONGUARD_LLM_JUDGEMENT": "1"}):
            enabled = analyze_manifest(manifest, judgement_hook=hook)
        self.assertEqual(enabled["optional_judgement"]["review"], "Consider reducing permissions.")
        self.assertEqual(
            hook.arguments,
            (["storage", "tabs"], "A test description."),
        )
        self.assertNotIn("Private extension title", str(hook.arguments))

    def test_all_sample_manifest_scores_are_recorded(self):
        expected = {
            "low_risk.json": (10, "Low"),
            "medium_risk.json": (35, "Medium"),
            "high_risk.json": (100, "High"),
            "manifest_signals.json": (100, "High"),
            "session_stealer.json": (100, "High"),
            "note_taking_overreach.json": (100, "High"),
        }
        for filename, score in expected.items():
            with self.subTest(sample=filename):
                result = analyze_manifest(self.load_sample(filename))
                self.assertEqual((result["score"], result["risk_level"]), score)

    def test_sensitive_data_and_broad_host_combination_adds_named_finding(self):
        risky = analyze_manifest({
            "manifest_version": 3,
            "name": "Mailbox helper",
            "permissions": ["cookies"],
            "host_permissions": ["<all_urls>"],
        })
        self.assertEqual(risky["score"], 65)
        self.assertEqual(risky["score_breakdown"]["combination_points"], 15)
        self.assertEqual(
            risky["combinations"][0]["id"],
            "sensitive_data_broad_hosts",
        )
        narrow = analyze_manifest({
            "manifest_version": 3,
            "name": "Mailbox helper",
            "permissions": ["cookies"],
            "host_permissions": ["https://mail.example/*"],
        })
        self.assertEqual(narrow["combinations"], [])
        self.assertEqual(narrow["score"], 30)

    def test_manifest_surface_signals_and_clean_control(self):
        manifest = self.load_sample("manifest_signals.json")
        result = analyze_manifest(manifest)
        signal_ids = {item["id"] for item in result["manifest_signals"]}
        self.assertEqual(
            signal_ids,
            {
                "broad_content_scripts",
                "broad_external_connectivity",
                "wildcard_extension_ids",
                "broad_web_resources",
                "weak_extension_csp",
                "custom_update_url",
            },
        )
        clean = analyze_manifest({
            "manifest_version": 3,
            "name": "Simple helper",
            "permissions": ["storage"],
        })
        self.assertEqual(clean["manifest_signals"], [])
        self.assertEqual(clean["combinations"], [])

    def test_manifest_signal_fields_are_validated(self):
        invalid_manifests = [
            {
                "manifest_version": 3,
                "name": "Bad scripts",
                "content_scripts": [{"matches": ["https://bad host/*"]}],
            },
            {
                "manifest_version": 3,
                "name": "Bad external",
                "externally_connectable": ["example.com"],
            },
            {
                "manifest_version": 3,
                "name": "Bad policy",
                "content_security_policy": "script-src 'self'",
            },
        ]
        for manifest in invalid_manifests:
            with self.subTest(manifest=manifest):
                with self.assertRaises(ManifestError):
                    analyze_manifest(manifest)

    def test_purpose_inference_mismatch_and_explicit_alignment_bonus(self):
        manifest = {
            "manifest_version": 3,
            "name": "Team Password Vault",
            "description": "A password manager with user-triggered form filling.",
            "permissions": [
                "storage", "activeTab", "scripting", "tabs", "identity",
            ],
        }
        inferred = analyze_manifest(manifest)
        self.assertEqual(inferred["purpose"]["id"], "password_manager")
        self.assertEqual(inferred["purpose"]["source"], "inferred")
        self.assertEqual(inferred["score_breakdown"]["purpose_bonus"], 0)
        declared = analyze_manifest(manifest, purpose_profile="password_manager")
        self.assertEqual(declared["purpose"]["source"], "declared")
        self.assertEqual(declared["purpose"]["bonus"], 10)
        self.assertEqual(declared["score"], inferred["score"] - 10)

        mismatch = analyze_manifest(
            {
                "manifest_version": 3,
                "name": "Password Vault",
                "permissions": ["storage", "history"],
                "host_permissions": ["<all_urls>"],
            },
            purpose_profile="password_manager",
        )
        self.assertTrue(mismatch["purpose"]["unexpected_permissions"])
        self.assertTrue(mismatch["purpose"]["findings"])
        with self.assertRaises(ManifestError):
            analyze_manifest(manifest, purpose_profile="unsupported")

    def test_exact_host_deduplicated_and_hosts_scored_separately(self):
        result = analyze_manifest({
            "manifest_version": 3, "name": "Unique access",
            "permissions": ["tabs", "tabs"],
            "host_permissions": ["https://example.com/*", "https://example.com/*"],
        })
        self.assertEqual(result["score"], 20)
        self.assertEqual(result["counts"]["required"], 2)
        self.assertEqual(result["required_rows"][1]["category"], "Host / Website Access")

    def test_wrong_permission_field_type_rejected(self):
        with self.assertRaises(ManifestError):
            analyze_manifest({"manifest_version": 3, "name": "Bad", "permissions": "tabs"})

    def test_manifest_v2_rejected(self):
        with self.assertRaises(ManifestError):
            analyze_manifest({"manifest_version": 2, "name": "Old"})

if __name__ == "__main__":
    unittest.main()
