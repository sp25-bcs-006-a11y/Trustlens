import copy
import unittest

from risk_engine import (
    apply_email_feed_evidence,
    combine_extension_domains,
    extract_manifest_domain_targets,
    threat_feed_contribution,
)


class RiskEngineTests(unittest.TestCase):
    def test_feed_contribution_is_deduplicated_capped_and_keeps_virustotal_weight(self):
        results = [
            {"provider": "URLhaus", "status": "listed"},
            {"provider": "URLhaus", "status": "listed"},
            {"provider": "PhishTank", "status": "listed"},
            {
                "provider": "VirusTotal",
                "status": "listed",
                "malicious": 1,
                "suspicious": 2,
            },
        ]
        contribution = threat_feed_contribution(results)
        self.assertEqual(contribution["feed_points"], 80)
        self.assertEqual(contribution["virustotal_points"], 85)
        self.assertEqual(contribution["points"], 165)
        self.assertTrue(contribution["corroborated"])

    def test_manifest_domain_extraction_deduplicates_patterns_and_caps_at_ten(self):
        hosts = [f"site{index}.example.com" for index in range(12)]
        manifest = {
            "host_permissions": [f"*://{host}/*" for host in hosts],
            "content_scripts": [{"matches": [f"https://{hosts[0]}/*"]}],
            "optional_host_permissions": ["https://private.example.invalid/*"],
        }
        targets = extract_manifest_domain_targets(manifest)
        self.assertEqual(len(targets), 10)
        self.assertEqual(targets[0]["hostname"], hosts[0])
        self.assertEqual(targets[0]["sources"], ["host_permissions", "content_scripts"])
        self.assertTrue(all(target["external_eligible"] for target in targets))

        reserved = extract_manifest_domain_targets({
            "host_permissions": ["https://private.example.invalid/*"],
        })
        self.assertEqual(len(reserved), 1)
        self.assertFalse(reserved[0]["external_eligible"])

    def test_extension_feed_match_is_high_risk_and_alert_persists_hostname_only(self):
        result = {
            "score": 10,
            "score_breakdown": {},
            "findings": [],
        }
        domains = [{
            "hostname": "bad.com",
            "heuristic_score": 0,
            "findings": [],
            "threat_feeds": [
                {"provider": "URLhaus", "status": "listed", "match_type": "exact_url"},
            ],
        }]
        first = combine_extension_domains(copy.deepcopy(result), copy.deepcopy(domains))
        second = combine_extension_domains(copy.deepcopy(result), copy.deepcopy(domains))
        self.assertEqual(first["score"], 61)
        self.assertEqual(first["risk_level"], "High")
        self.assertTrue(first["combined_verdict"]["critical_feed_floor_applied"])
        self.assertEqual(first["critical_alerts"], second["critical_alerts"])
        self.assertEqual(first["critical_alerts"], [{
            "hostname": "bad.com",
            "finding_title": "Threat feed listed a manifest-referenced domain",
        }])

    def test_manifest_shared_host_listing_does_not_create_critical_alert(self):
        result = {
            "score": 10,
            "score_breakdown": {},
            "findings": [],
        }
        domains = [{
            "hostname": "tenant.sites.google.com",
            "heuristic_score": 0,
            "findings": [],
            "threat_feeds": [{
                "provider": "OpenPhish Community Feed",
                "status": "listed",
                "match_type": "exact_url",
            }],
        }]
        output = combine_extension_domains(result, domains)
        self.assertEqual(output["score"], 10)
        self.assertEqual(output["critical_alerts"], [])
        self.assertEqual(output["domain_checks"][0]["threat_feeds"][0]["status"], "not_listed")

    def test_email_feed_matches_create_compact_critical_alerts(self):
        result = {
            "score": 15,
            "risk_level": "Low",
            "findings": [],
            "links": [{
                "hostname": "fraud.example.com",
                "url": "https://fraud.example.com/login?token=secret",
                "score": 5,
                "risk_level": "Low",
                "signal_titles": [],
                "threat_feeds": [{
                    "provider": "URLhaus",
                    "status": "listed",
                    "match_type": "exact_url",
                }],
            }],
            "attachments": [{
                "sha256": "a" * 64,
                "threat_feeds": [{"provider": "Hash cache", "status": "listed"}],
            }],
        }
        output = apply_email_feed_evidence(result)
        self.assertEqual(output["score"], 95)
        self.assertEqual(output["risk_level"], "High")
        self.assertEqual(len(output["critical_alerts"]), 2)
        self.assertNotIn("secret", str(output["critical_alerts"]))
        self.assertNotIn("a" * 64, str(output["critical_alerts"]))
        self.assertTrue(all(
            set(alert) == {"hostname", "finding_title"}
            for alert in output["critical_alerts"]
        ))

    def test_email_shared_host_requires_an_exact_or_explicit_root_match(self):
        result = {
            "score": 5,
            "risk_level": "Low",
            "findings": [],
            "links": [{
                "hostname": "tenant.github.io",
                "url": "https://tenant.github.io/other",
                "score": 5,
                "risk_level": "Low",
                "signal_titles": [],
                "threat_feeds": [{
                    "provider": "OpenPhish Community Feed",
                    "status": "listed",
                    "match_type": "dedicated_host",
                    "host_root_match": False,
                }],
            }],
            "attachments": [],
        }
        output = apply_email_feed_evidence(result)
        self.assertEqual(output["score"], 5)
        self.assertEqual(output["critical_alerts"], [])
        self.assertEqual(output["links"][0]["threat_feeds"][0]["status"], "not_listed")

    def test_email_exact_url_match_on_shared_host_is_retained_and_described(self):
        result = {
            "score": 5,
            "risk_level": "Low",
            "findings": [],
            "links": [{
                "hostname": "tenant.github.io",
                "url": "https://tenant.github.io/phish",
                "score": 5,
                "risk_level": "Low",
                "signal_titles": [],
                "threat_feeds": [{
                    "provider": "OpenPhish Community Feed",
                    "status": "listed",
                    "match_type": "exact_url",
                    "detail": "Exact URL match.",
                }],
            }],
            "attachments": [],
        }
        output = apply_email_feed_evidence(result)
        self.assertEqual(output["score"], 70)
        self.assertEqual(output["links"][0]["threat_feeds"][0]["match_type"], "exact_url")
        self.assertEqual(len(output["critical_alerts"]), 1)


if __name__ == "__main__":
    unittest.main()
