import json
import os
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import database
from threat_feeds import (
    GoogleSafeBrowsingProvider,
    OpenPhishProvider,
    PhishTankProvider,
    ThreatFeedRegistry,
    URLhausProvider,
    VirusTotalProvider,
    _Provider,
    canonicalize_url,
    cache_key,
    is_registrable_domain,
    is_shared_host,
    sanitize_url,
)


class _FakeProvider(_Provider):
    name = "Test Feed"
    reference = "https://feed.example/"

    def __init__(self):
        super().__init__("configured")
        self.calls = 0

    def lookup(self, hostname, url):
        self.calls += 1
        return {
            "provider": self.name,
            "status": "listed",
            "category": "phishing",
            "detail": "A test match.",
            "reference": self.reference,
            "data_sent": "Sanitized URL.",
        }


class ThreatFeedTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "feeds.db")
        database.init_db(self.db_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_sanitized_url_removes_credentials_and_fragment_but_keeps_query(self):
        value = sanitize_url("https://person:secret@example.com/path?token=kept#fragment")
        self.assertEqual(value, "https://example.com/path?token=kept")
        self.assertIsNone(sanitize_url("javascript:alert(1)"))

    def test_google_safe_browsing_omits_query_by_default_and_does_not_store_api_key(self):
        provider = GoogleSafeBrowsingProvider("google-secret")
        registry = ThreatFeedRegistry([provider], db_path=self.db_path)
        with patch.dict(os.environ, {"EXTENSIONGUARD_FEED_SEND_QUERY": "0"}), patch(
            "threat_feeds._request_json",
            return_value={"matches": [{"threatType": "SOCIAL_ENGINEERING"}]},
        ) as request:
            result = registry.lookup_many(
                [{
                    "hostname": "example.com",
                    "url": "https://user:pw@example.com/login?token=x#fragment",
                }]
            )[0][0]

        self.assertEqual(result["status"], "listed")
        self.assertEqual(result["category"], "SOCIAL_ENGINEERING")
        self.assertNotIn("google-secret", json.dumps(result))
        request_url = request.call_args.args[0]
        self.assertIn("google-secret", request_url)
        body = json.loads(request.call_args.kwargs["data"])
        self.assertEqual(
            body["threatInfo"]["threatEntries"][0]["url"],
            "https://example.com/login",
        )
        stored = database.get_feed_cache(
            "Google Safe Browsing", cache_key("https://example.com/login?token=x"),
            path=self.db_path,
        )
        self.assertNotIn("google-secret", stored["detail"])
        self.assertNotIn("token=x", stored["key"])
        self.assertEqual(result["match_type"], "exact_url")

    def test_google_safe_browsing_query_requires_explicit_opt_in(self):
        provider = GoogleSafeBrowsingProvider("key")
        with patch.dict(os.environ, {"EXTENSIONGUARD_FEED_SEND_QUERY": "1"}), patch(
            "threat_feeds._request_json",
            return_value={},
        ) as request:
            provider.lookup("example.com", "https://example.com/login?token=x#secret")
        body = json.loads(request.call_args.kwargs["data"])
        self.assertEqual(
            body["threatInfo"]["threatEntries"][0]["url"],
            "https://example.com/login?token=x",
        )

    def test_google_no_match_and_unavailable_are_explicit(self):
        provider = GoogleSafeBrowsingProvider("key")
        with patch("threat_feeds._request_json", return_value={}):
            result = provider.lookup("example.com", "https://example.com/")
        self.assertEqual(result["status"], "not_listed")
        with patch("threat_feeds._request_json", side_effect=TimeoutError):
            unavailable = provider.lookup("example.com", "https://example.com/")
        self.assertEqual(unavailable["status"], "unavailable")

    def test_urlhaus_host_lookup_uses_auth_header_and_parses_listing(self):
        provider = URLhausProvider("urlhaus-secret")
        with patch(
            "threat_feeds._request_json",
            return_value={"query_status": "ok", "threat": "malware_download"},
        ) as request:
            result = provider.lookup("example.com", None)
        self.assertEqual(result["status"], "listed")
        self.assertEqual(result["category"], "malware_download")
        self.assertEqual(request.call_args.args[0], "https://urlhaus-api.abuse.ch/v1/host/")
        self.assertEqual(request.call_args.kwargs["headers"]["Auth-Key"], "urlhaus-secret")
        self.assertEqual(request.call_args.kwargs["data"], b"host=example.com")
        self.assertNotIn("urlhaus-secret", json.dumps(result))

    def test_urlhaus_no_result_is_not_listed(self):
        provider = URLhausProvider("key")
        with patch("threat_feeds._request_json", return_value={"query_status": "no_results"}):
            result = provider.lookup("example.com", "https://example.com/")
        self.assertEqual(result["status"], "not_listed")

    def test_urlhaus_omits_query_unless_opted_in(self):
        provider = URLhausProvider("key")
        with patch.dict(os.environ, {"EXTENSIONGUARD_FEED_SEND_QUERY": "0"}), patch(
            "threat_feeds._request_json",
            return_value={"query_status": "ok"},
        ) as request:
            result = provider.lookup(
                "example.com", "https://example.com/login?token=x#secret"
            )
        self.assertEqual(
            request.call_args.kwargs["data"],
            b"url=https%3A%2F%2Fexample.com%2Flogin",
        )
        self.assertEqual(result["match_type"], "exact_url")

        with patch.dict(os.environ, {"EXTENSIONGUARD_FEED_SEND_QUERY": "1"}), patch(
            "threat_feeds._request_json",
            return_value={"query_status": "ok"},
        ) as request:
            provider.lookup(
                "example.com", "https://example.com/login?token=x#secret"
            )
        self.assertIn(b"token%3Dx", request.call_args.kwargs["data"])

    def test_host_only_lookups_skip_shared_and_non_apex_hosts(self):
        with patch("threat_feeds._request_json") as request:
            urlhaus = URLhausProvider("key").lookup("tenant.github.io", None)
            vt = VirusTotalProvider("key").lookup(
                "tenant.example.com", "https://tenant.example.com/"
            )
        self.assertEqual(urlhaus["status"], "not_listed")
        self.assertEqual(vt["status"], "not_listed")
        request.assert_not_called()
        self.assertTrue(is_shared_host("tenant.github.io"))
        self.assertTrue(is_shared_host("docs.google.com"))
        self.assertTrue(is_registrable_domain("example.com"))
        self.assertFalse(is_registrable_domain("tenant.example.com"))

    def test_phishtank_posts_sanitized_url_with_descriptive_user_agent(self):
        provider = PhishTankProvider("phishtank-secret")
        with patch(
            "threat_feeds._request_json",
            return_value={"results": {"in_database": True}},
        ) as request:
            result = provider.lookup(
                "example.com", "https://example.com/signin?return=home"
            )
        self.assertEqual(result["status"], "listed")
        self.assertIn("ExtensionGuard", request.call_args.kwargs["headers"]["User-Agent"])
        self.assertIn(b"url=https%3A%2F%2Fexample.com%2Fsignin%3Freturn%3Dhome", request.call_args.kwargs["data"])
        self.assertIn(b"app_key=phishtank-secret", request.call_args.kwargs["data"])
        self.assertNotIn("phishtank-secret", json.dumps(result))

    def test_phishtank_domain_only_does_not_send_a_query(self):
        provider = PhishTankProvider("key")
        with patch("threat_feeds._request_json") as request:
            result = provider.lookup("example.com", None)
        self.assertEqual(result["status"], "not_configured")
        request.assert_not_called()

    def test_virustotal_preserves_counts_and_domain_only_query(self):
        provider = VirusTotalProvider("vt-secret")
        response = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 2, "suspicious": 1, "harmless": 8, "undetected": 3,
                    },
                    "last_analysis_date": 1800000000,
                }
            }
        }
        with patch("threat_feeds._request_json", return_value=response) as request:
            result = provider.lookup("example.com", "https://example.com/login")
        self.assertEqual(result["status"], "listed")
        self.assertEqual(result["malicious"], 2)
        self.assertEqual(result["suspicious"], 1)
        self.assertEqual(result["harmless"], 8)
        self.assertEqual(result["undetected"], 3)
        self.assertIn("/domains/example.com", request.call_args.args[0])
        self.assertEqual(request.call_args.kwargs["headers"], {"x-apikey": "vt-secret"})

    def test_openphish_parser_is_bounded_and_matches_local_feed_without_resending_url(self):
        provider = OpenPhishProvider(db_path=self.db_path)
        with patch.dict(os.environ, {"EXTENSIONGUARD_OPENPHISH_ENABLED": "1"}), patch(
            "threat_feeds._request_bytes",
            return_value=(
                b"https://phish.example.invalid/login\n"
                b"javascript:alert(1)\n"
                + b"x" * 5000
                + b"\n"
            ),
        ) as request:
            first = provider.lookup(
                "phish.example.invalid", "https://phish.example.invalid/login"
            )
            second = provider.lookup(
                "phish.example.invalid", "https://phish.example.invalid/other",
                allow_network=False,
            )
        self.assertEqual(first["status"], "listed")
        self.assertEqual(second["status"], "not_listed")
        request.assert_called_once_with(
            "https://openphish.com/feed.txt",
            timeout=3,
            max_bytes=8_000_000,
        )
        self.assertIn("No submitted URL", first["data_sent"])
        self.assertEqual(OpenPhishProvider.parse_feed(b"javascript:alert(1)\n"), set())
        with database.connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT normalized_url, hostname FROM feed_openphish"
            ).fetchall()
        self.assertEqual(len(rows), 1)
        feed_state = database.get_openphish_feed_state(self.db_path)
        self.assertEqual(feed_state["ttl_seconds"], 12 * 60 * 60)
        self.assertEqual(feed_state["detail"], database.OPENPHISH_TABLE_MARKER)
        database.clear_cache(self.db_path)
        self.assertFalse(
            database.openphish_url_exists(
                "https://phish.example.invalid/login",
                path=self.db_path,
            )
        )

    def test_openphish_feed_replacement_is_atomic(self):
        fetched_at = datetime.now(timezone.utc).isoformat()
        original = ("https://first.example/login", "first.example")
        database.replace_openphish_feed([original], fetched_at, 43200, self.db_path)
        with self.assertRaises(sqlite3.IntegrityError):
            database.replace_openphish_feed(
                [
                    ("https://duplicate.example/path", "duplicate.example"),
                    ("https://duplicate.example/path", "duplicate.example"),
                ],
                datetime.now(timezone.utc).isoformat(),
                43200,
                self.db_path,
            )
        self.assertTrue(database.openphish_url_exists(original[0], self.db_path))
        self.assertFalse(
            database.openphish_url_exists(
                "https://duplicate.example/path", self.db_path
            )
        )

    def test_openphish_exact_url_and_canonical_query_order_matching(self):
        provider = OpenPhishProvider(db_path=self.db_path)
        with patch.dict(os.environ, {"EXTENSIONGUARD_OPENPHISH_ENABLED": "1"}), patch(
            "threat_feeds._request_bytes",
            return_value=b"https://sites.google.com/view/fake-login?b=2&a=1\n",
        ):
            exact = provider.lookup(
                "sites.google.com",
                "https://sites.google.com/view/fake-login?a=1&b=2",
            )
            other_page = provider.lookup(
                "sites.google.com",
                "https://sites.google.com/view/another-page",
                allow_network=False,
            )
        self.assertEqual(exact["status"], "listed")
        self.assertEqual(exact["match_type"], "exact_url")
        self.assertIn("Exact URL", exact["detail"])
        self.assertEqual(other_page["status"], "not_listed")

    def test_openphish_shared_host_root_entry_is_explicit_host_match(self):
        provider = OpenPhishProvider(db_path=self.db_path)
        with patch.dict(os.environ, {"EXTENSIONGUARD_OPENPHISH_ENABLED": "1"}), patch(
            "threat_feeds._request_bytes",
            return_value=b"https://sites.google.com/\n",
        ):
            result = provider.lookup(
                "sites.google.com", "https://sites.google.com/view/other"
            )
            host_only = provider.lookup("sites.google.com", None, allow_network=False)
        self.assertEqual(result["status"], "listed")
        self.assertEqual(result["match_type"], "dedicated_host")
        self.assertTrue(result["host_root_match"])
        self.assertEqual(host_only["status"], "not_listed")

    def test_openphish_allows_dedicated_registrable_host_match_and_exact_subdomain(self):
        provider = OpenPhishProvider(db_path=self.db_path)
        with patch.dict(os.environ, {"EXTENSIONGUARD_OPENPHISH_ENABLED": "1"}), patch(
            "threat_feeds._request_bytes",
            return_value=(
                b"https://phish.example/login\n"
                b"https://shop.phish.example/offer\n"
            ),
        ):
            root_host = provider.lookup(
                "phish.example", "https://phish.example/"
            )
            other_subdomain = provider.lookup(
                "other.phish.example", "https://other.phish.example/"
            )
            exact_subdomain = provider.lookup(
                "shop.phish.example", "https://shop.phish.example/offer"
            )
        self.assertEqual(root_host["status"], "listed")
        self.assertEqual(root_host["match_type"], "dedicated_host")
        self.assertEqual(other_subdomain["status"], "not_listed")
        self.assertEqual(exact_subdomain["status"], "listed")
        self.assertEqual(exact_subdomain["match_type"], "exact_url")

    def test_registry_caches_results_and_clear_cache_removes_them(self):
        provider = _FakeProvider()
        registry = ThreatFeedRegistry([provider], db_path=self.db_path)
        first = registry.lookup_many(["https://example.com/login"])[0][0]
        second = registry.lookup_many(["https://example.com/login"])[0][0]
        self.assertEqual(first["status"], "listed")
        self.assertFalse(first["cached"])
        self.assertTrue(second["cached"])
        self.assertEqual(provider.calls, 1)

        with database.connection(self.db_path) as conn:
            conn.execute(
                "UPDATE feed_cache SET fetched_at = ?, ttl_seconds = ? "
                "WHERE provider = ?",
                (
                    (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(),
                    1,
                    provider.name,
                ),
            )
        registry.lookup_many(["https://example.com/login"])
        self.assertEqual(provider.calls, 2)
        self.assertEqual(database.clear_cache(self.db_path), 1)

    def test_disabled_external_lookups_never_call_a_configured_provider(self):
        provider = GoogleSafeBrowsingProvider("configured-key")
        registry = ThreatFeedRegistry([provider], db_path=self.db_path)
        with patch("threat_feeds._request_json") as request:
            results = registry.lookup_many(
                ["https://example.com/"], allow_external=False
            )
        self.assertEqual(results[0][0]["status"], "not_configured")
        request.assert_not_called()

    def test_total_lookup_budget_returns_unavailable_for_slow_provider(self):
        provider = _FakeProvider()
        import time

        def slow_lookup(hostname, url):
            time.sleep(0.1)
            provider.calls += 1
            return {
                "provider": provider.name,
                "status": "listed",
                "detail": "A test match.",
                "data_sent": "Sanitized URL.",
            }

        provider.lookup = slow_lookup
        registry = ThreatFeedRegistry([provider], db_path=self.db_path)
        result = registry.lookup_many(
            ["https://example.com/"], budget_seconds=0.01
        )[0][0]
        self.assertEqual(result["status"], "unavailable")
        time.sleep(0.15)


if __name__ == "__main__":
    unittest.main()
