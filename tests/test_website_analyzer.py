import os
import tempfile
import unittest
from unittest.mock import Mock, patch

import database
from website_analyzer import (
    REDIRECT_BODY_LIMIT,
    _PinnedHTTPSConnection,
    _request_redirect_hop,
    analyze_website,
    analyze_website_url,
    follow_redirects,
    _lookup_virustotal_domain,
    WebsiteUrlError,
)


class WebsiteAnalyzerTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.previous_db_path = os.environ.get("EXTENSIONGUARD_DB")
        os.environ["EXTENSIONGUARD_DB"] = os.path.join(self.temp_dir.name, "website.db")
        database.init_db(os.environ["EXTENSIONGUARD_DB"])

    def tearDown(self):
        if self.previous_db_path is None:
            os.environ.pop("EXTENSIONGUARD_DB", None)
        else:
            os.environ["EXTENSIONGUARD_DB"] = self.previous_db_path
        self.temp_dir.cleanup()

    class _ListedRegistry:
        def __init__(self, names):
            self.names = names
            self.allow_external = None

        def lookup_many(self, targets, allow_external=True):
            self.targets = targets
            self.allow_external = allow_external
            return [[{
                "provider": name,
                "status": "listed",
                "category": "phishing",
                "detail": "Provider match.",
                "reference": "https://feed.example/",
                "last_checked": "2026-02-01T00:00:00+00:00",
                "data_sent": "Sanitized URL.",
                "cached": False,
            } for name in self.names]]

    def test_secure_domain_has_no_url_signals(self):
        result = analyze_website_url("example.com/products")

        self.assertEqual(result["url"], "https://example.com/products")
        self.assertEqual(result["hostname"], "example.com")
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["risk_level"], "Low")
        self.assertEqual(result["findings"], [])

    def test_sensitive_url_parts_are_not_in_display_address(self):
        result = analyze_website_url("https://person:secret@example.com/account?token=hidden#section")

        self.assertEqual(result["url"], "https://example.com/account")
        self.assertNotIn("secret", result["url"])
        self.assertNotIn("token", result["url"])

    def test_http_and_ip_address_are_reported(self):
        result = analyze_website_url("http://192.0.2.10/page")

        self.assertEqual(result["score"], 55)
        self.assertEqual(result["risk_level"], "Medium")
        self.assertEqual(
            {finding["title"] for finding in result["findings"]},
            {"Unencrypted connection", "IP address used as the host"},
        )

    def test_multiple_signals_can_raise_score_to_high(self):
        result = analyze_website_url("http://user:password@192.0.2.10:8080")

        self.assertEqual(result["score"], 100)
        self.assertEqual(result["risk_level"], "High")

    def test_shortener_and_punycode_are_flagged(self):
        short_url = analyze_website_url("https://bit.ly/some-link")
        international_domain = analyze_website_url("https://xn--e1afmkfd.example")

        self.assertEqual(short_url["findings"][0]["title"], "Known URL shortener")
        self.assertEqual(international_domain["findings"][0]["title"], "Internationalized domain encoding")

    @patch("website_analyzer._resolve_public_addresses", return_value=(["8.8.8.8"], False))
    def test_shortener_following_reaches_safe_destination_with_low_score(self, _resolve):
        with patch("website_analyzer._request_redirect_hop", side_effect=[
            (302, "https://example.com/products"),
            (200, None),
        ]) as request_hop, patch(
            "website_analyzer._check_tls",
            return_value={"status": "valid", "version": "TLSv1.3", "expires_at": "2030-01-01"},
        ), patch(
            "website_analyzer._lookup_registration",
            return_value={"status": "unavailable", "detail": "No RDAP data"},
        ):
            result = analyze_website("  bit.ly/short  ")

        self.assertEqual(result["redirect_chain"]["status"], "complete")
        self.assertEqual(result["redirect_chain"]["chain"][-1], "https://example.com/products")
        self.assertEqual(result["score"], 2)
        self.assertEqual(result["risk_level"], "Low")
        request_hop.assert_called()

    @patch("website_analyzer._resolve_public_addresses", return_value=(["8.8.8.8"], False))
    @patch("website_analyzer._check_tls", return_value={"status": "valid"})
    @patch("website_analyzer._lookup_registration", return_value={"status": "unavailable"})
    def test_shortener_to_brand_login_increases_final_risk(self, _registration, _tls, _resolve):
        with patch("website_analyzer._request_redirect_hop", side_effect=[
            (302, "https://paypal-secure.example/login"),
            (200, None),
        ]):
            result = analyze_website("https://bit.ly/short")

        self.assertEqual(result["redirect_chain"]["status"], "complete")
        self.assertEqual(result["risk_level"], "High")
        self.assertIn(
            "Final destination: High-risk brand and sign-in combination",
            [finding["title"] for finding in result["findings"]],
        )
        self.assertLessEqual(result["score"], 100)

    @patch("website_analyzer._resolve_public_addresses", return_value=(["8.8.8.8"], False))
    def test_redirect_loop_is_detected(self, _resolve):
        with patch("website_analyzer._request_redirect_hop", side_effect=[
            (302, "/next"),
            (302, "https://bit.ly/start"),
        ]):
            result = follow_redirects("https://bit.ly/start")
        self.assertEqual(result["status"], "loop")
        self.assertEqual(len(result["chain"]), 2)

    @patch("website_analyzer._resolve_public_addresses", return_value=(["8.8.8.8"], False))
    def test_redirect_hop_limit_is_enforced(self, _resolve):
        with patch("website_analyzer._request_redirect_hop", side_effect=[
            (302, "/one"),
            (302, "/two"),
            (302, "/three"),
        ]) as request_hop:
            result = follow_redirects("https://bit.ly/start", max_hops=2)
        self.assertEqual(result["status"], "too_many_hops")
        self.assertEqual(request_hop.call_count, 3)

    @patch("website_analyzer._resolve_public_addresses", side_effect=[
        (["8.8.8.8"], False),
        ([], True),
    ])
    def test_redirect_to_private_address_is_blocked(self, _resolve):
        with patch("website_analyzer._request_redirect_hop", return_value=(302, "http://127.0.0.1/admin")) as hop:
            result = follow_redirects("https://bit.ly/start")
        self.assertEqual(result["status"], "blocked_non_public")
        hop.assert_called_once()

    @patch("website_analyzer._resolve_public_addresses", return_value=([], False))
    def test_unreachable_shortener_is_reported(self, _resolve):
        with patch("website_analyzer._request_redirect_hop") as hop:
            result = follow_redirects("https://bit.ly/start")
        self.assertEqual(result["status"], "unreachable")
        hop.assert_not_called()

    @patch("website_analyzer._PinnedHTTPSConnection")
    def test_head_fallback_uses_range_and_reads_only_a_small_body(self, connection_factory):
        head_connection = Mock()
        head_response = Mock(status=405)
        head_response.getheader.return_value = None
        head_connection.getresponse.return_value = head_response
        get_connection = Mock()
        get_response = Mock(status=200)
        get_response.getheader.return_value = None
        get_connection.getresponse.return_value = get_response
        connection_factory.side_effect = [head_connection, get_connection]

        status, location = _request_redirect_hop(
            "https://bit.ly/short", "8.8.8.8", 4
        )

        self.assertEqual((status, location), (200, None))
        self.assertEqual(head_connection.request.call_args.args[0], "HEAD")
        method, _target = get_connection.request.call_args.args
        headers = get_connection.request.call_args.kwargs["headers"]
        self.assertEqual(method, "GET")
        self.assertEqual(headers["Range"], f"bytes=0-{REDIRECT_BODY_LIMIT - 1}")
        self.assertNotIn("Cookie", headers)
        get_response.read.assert_called_once_with(REDIRECT_BODY_LIMIT)

    def test_https_redirect_connection_is_pinned_and_verifies_hostname(self):
        connection = _PinnedHTTPSConnection("redirect.example", "8.8.8.8", 443, 4)
        context = Mock()
        wrapped_socket = Mock()
        raw_socket = Mock()
        context.wrap_socket.return_value = wrapped_socket
        connection._context = context

        with patch("website_analyzer.socket.create_connection", return_value=raw_socket) as connect:
            connection.connect()

        connect.assert_called_once_with(
            ("8.8.8.8", 443), timeout=4, source_address=None
        )
        context.wrap_socket.assert_called_once_with(
            raw_socket, server_hostname="redirect.example"
        )
        self.assertIs(connection.sock, wrapped_socket)
        connection.close()

    @patch("website_analyzer._lookup_registration", return_value={"status": "unavailable"})
    @patch("website_analyzer._check_tls", return_value={"status": "valid"})
    @patch("website_analyzer._resolve_public_addresses", return_value=(["8.8.8.8"], False))
    def test_non_shortener_does_not_trigger_redirect_requests(self, _resolve, _tls, _registration):
        with patch("website_analyzer._request_redirect_hop") as hop:
            analyze_website("https://example.com")
        hop.assert_not_called()

    def test_brand_impersonation_and_typosquatting_are_flagged(self):
        brand_in_host = analyze_website_url("https://paypal-secure.example/login")
        typo_domain = analyze_website_url("https://paypa1.example")
        official_brand_domain = analyze_website_url("https://login.paypal.com")

        self.assertIn(
            "Looks like PayPal",
            [finding["title"] for finding in brand_in_host["findings"]],
        )
        self.assertIn(
            "Looks like PayPal",
            [finding["title"] for finding in typo_domain["findings"]],
        )
        self.assertNotIn(
            "Looks like PayPal",
            [finding["title"] for finding in official_brand_domain["findings"]],
        )
        self.assertEqual(official_brand_domain["risk_level"], "Low")

    def test_brand_impersonation_with_login_language_is_high_risk(self):
        result = analyze_website_url("https://paypal-secure.example/login")
        titles = [finding["title"] for finding in result["findings"]]

        self.assertIn("High-risk brand and sign-in combination", titles)
        self.assertEqual(result["risk_level"], "High")
        self.assertGreaterEqual(result["score"], 61)

    def test_normal_official_login_subdomain_is_not_flagged(self):
        result = analyze_website_url("https://login.paypal.com/account")

        self.assertEqual(result["risk_level"], "Low")
        self.assertNotIn(
            "Credential-themed host name",
            [finding["title"] for finding in result["findings"]],
        )

    def test_login_language_and_external_redirect_are_reported(self):
        result = analyze_website_url(
            "https://example.com/account/verify?next=https%3A%2F%2Foutside.example%2Flogin"
        )
        titles = [finding["title"] for finding in result["findings"]]

        self.assertIn("Login or payment-themed URL", titles)
        self.assertIn("External redirect parameter", titles)

    def test_invalid_or_non_web_urls_are_rejected(self):
        for value in ("", "javascript:alert(1)", "https://example.com:invalid", "https://-bad.example"):
            with self.subTest(value=value):
                with self.assertRaises(WebsiteUrlError):
                    analyze_website_url(value)

    @patch("website_analyzer._lookup_registration")
    @patch("website_analyzer._check_tls")
    @patch("website_analyzer._resolve_public_addresses")
    def test_live_evidence_and_new_domain_affect_score(self, resolve, check_tls, registration):
        resolve.return_value = (["203.0.113.8"], False)
        check_tls.return_value = {
            "status": "valid",
            "version": "TLSv1.3",
            "expires_at": "2030-01-01T00:00:00+00:00",
        }
        registration.return_value = {
            "status": "available",
            "registered_at": "2026-11-01T00:00:00Z",
            "updated_at": None,
            "expires_at": None,
            "registered_days_ago": 10,
            "registrar": "Example Registrar",
            "statuses": [],
        }

        result = analyze_website("https://example.com")

        self.assertEqual(result["score"], 15)
        self.assertEqual(result["risk_level"], "Low")
        self.assertIn("Recently registered domain", [item["title"] for item in result["findings"]])
        self.assertEqual(result["live_checks"]["dns"]["status"], "resolved")

    @patch("website_analyzer._lookup_registration")
    @patch("website_analyzer._check_tls")
    @patch("website_analyzer._resolve_public_addresses")
    def test_non_public_dns_addresses_are_never_used_for_tls(self, resolve, check_tls, registration):
        resolve.return_value = ([], True)
        registration.return_value = {"status": "unavailable", "detail": "No data"}

        result = analyze_website("https://example.com")

        check_tls.assert_not_called()
        self.assertEqual(result["live_checks"]["dns"]["status"], "blocked")
        self.assertEqual(result["live_checks"]["tls"]["status"], "skipped")
        self.assertEqual(result["risk_level"], "Medium")
        self.assertIn(
            "Domain resolves to a non-public address",
            [finding["title"] for finding in result["findings"]],
        )

    @patch("website_analyzer._lookup_registration")
    @patch("website_analyzer._check_tls")
    @patch("website_analyzer._resolve_public_addresses")
    @patch("website_analyzer._read_json")
    def test_virustotal_reports_are_visible_and_affect_score(
        self, read_json, resolve, check_tls, registration
    ):
        resolve.return_value = (["8.8.8.8"], False)
        check_tls.return_value = {"status": "valid", "version": "TLSv1.3", "expires_at": "2030-01-01"}
        registration.return_value = {"status": "unavailable", "detail": "No RDAP data"}
        read_json.return_value = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 2,
                        "suspicious": 1,
                        "harmless": 8,
                        "undetected": 10,
                    },
                    "last_analysis_date": 1_800_000_000,
                }
            }
        }

        result = analyze_website("https://example.com", reputation_api_key="test-key")

        self.assertEqual(result["score"], 85)
        self.assertEqual(result["risk_level"], "High")
        self.assertEqual(result["live_checks"]["reputation"]["malicious"], 2)
        self.assertEqual(
            [finding["title"] for finding in result["findings"]],
            ["Malicious reputation reports", "Suspicious reputation reports"],
        )
        self.assertEqual(
            read_json.call_args.kwargs["headers"],
            {"x-apikey": "test-key"},
        )

    def test_threat_feed_hits_add_points_and_two_sources_are_corroborated(self):
        registry = self._ListedRegistry(["Google Safe Browsing"])
        single = analyze_website(
            "https://example.com/",
            threat_registry=registry,
            allow_external=False,
        )
        self.assertEqual(single["score"], 65)
        self.assertEqual(single["risk_level"], "High")
        self.assertEqual(registry.allow_external, False)
        self.assertIn("Listed by threat intelligence feed", [
            item["title"] for item in single["findings"]
        ])

        registry = self._ListedRegistry(["Google Safe Browsing", "URLhaus", "PhishTank"])
        corroborated = analyze_website(
            "https://example.com/",
            threat_registry=registry,
            allow_external=False,
        )
        self.assertEqual(corroborated["score"], 80)
        self.assertLessEqual(corroborated["score"], 100)
        self.assertIn("Corroborated by 3 sources", [
            item["title"] for item in corroborated["findings"]
        ])

    @patch("website_analyzer._lookup_registration")
    @patch("website_analyzer._check_tls")
    @patch("website_analyzer._resolve_public_addresses")
    def test_external_disable_skips_dns_tls_and_registration(self, resolve, tls, registration):
        registry = self._ListedRegistry([])
        result = analyze_website(
            "https://example.com/",
            threat_registry=registry,
            allow_external=False,
        )
        resolve.assert_not_called()
        tls.assert_not_called()
        registration.assert_not_called()
        self.assertEqual(result["live_checks"]["dns"]["status"], "skipped")
        self.assertEqual(result["live_checks"]["tls"]["status"], "skipped")

    def test_reputation_lookup_is_not_sent_without_api_key(self):
        with patch("website_analyzer._read_json") as read_json:
            result = _lookup_virustotal_domain("example.com", None)

        self.assertEqual(result["status"], "not_configured")
        read_json.assert_not_called()


if __name__ == "__main__":
    unittest.main()
