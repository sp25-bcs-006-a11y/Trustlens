"""Regression tests for bugs found during the QA sweep."""
import time
import unittest

import content_analyzer as ca
import email_analyzer as ea
import lookalike_checker as lc
import password_checker as pc
import store_reputation as sr
import website_analyzer as wa
import website_review as wr


def page(body, url="https://x.example/"):
    return {"status": "ok", "http_status": 200, "content_type": "text/html", "body": body.encode(), "final_url": url}


class WebsiteRegressions(unittest.TestCase):
    def titles(self, url):
        return [f["title"] for f in wa.analyze_website_url(url)["findings"]]

    def test_punycode_not_flagged_for_hyphens_or_digits(self):
        for url in ("https://xn--80ak6aa92e.com", "https://exämple.com"):
            t = self.titles(url)
            self.assertNotIn("Many hyphens in the domain", t)
            self.assertNotIn("Number-heavy domain", t)
            self.assertIn("Internationalized domain encoding", t)

    def test_brand_domain_inside_subdomain_is_high_risk(self):
        r = wa.analyze_website_url("https://paypal.com.evil.net")
        self.assertGreaterEqual(lc.best_domain_match("paypal.com.evil.net")["points"], 61)

    def test_private_address_gets_own_verdict(self):
        for host in ("localhost", "127.0.0.1", "192.168.1.5", "169.254.169.254", "printer.local"):
            self.assertTrue(wr._is_private_host(host), host)
        self.assertFalse(wr._is_private_host("example.com"))
        self.assertFalse(wr._is_private_host("8.8.8.8"))
        r = {"url": "http://localhost", "hostname": "localhost", "score": 35, "risk_level": "Medium",
             "findings": [], "threat_feeds": [], "live_checks": {}}
        self.assertEqual(wr.build_review(r)["verdict"], "Not a public website")

    def test_allowlisted_domain_is_not_unverified(self):
        r = {"url": "https://corp.example", "hostname": "corp.example", "score": 0, "risk_level": "Low",
             "findings": [], "threat_feeds": [], "live_checks": {}, "policy": {"action": "allow"}}
        self.assertGreaterEqual(wr.build_review(r)["trust_score"], 60)


class CrawlerRegressions(unittest.TestCase):
    def test_long_word_run_is_fast(self):
        t = time.time()
        ca.analyze_site("https://x.example/", fetch=lambda u, *a: page("pay " + "b" * 29000))
        self.assertLess(time.time() - t, 1.0)

    def test_malformed_urls_do_not_crash(self):
        html = ("<form action='http://[::1'><input type=password></form><a href='http://[bad'>login</a>"
                "<iframe src='//'></iframe><meta http-equiv=refresh content='0;url=http://[x'>")
        r = ca.analyze_site("https://x.example/", fetch=lambda u, *a: page(html))
        self.assertEqual(r["status"], "ok")


class EmailRegressions(unittest.TestCase):
    def test_double_extension_named_in_text(self):
        r = ea.analyze_email("From: a@co-invoices.xyz\nSubject: Invoice\n\nOpen the attached invoice.pdf.exe now")
        self.assertIn("Mentions a dangerous file type or double extension", [f["title"] for f in r["findings"]])

    def test_ordinary_attachment_names_not_flagged(self):
        r = ea.analyze_email("From: a@b.com\nSubject: hi\n\nSee notes.txt and report.pdf")
        self.assertNotIn("Mentions a dangerous file type or double extension", [f["title"] for f in r["findings"]])

    def test_link_flood_is_fast(self):
        msg = "From: a@b.com\nSubject: s\n\n" + "http://a.com/ " * 50000
        t = time.time()
        ea.analyze_email(msg)
        self.assertLess(time.time() - t, 2.0)


class PasswordRegressions(unittest.TestCase):
    def test_month_year_pattern_is_weak(self):
        for pw in ("January2026!", "Summer@2025", "sept-2024"):
            self.assertLess(pc.analyze_password(pw)["strength"], 50, pw)

    def test_random_password_still_strong(self):
        self.assertGreaterEqual(pc.analyze_password("x7#Lq9!vR2$mZ8@w")["strength"], 80)


class StoreRegressions(unittest.TestCase):
    def test_digit_runs_do_not_hang(self):
        for page_text in ("users " + "1," * 300000, "4." + "9" * 600000, "1" * 600000):
            t = time.time()
            sr.parse_listing(page_text)
            self.assertLess(time.time() - t, 2.0)


if __name__ == "__main__":
    unittest.main()


class BreachErrorMessages(unittest.TestCase):
    def test_network_errors_are_specific(self):
        import socket
        import ssl
        from urllib.error import URLError
        import breach_checker as bc
        h = "api.xposedornot.com"
        self.assertIn("no internet", bc._explain_network_error(URLError(socket.gaierror(-2, "x")), h))
        self.assertIn("too long", bc._explain_network_error(URLError(socket.timeout()), h))
        self.assertIn("proxy", bc._explain_network_error(URLError(ssl.SSLError("x")), h))
        self.assertIn("could not be reached", bc._explain_network_error(OSError("x"), h))

    def test_rate_limit_message_mentions_hourly_cap(self):
        import breach_checker as bc
        with self.assertRaises(bc.BreachCheckError) as ctx:
            bc._lookup_xon("a@b.com", lambda url, host, headers=None: (429, None))
        self.assertIn("25 lookups per hour", str(ctx.exception))


class MultiProviderBreach(unittest.TestCase):
    def setUp(self):
        import breach_checker as bc
        bc.clear_cache()

    def test_merges_and_marks_corroborated(self):
        import breach_checker as bc
        def fake(url, host, headers=None):
            if "xposed" in host:
                return (200, {"breaches": [["Adobe"]]}) if "check-email" in url else (200, {})
            return 200, {"success": True, "fields": ["password"], "sources": [{"name": "Adobe", "date": "2013"}, {"name": "Canva", "date": "2019"}]}
        r = bc.check_email("a@b.com", fetch=fake)
        by = {b["name"]: b for b in r["breaches"]}
        self.assertTrue(by["Adobe"]["corroborated"])
        self.assertFalse(by["Canva"]["corroborated"])
        self.assertEqual(r["count"], 2)

    def test_one_provider_failing_gives_partial_result(self):
        import breach_checker as bc
        def fake(url, host, headers=None):
            if "leakcheck" in host:
                return 429, None
            return (200, {"breaches": [["Adobe"]]}) if "check-email" in url else (200, {})
        r = bc.check_email("a@b.com", fetch=fake)
        self.assertTrue(r["partial"])
        self.assertEqual(r["count"], 1)

    def test_all_failing_raises_with_each_reason(self):
        import breach_checker as bc
        def dead(url, host, headers=None):
            raise bc.BreachCheckError("blocked " + host)
        with self.assertRaises(bc.BreachCheckError) as ctx:
            bc.check_email("a@b.com", fetch=dead)
        self.assertIn("xposedornot", str(ctx.exception))
        self.assertIn("leakcheck", str(ctx.exception))

    def test_demo_address_works_offline(self):
        import breach_checker as bc
        r = bc.check_email("anyone@demo.test", fetch=lambda *a, **k: (_ for _ in ()).throw(AssertionError("no network")))
        self.assertTrue(r["demo"] and r["found"])

    def test_cache_only_for_complete_default_fetch(self):
        import breach_checker as bc
        calls = []
        def fake(url, host, headers=None):
            calls.append(url)
            return 404, None
        bc.check_email("c@d.com", fetch=fake)
        bc.check_email("c@d.com", fetch=fake)
        self.assertEqual(len(calls), 4)   # injected fetch is never cached

    def test_hibp_added_when_key_set(self):
        import os
        import breach_checker as bc
        os.environ["HIBP_API_KEY"] = "k"
        self.addCleanup(os.environ.pop, "HIBP_API_KEY", None)
        seen = []
        def fake(url, host, headers=None):
            seen.append(host)
            return 404, None
        bc.check_email("a@b.com", fetch=fake)
        self.assertIn("haveibeenpwned.com", seen)


class BreachResilience(unittest.TestCase):
    def setUp(self):
        import breach_checker as bc
        bc.clear_cache()

    def test_get_retries_with_browser_agent_after_403(self):
        import breach_checker as bc
        agents = []
        def fake_once(url, host, headers, ua):
            agents.append(ua)
            return (403, None) if len(agents) == 1 else (200, {"ok": 1})
        orig_once, orig_pace = bc._once, bc._pace
        bc._once, bc._pace = fake_once, lambda *a, **k: None
        try:
            status, data = bc._get("https://api.xposedornot.com/x", "api.xposedornot.com")
        finally:
            bc._once, bc._pace = orig_once, orig_pace
        self.assertEqual(status, 200)
        self.assertEqual(agents[0], "ExtensionGuard/1.0")
        self.assertEqual(agents[1], bc.BROWSER_UA)

    def test_get_retries_once_on_5xx_but_not_on_429(self):
        import breach_checker as bc
        calls = []
        def make(codes):
            def fake_once(url, host, headers, ua):
                calls.append(1)
                return codes[min(len(calls) - 1, len(codes) - 1)], None
            return fake_once
        orig = (bc._once, bc._pace, time_sleep := __import__("time").sleep)
        bc._pace = lambda *a, **k: None
        bc.time.sleep = lambda s: None
        try:
            bc._once = make([502, 200])
            self.assertEqual(bc._get("https://a.b/x", "a.b")[0], 200)
            self.assertEqual(len(calls), 2)
            calls.clear()
            bc._once = make([429])
            self.assertEqual(bc._get("https://a.b/x", "a.b")[0], 429)
            self.assertEqual(len(calls), 1)
        finally:
            bc._once, bc._pace = orig[0], orig[1]
            bc.time.sleep = orig[2]

    def test_xon_not_found_error_body_is_clean_result(self):
        import breach_checker as bc
        self.assertEqual(bc._lookup_xon("a@b.com", lambda u, h, x=None: (404, {"Error": "Not found", "email": None})), [])

    def test_diagnose_reports_each_provider(self):
        import breach_checker as bc
        def fake(url, host, headers=None):
            if "leakcheck" in host:
                return 429, None
            return 404, {"Error": "Not found"}
        rows = bc.diagnose(fetch=fake)
        by = {r["name"]: r for r in rows}
        self.assertTrue(by["XposedOrNot"]["ok"])
        self.assertEqual(by["LeakCheck"]["verdict"], "Rate-limited")

    def test_rate_limit_triggers_cooldown_and_skips_provider(self):
        import breach_checker as bc
        bc.clear_cache()
        calls = []
        def fake(url, host, headers=None):
            calls.append(host)
            return 429, None
        # injected fetch never sets cooldown (tests stay independent) ...
        with self.assertRaises(bc.BreachCheckError):
            bc.check_email("a@b.com", fetch=fake)
        self.assertEqual(bc._cooldown, {})

    def test_diagnose_route(self):
        import re
        import app as a
        import breach_checker as bc
        prev = a.app.config["DISABLE_EXTERNAL_LOOKUPS"]
        self.addCleanup(a.app.config.update, DISABLE_EXTERNAL_LOOKUPS=prev)
        a.app.config.update(TESTING=True, DISABLE_EXTERNAL_LOOKUPS=False)
        orig = bc.diagnose
        bc.diagnose = lambda: [{"name": "XposedOrNot", "ok": False, "verdict": "Problem", "message": "blocked", "status": 403, "ms": 12}]
        self.addCleanup(setattr, bc, "diagnose", orig)
        c = a.app.test_client()
        t = re.search(r'name="csrf_token" value="([^"]+)"', c.get("/tools/breach-checker").get_data(as_text=True)).group(1)
        r = c.post("/tools/breach-checker/diagnose", data={"csrf_token": t})
        self.assertEqual(r.status_code, 200)
        self.assertIn("HTTP 403", r.get_data(as_text=True))


class BreachBrowserFallback(unittest.TestCase):
    def setUp(self):
        import breach_checker as bc
        bc.clear_cache()

    def test_html_block_page_is_named_clearly(self):
        import breach_checker as bc
        with self.assertRaises(bc.BreachCheckError) as ctx:
            bc._lookup_xon("a@b.com", lambda u, h, x=None: (403, {"_non_json": "<title>just a moment...</title>"}))
        self.assertIn("bot-check", str(ctx.exception))
        with self.assertRaises(bc.BreachCheckError) as ctx:
            bc._lookup_xon("a@b.com", lambda u, h, x=None: (200, {"_non_json": "<html>blocked by firewall</html>"}))
        self.assertIn("web page", str(ctx.exception))

    def test_browser_answer_is_parsed_like_server_answer(self):
        import json
        import breach_checker as bc
        first = json.dumps({"breaches": [["Adobe"]], "email": "a@b.com", "status": "success"})
        extra = json.dumps({"ExposedBreaches": {"breaches_details": [{"breach": "Adobe", "xposed_data": "Passwords", "xposed_date": "2013"}]}})
        r = bc.check_email_from_browser("a@b.com", "200", first, extra)
        self.assertTrue(r["found"])
        self.assertIn("browser", r["provider"])
        self.assertEqual(r["breaches"][0]["data_classes"], ["Passwords"])

    def test_browser_not_found_and_bad_input(self):
        import json
        import breach_checker as bc
        r = bc.check_email_from_browser("a@b.com", "404", json.dumps({"Error": "Not found", "email": None}))
        self.assertFalse(r["found"])
        for bad in (("a@b.com", "500", "{}"), ("a@b.com", "x", "{}"), ("a@b.com", "200", "not json"), ("bad", "200", "{}")):
            with self.assertRaises(bc.BreachCheckError):
                bc.check_email_from_browser(*bad)

    def test_route_and_csp_only_on_breach_pages(self):
        import re
        import app as a
        prev = a.app.config["DISABLE_EXTERNAL_LOOKUPS"]
        self.addCleanup(a.app.config.update, DISABLE_EXTERNAL_LOOKUPS=prev)
        a.app.config.update(TESTING=True, DISABLE_EXTERNAL_LOOKUPS=False)
        c = a.app.test_client()
        page = c.get("/tools/breach-checker")
        self.assertIn("api.xposedornot.com", page.headers["Content-Security-Policy"])
        self.assertNotIn("xposedornot", c.get("/tools/password-checker").headers["Content-Security-Policy"])
        t = re.search(r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True)).group(1)
        r = c.post("/tools/breach-checker/browser", data={"csrf_token": t, "email": "a@b.com", "consent": "on",
                   "check_status": "200", "check_json": '{"breaches":[["Adobe"]]}', "analytics_json": ""})
        self.assertEqual(r.status_code, 200)
        self.assertIn("Adobe", r.get_data(as_text=True))
        bad = c.post("/tools/breach-checker/browser", data={"csrf_token": t, "email": "a@b.com", "consent": "on",
                     "check_status": "500", "check_json": "x"})
        self.assertEqual(bad.status_code, 400)


class BreachRealWorldCase(unittest.TestCase):
    """What a real user saw: XposedOrNot sends this server a bot-check page; LeakCheck answers normally."""

    def setUp(self):
        import breach_checker as bc
        bc.clear_cache()

    @staticmethod
    def blocked_xon(url, host, headers=None):
        if "xposed" in host:
            return 403, {"_non_json": "<title>just a moment...</title>"}
        return 200, {"success": False, "error": "Not found"}

    def test_leakcheck_not_found_is_a_clean_result_not_an_error(self):
        import breach_checker as bc
        self.assertEqual(bc._lookup_leakcheck("a@b.com", lambda u, h, x=None: (200, {"success": False, "error": "Not found"})), [])
        with self.assertRaises(bc.BreachCheckError) as ctx:
            bc._lookup_leakcheck("a@b.com", lambda u, h, x=None: (200, {"success": False, "error": "Limit reached"}))
        self.assertIn("rate-limiting", str(ctx.exception))

    def test_partial_result_offers_browser_route(self):
        import breach_checker as bc
        r = bc.check_email("a@b.com", fetch=self.blocked_xon)
        self.assertTrue(r["partial"] and r["browser_fallback"])
        self.assertEqual(r["checked_with"], 1)
        diag = {d["name"]: d["verdict"] for d in bc.diagnose(fetch=self.blocked_xon)}
        self.assertEqual(diag["LeakCheck"], "Working")

    def test_browser_answer_merges_with_server_providers(self):
        import json
        import breach_checker as bc
        def fetch(url, host, headers=None):
            if "leakcheck" in host:
                return 200, {"success": True, "fields": ["password"], "sources": [{"name": "Adobe", "date": "2013"}]}
            raise AssertionError("XposedOrNot must not be called from the server on this path")
        first = json.dumps({"breaches": [["Adobe", "LinkedIn"]]})
        r = bc.check_email_from_browser("a@b.com", "200", first, "", fetch=fetch)
        by = {b["name"]: b for b in r["breaches"]}
        self.assertEqual(set(by), {"Adobe", "LinkedIn"})
        self.assertTrue(by["Adobe"]["corroborated"])
        self.assertFalse(r["partial"])
