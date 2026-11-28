"""Range band, consequences, access/risk plot, loading steps."""
import io
import os
import re
import tempfile
import unittest

import analyzer
import app as a
import consequences
import database
import risk_assessment as ra
import website_review as wr

BASE = {"manifest_version": 3, "version": "1"}


def assess(name, perms, hosts=None, desc="", purpose="auto", **kw):
    m = {**BASE, "name": name, "description": desc, "permissions": perms}
    if hosts:
        m["host_permissions"] = hosts
    return ra.assess(analyzer.analyze_manifest(m, purpose_profile=purpose), **kw)


class ConsequenceTests(unittest.TestCase):
    def test_broad_cookie_access_gets_session_warning(self):
        r = assess("T", ["cookies", "tabs"], ["<all_urls>"])
        c = r["assessment"]["consequences"]
        texts = [i["text"] for i in c["items"]]
        self.assertIn("read and change every website you open, including what you type into the pages", texts)
        self.assertIn("logged-in sessions", c["combined"])
        self.assertEqual(c["items"][0]["permission"], "<all_urls>")  # biggest exposure first

    def test_specific_host_is_named_not_generalised(self):
        r = assess("T", ["storage"], ["https://*.example.com/*"])
        items = (r["assessment"]["consequences"] or {}).get("items", [])
        self.assertTrue(any("example.com" in i["text"] and "every website" not in i["text"] for i in items))

    def test_harmless_permissions_have_no_sentences(self):
        self.assertIsNone(assess("Notes", ["storage", "alarms"])["assessment"]["consequences"])

    def test_each_sentence_is_distinct_and_capped(self):
        perms = list(consequences.SENTENCES)[:12]
        r = assess("T", perms, ["<all_urls>"])
        c = r["assessment"]["consequences"]
        self.assertLessEqual(len(c["items"]), 6)
        self.assertGreater(c["more"], 0)
        self.assertEqual(len({i["text"] for i in c["items"]}), len(c["items"]))

    def test_never_claims_the_extension_does_it(self):
        c = assess("T", ["history"])["assessment"]["consequences"]
        self.assertIn("would let it", c["intro"])
        self.assertIn("not what the extension does", c["note"])


class RangeTests(unittest.TestCase):
    def test_nothing_known_gives_a_wide_band_around_the_score(self):
        A = assess("T", ["tabs", "cookies"], ["<all_urls>"])["assessment"]
        self.assertTrue(A["range"]["wide"])
        self.assertLess(A["range"]["low"], A["risk"]["score"])
        self.assertGreater(A["range"]["high"], A["risk"]["score"])
        self.assertTrue(A["range"]["reasons"])

    def test_known_purpose_narrows_the_downward_side(self):
        auto = assess("T", ["tabs"], ["<all_urls>"])["assessment"]["range"]
        declared = assess("T", ["tabs"], ["<all_urls>"], purpose="ad_blocker")["assessment"]["range"]
        self.assertLess(len(declared["reasons"]), len(auto["reasons"]))
        self.assertTrue(any("purpose" in r.lower() for r in auto["reasons"]))
        self.assertFalse(any("purpose" in r.lower() for r in declared["reasons"]))

    def test_range_is_within_bounds_and_orders_correctly(self):
        for perms, hosts in ((["storage"], None), (["tabs", "history", "cookies", "webRequest"], ["<all_urls>"])):
            A = assess("T", perms, hosts)["assessment"]
            self.assertTrue(0 <= A["range"]["low"] <= A["risk"]["score"] <= A["range"]["high"] <= 100)

    def test_hard_evidence_keeps_the_low_end_up(self):
        scan = {"findings": [{"id": "known_exfil", "title": "x", "points": 40, "severity": "High"}],
                "patterns": {"known_exfil"}, "files": 1, "bytes": 1}
        r = assess("T", ["tabs"], ["<all_urls>"], package_scan=scan)
        A = r["assessment"]
        if A["risk"]["score"] >= 75:
            self.assertGreaterEqual(A["range"]["low"], 75)

    def test_unknown_state_only_when_nothing_is_known_and_score_is_low(self):
        self.assertTrue(assess("Tiny", ["storage"])["assessment"]["unknown_state"])
        self.assertFalse(assess("T", ["tabs", "cookies"], ["<all_urls>"])["assessment"]["unknown_state"])

    def test_website_range_grows_with_missing_checks_and_respects_feed_hits(self):
        none = wr._range(20, 0, 20, False)
        many = wr._range(20, 4, 20, False)
        self.assertFalse(none["wide"])
        self.assertTrue(many["wide"])
        self.assertGreater(many["high"], none["high"])
        self.assertGreaterEqual(wr._range(90, 3, 90, True)["low"], 61)


class PageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        path = os.path.join(self.tmp.name, "t.db")
        database.init_db(path)
        a.app.config.update(EXTENSIONGUARD_DB=path, TESTING=True)
        self.c = a.app.test_client()

    def token(self):
        return re.search(r'name="csrf_token" value="([^"]+)"',
                         self.c.get("/tools/extension-analyzer").get_data(as_text=True)).group(1)

    def result_html(self):
        manifest = b'{"manifest_version":3,"name":"Demo","version":"1","permissions":["tabs","cookies"],"host_permissions":["<all_urls>"]}'
        r = self.c.post("/tools/extension-analyzer", data={
            "csrf_token": self.token(), "mode": "upload", "purpose_profile": "auto",
            "manifest": (io.BytesIO(manifest), "manifest.json")}, content_type="multipart/form-data")
        self.assertEqual(r.status_code, 200)
        return r.get_data(as_text=True)

    def test_extension_result_shows_plot_range_consequences_and_ledger_total(self):
        html = self.result_html()
        self.assertIn('class="plot-svg"', html)
        self.assertIn("What it could do if misused", html)
        self.assertIn("scale-range", html)
        self.assertIn("Plausible range", html)
        self.assertIn("Risk after caps and minimums", html)
        self.assertIn("not what the extension does", html)

    def test_plot_stays_inside_its_frame(self):
        html = self.result_html()
        for cx, cy in re.findall(r'class="plot-dot[^"]*" cx="([\d.]+)" cy="([\d.]+)"', html):
            self.assertTrue(40 <= float(cx) <= 268 and 12 <= float(cy) <= 244)

    def test_loading_steps_are_declared_on_the_slow_forms(self):
        for url in ("/tools/website-checker", "/check", "/tools/store-reputation", "/tools/lookalike-checker",
                    "/tools/extension-analyzer", "/tools/breach-checker", "/tools/email-analyzer"):
            html = self.c.get(url).get_data(as_text=True)
            self.assertRegex(html, r'data-steps="[^"|]+\|[^"]+"', url)

    def test_css_has_every_position_and_width_class(self):
        css = open(os.path.join(os.path.dirname(a.__file__), "static", "css", "style.css"), encoding="utf-8").read()
        for n in range(0, 101):
            self.assertIn(f".pos-{n} {{", css)
        for n in range(1, 101):
            self.assertIn(f".span-{n} {{", css)

    def test_security_policy_still_blocks_inline_styles(self):
        r = self.c.get("/tools/website-checker")
        self.assertNotIn("unsafe-inline", r.headers["Content-Security-Policy"])
        self.assertNotIn(' style="', self.result_html())


if __name__ == "__main__":
    unittest.main()
