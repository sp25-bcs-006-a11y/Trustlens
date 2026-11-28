"""Read a website's pages (no scripts run) and look for scam and phishing signs.

The crawler fetches the page you asked about plus up to three same-site pages that
usually matter (login, contact, checkout), through the same SSRF-safe fetcher the
look-alike checker uses: public addresses only, re-validated on every redirect,
size-capped, no cookies. It reads HTML text; it never executes JavaScript.
Findings are indicators for a human, not proof.
"""

import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

import lookalike_checker as lc

MAX_PAGES = 4
GENERIC_WORDS = {"bank", "mail", "login", "account", "secure", "online", "pay", "payment", "cloud", "support", "service", "services", "store", "shop", "wallet", "card", "cards", "money", "news", "web", "mobile", "global", "group", "express"}
MAX_CONTENT_POINTS = 60
TEXT_CAP = 30000
SCRIPT_CAP = 40000
RISKY_TLDS = {"top", "xyz", "tk", "ml", "ga", "cf", "gq", "click", "link", "zip", "country", "icu", "cyou", "buzz", "stream"}
FOLLOW_WORDS = ("login", "log-in", "signin", "sign-in", "account", "checkout", "cart", "contact", "support", "verify")
POLICY_WORDS = {"privacy": ("privacy",), "terms": ("terms", "conditions"), "contact": ("contact", "support"),
                "about": ("about",), "refund": ("refund", "return policy", "returns")}
DOWNLOAD_EXT = (".exe", ".msi", ".scr", ".apk", ".bat", ".cmd", ".jar", ".dmg", ".iso", ".ps1", ".vbs", ".lnk", ".hta")


class _Parser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title, self._in_title = "", False
        self._skip = 0
        self.text, self.scripts = [], []
        self._script_buf = None
        self.forms, self._form = [], None
        self.links, self._link = [], None
        self.iframes = []
        self.script_srcs = []
        self.meta_refresh = None
        self.right_click_blocked = False
        self.download_links = []
        self.resources = []

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        style = a.get("style", "").replace(" ", "").lower()
        if "oncontextmenu" in a and "false" in a["oncontextmenu"].lower():
            self.right_click_blocked = True
        if tag == "title":
            self._in_title = True
        elif tag == "script":
            self._skip += 1
            self._script_buf = []
            if a.get("src"):
                self.script_srcs.append(a["src"])
        elif tag == "style":
            self._skip += 1
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            self.meta_refresh = a.get("content", "")
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": a.get("method", "get").lower(),
                          "password": False, "card": False, "otp": False, "ssn": False}
            self.forms.append(self._form)
        elif tag == "input" and self._form is not None:
            blob = " ".join([a.get("type", ""), a.get("name", ""), a.get("id", ""), a.get("placeholder", ""),
                             a.get("autocomplete", "")]).lower()
            if a.get("type", "").lower() == "password":
                self._form["password"] = True
            if re.search(r"card|cvv|cvc|cc-number|cc-csc|expir", blob):
                self._form["card"] = True
            if re.search(r"\botp\b|one-time|verification code|sms code|2fa", blob):
                self._form["otp"] = True
            if re.search(r"ssn|social.?security|passport|cnic|national.?id", blob):
                self._form["ssn"] = True
        elif tag == "a" and a.get("href"):
            self._link = {"href": a["href"], "text": ""}
            self.links.append(self._link)
            if "download" in a or a["href"].lower().split("?")[0].endswith(DOWNLOAD_EXT):
                self.download_links.append(a["href"])
        elif tag in {"img", "source"} and a.get("src"):
            self.resources.append(a["src"])
        elif tag == "link" and a.get("href") and "stylesheet" in a.get("rel", "").lower():
            self.resources.append(a["href"])
        elif tag == "iframe":
            if a.get("src"):
                self.resources.append(a["src"])
            hidden = (a.get("width") in {"0", "1"} or a.get("height") in {"0", "1"}
                      or "display:none" in style or "visibility:hidden" in style
                      or re.search(r"(?:width|height):[01]px", style) is not None)
            self.iframes.append({"src": a.get("src", ""), "hidden": hidden})

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        elif tag == "script" and self._skip:
            self._skip -= 1
            if self._script_buf is not None:
                self.scripts.append("".join(self._script_buf))
            self._script_buf = None
        elif tag == "style" and self._skip:
            self._skip -= 1
        elif tag == "form":
            self._form = None
        elif tag == "a":
            self._link = None

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        elif self._script_buf is not None:
            if sum(len(s) for s in self._script_buf) < SCRIPT_CAP:
                self._script_buf.append(data)
        elif not self._skip:
            self.text.append(data)
            if self._link is not None:
                self._link["text"] += data


TEXT_RULES = (
    ("tech_support", "Tech-support scam wording", 35,
     r"your (?:computer|pc|device|browser) (?:is|has been|may be) (?:infected|compromised|blocked|locked)|virus (?:detected|found|alert)|call (?:us |now |microsoft |apple )?(?:toll[- ]free|immediately|now)|do not (?:close|restart|shut ?down)",
     "The page says your device is infected and urges you to call or not close it. Real security warnings never appear as a web page."),
    ("prize", "Prize or reward bait", 30,
     r"you(?:'ve| have) (?:been selected|won)|congratulations[^.]{0,60}(?:winner|won|selected)|claim your (?:prize|reward|gift)|lucky (?:visitor|winner)",
     "Unexpected prizes are a standard way to collect personal or card details."),
    ("crypto_wallet", "Asks for wallet or recovery phrase", 45,
     r"(?:enter|validate|verify|connect|import|restore)[^.]{0,40}(?:seed phrase|recovery phrase|secret phrase|private key|wallet)",
     "No honest site needs your seed phrase or private key. Giving it away hands over the wallet."),
    ("investment", "Guaranteed-profit or doubling claims", 35,
     r"guaranteed (?:profit|returns?|income)|double your (?:bitcoin|crypto|money|investment)|risk[- ]free (?:profit|investment|returns?)|100% (?:profit|return|win)|earn \$?\d[\d,]* (?:per|a) (?:day|hour)",
     "Guaranteed or doubled returns are the hallmark of investment fraud."),
    ("account_threat", "Account-suspension or verification pressure", 25,
     r"your account (?:has been|is|will be) (?:suspended|locked|limited|restricted|closed)|verify your (?:identity|account|payment|details)|confirm your (?:identity|account|password)|unusual (?:activity|sign[- ]?in)",
     "Threats about your account are the most common phishing lure."),
    ("odd_payment", "Unusual payment methods", 30,
     r"(?:pay|payment)[^.]{0,40}(?:only )?(?:by|via|with|in) (?:gift ?cards?|crypto(?:currency)?|bitcoin|western union|moneygram|bank transfer only|wire transfer only)",
     "Shops that insist on gift cards, crypto or wire transfers are usually scams: those payments cannot be recovered."),
    ("fake_update", "Fake update or download prompt", 25,
     r"your (?:browser|flash|chrome|java|video player) (?:is |needs to be |must be )?(?:out of date|outdated|update)|update (?:required|your browser)|install (?:the )?(?:codec|player|extension) to (?:continue|view)",
     "Fake update prompts deliver malware. Update software only from its own settings or official site."),
    ("pressure", "High-pressure sales wording", 10,
     r"only \d+ (?:items? |pieces? )?left|offer ends (?:in|today|soon)|hurry[,!]|limited time offer|\d{1,2}:\d{2}:\d{2} (?:left|remaining)|sale ends",
     "Countdowns and scarcity claims push you to act before thinking."),
    ("deep_discount", "Extreme discounts", 12,
     r"\b(?:[7-9]\d|100)% off\b|closing[- ]down sale|clearance[^.]{0,20}(?:80|90)%",
     "Heavy discounts on branded goods are a common fake-shop signal."),
)


BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"


def cloaking_finding(scanner_html, browser_html):
    """Phishing kits often show a harmless page to scanners and the real page to browsers. Compare the two views."""
    def view(html):
        parser = _Parser()
        try:
            parser.feed(html)
        except Exception:
            return None
        text = " ".join(parser.text)[:5000]
        return {"tokens": lc._tokens(text), "password": any(f["password"] for f in parser.forms)}
    a, b = view(scanner_html), view(browser_html)
    if not a or not b:
        return None
    if b["password"] and not a["password"]:
        why = "A password form appears only for a normal browser."
    elif len(a["tokens"]) >= 40 and len(b["tokens"]) >= 40 and lc.jaccard(a["tokens"], b["tokens"]) < 0.25:
        why = "The wording is almost entirely different."
    else:
        return None
    return {"id": "cloaking", "title": "Shows a different page to a scanner than to a browser", "points": 15,
            "description": why + " Phishing kits do this to hide from security tools. Some sites also serve bots a simplified page, so this counts only alongside other signals.",
            "severity": "Medium", "page": None}


def _host(url):
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _join(base, ref):
    try:
        return urljoin(base, ref)
    except ValueError:
        return ""


def _same_site(a, b):
    return lc.split_host(_host(a))[0] == lc.split_host(_host(b))[0]


def _add(findings, rule_id, title, points, text, where=None):
    if any(f["id"] == rule_id for f in findings):
        return
    findings.append({"id": rule_id, "title": title, "points": points, "description": text,
                     "severity": "High" if points >= 25 else "Medium" if points >= 10 else "Low",
                     "page": where})


def _analyze_page(url, parser, text, findings, positives, brand_sites):
    page_host = _host(url)
    page_https = urlsplit(url).scheme == "https"
    lower = text.lower()
    shop = bool(re.search(r"add to cart|buy now|checkout|shopping cart", lower))
    for form in parser.forms:
        action_host = _host(_join(url, form["action"] or url)) or page_host
        cross = action_host != page_host and not _same_site(url, _join(url, form["action"] or url))
        if form["password"]:
            if not page_https:
                _add(findings, "pw_http", "Password form on an unencrypted page", 30,
                     "A password box on a page without HTTPS can be read by anyone on the network.", url)
            if cross:
                _add(findings, "pw_cross", "Login form sends data to another site", 40,
                     f"The form on this page submits to {action_host}, not to {page_host}. Phishing kits do this to collect credentials.", url)
        if form["card"] or form["otp"] or form["ssn"]:
            _add(findings, "sensitive_fields", "Asks for card, one-time code or ID details", 15,
                 "The page asks for payment, one-time code or ID document details. Only enter these on a site you trust.", url)
            if cross:
                _add(findings, "card_cross", "Payment details sent to another site", 30,
                     f"A form asking for card or ID details submits to {action_host}.", url)
    title_text = (parser.title + " " + lower[:3000]).lower()
    has_login = any(f["password"] for f in parser.forms)
    for site in brand_sites:
        official = any(page_host == d or page_host.endswith("." + d) for d in site["domains"])
        if official:
            continue
        names = {site["name"].lower(), *[k.lower() for k in site.get("keywords", []) if len(k) >= 4]} - GENERIC_WORDS
        if has_login and any(re.search(rf"\b{re.escape(n)}\b", title_text) for n in names):
            _add(findings, "brand_login", f"Claims to be {site['name']} and asks for a password", 40,
                 f"The page mentions {site['name']} and has a login form, but is hosted on {page_host}, not on {site['domains'][0]}.", url)
            break
    for rule_id, title, points, pattern, text_ in TEXT_RULES:
        if re.search(pattern, lower):
            _add(findings, rule_id, title, points, text_, url)

    scripts = " ".join(parser.scripts)[:SCRIPT_CAP]
    if re.search(r"eval\s*\(\s*(?:atob|unescape|String\.fromCharCode)|document\.write\s*\(\s*unescape|\\x[0-9a-f]{2}(?:\\x[0-9a-f]{2}){20,}", scripts, re.I) \
            or len(re.findall(r"\b_0x[0-9a-f]{3,6}\b", scripts)) >= 20:
        _add(findings, "obfuscated_js", "Hidden or obfuscated script", 22,
             "Inline script is deliberately scrambled. Honest sites rarely hide what their code does.", url)
    if len(re.findall(r"\balert\s*\(", scripts)) >= 3 or re.search(r"onbeforeunload", scripts):
        _add(findings, "popup_abuse", "Popup or leave-page abuse", 10,
             "Repeated alert popups or leave-page traps are used to scare or trap visitors.", url)
    if parser.right_click_blocked or re.search(r"contextmenu[^;]{0,60}preventDefault|oncontextmenu\s*=\s*[\"']return false", scripts):
        _add(findings, "right_click", "Right-click is blocked", 8,
             "Blocking right-click is used to stop visitors inspecting or copying the page.", url)
    if any(i["hidden"] for i in parser.iframes):
        _add(findings, "hidden_iframe", "Hidden frame on the page", 20,
             "An invisible frame can load another site in the background (tracking, clickjacking or malware).", url)
    if parser.meta_refresh:
        m = re.search(r"url\s*=\s*['\"]?([^'\"]+)", parser.meta_refresh, re.I)
        if m and _host(_join(url, m.group(1))) not in {"", page_host}:
            _add(findings, "meta_redirect", "Instant redirect to another site", 15,
                 "The page forwards you to a different site immediately.", url)
    if parser.download_links:
        _add(findings, "download", "Links to downloadable programs", 25,
             "The page offers a program or installer file. Only install software from its official publisher.", url)
    if page_https:
        mixed = [r for r in parser.script_srcs + parser.resources if r.lower().startswith("http://")]
        if mixed:
            _add(findings, "mixed_content", "Loads insecure (HTTP) content on an HTTPS page", 8,
                 "Parts of the page load over plain HTTP, which weakens the padlock and can be tampered with.", url)
    if re.search(r"(?:window|document|top)\.location(?:\.href)?\s*=\s*[\"']https?://|location\.replace\s*\(\s*[\"']https?://", scripts):
        _add(findings, "js_redirect", "Script redirects to another address", 12,
             "A script sends visitors to a different site automatically; phishing kits use this after filtering visitors.", url)
    free_mail = [] if "@" not in lower else re.findall(r"[\w.+-]{1,64}@(?:gmail|yahoo|hotmail|outlook|proton(?:mail)?|aol|mail)\.[a-z.]{2,}", lower)
    if free_mail and (shop or any(f["password"] for f in parser.forms) or "refund" in lower):
        _add(findings, "free_mail_contact", "Business contact uses a free email address", 8,
             "The only contact shown is a free webmail address. Established businesses normally use their own domain.", url)
    if len(text) < 400 and any(f["password"] or f["card"] for f in parser.forms):
        _add(findings, "thin_form_page", "Almost empty page built around a form", 12,
             "There is very little content besides the sign-in or payment form, which is typical of throwaway phishing pages.", url)
    page_text_len = len(text)
    risky = sorted({_host(_join(url, s)) for s in parser.script_srcs
                    if _host(_join(url, s)).rsplit(".", 1)[-1] in RISKY_TLDS})
    if risky:
        _add(findings, "risky_scripts", "Loads scripts from abuse-prone domains", 12,
             "Scripts come from " + ", ".join(risky[:3]) + ".", url)

    for key, words in POLICY_WORDS.items():
        if any(any(w in (l["text"] + " " + l["href"]).lower() for w in words) for l in parser.links):
            positives.add(key)
    if page_https:
        positives.add("https")
    if "@" in lower and re.search(r"[\w.+-]{1,64}@" + re.escape(lc.split_host(page_host)[0]), lower):
        positives.add("domain_email")
    return shop


def _pick_followups(base_url, parser):
    seen, picks = {urlsplit(base_url)._replace(fragment="").geturl()}, []
    for link in parser.links:
        target = _join(base_url, link["href"])
        if urlsplit(target).scheme not in {"http", "https"} or not _same_site(base_url, target):
            continue
        target = urlsplit(target)._replace(fragment="").geturl()
        blob = (link["text"] + " " + link["href"]).lower()
        if target not in seen and any(w in blob for w in FOLLOW_WORDS):
            seen.add(target)
            picks.append(target)
        if len(picks) >= MAX_PAGES - 1:
            break
    return picks


def analyze_site(url, fetch=lc._safe_get):
    """Crawl `url` (+ a few same-site pages). Returns a dict that is safe to render."""
    result = {"status": "ok", "pages": [], "findings": [], "positives": [], "points": 0, "note": ""}
    first = fetch(url)
    if first.get("status") != "ok":
        result["status"] = first.get("status", "unreachable")
        result["note"] = {
            "blocked": "The site points to a non-public address, so it was not fetched.",
            "too_large": "The page is larger than the 512 KB read limit, so it was not read.",
        }.get(result["status"], "The page could not be fetched, so its content was not reviewed.")
        return result
    if "html" not in first.get("content_type", "html"):
        result["status"] = "not_html"
        result["note"] = "The address does not serve a web page (it returned another kind of file)."
        return result

    result["headers"] = first.get("headers", {})
    result["hops"] = first.get("hops", 0)
    result["cloaking"] = "not_checked"
    cloak = None
    if fetch is lc._safe_get:  # a second, browser-like request; injected test fetchers keep the single call
        try:
            alt = fetch(url, user_agent=BROWSER_UA)
            if alt.get("status") == "ok" and "html" in alt.get("content_type", "html"):
                result["cloaking"] = "checked"
                cloak = cloaking_finding(first["body"].decode("utf-8", errors="ignore"),
                                         alt["body"].decode("utf-8", errors="ignore"))
        except Exception:
            pass
    brand_sites = lc.load_protected_sites()
    findings, positives = [], set()
    shop = False
    queue, done = [(first["final_url"], first)], 0
    while queue and done < MAX_PAGES:
        page_url, page = queue.pop(0)
        parser = _Parser()
        try:
            parser.feed(page["body"].decode("utf-8", errors="ignore"))
        except Exception:
            continue
        text = " ".join(parser.text)[:TEXT_CAP]
        shop = _analyze_page(page_url, parser, text, findings, positives, brand_sites) or shop
        result["pages"].append({"url": page_url, "title": re.sub(r"\s+", " ", parser.title).strip()[:120],
                                "http_status": page.get("http_status")})
        done += 1
        if done == 1:
            for target in _pick_followups(page_url, parser):
                try:
                    sub = fetch(target)
                except Exception:
                    continue
                if sub.get("status") == "ok" and "html" in sub.get("content_type", "html"):
                    queue.append((sub["final_url"], sub))
    if shop and not ({"contact", "privacy", "terms", "refund"} & positives):
        _add(findings, "shop_no_policies", "Shop with no contact or policy pages", 15,
             "The site sells things but links no contact, privacy, terms or refund page. Real shops almost always have them.")
    if cloak:
        findings.append(cloak)
    findings.sort(key=lambda f: -f["points"])
    result["findings"] = findings
    result["positives"] = sorted(positives)
    result["points"] = min(MAX_CONTENT_POINTS, sum(f["points"] for f in findings))
    return result
