"""Extra, evidence-based signals for the website review.

Two kinds of output:
  * risk findings   - things that make a site look worse (added to the risk score)
  * evidence points - things that make a site look established. The trust score
    needs positive evidence; having *no* red flags is not enough to call a site safe.
"""
import os
import re
from urllib.parse import quote

import lookalike_checker as lc
import website_analyzer as wa

FREE_HOSTING = (
    "duckdns.org", "no-ip.com", "no-ip.org", "ddns.net", "hopto.org", "zapto.org", "serveo.net", "ngrok.io",
    "ngrok-free.app", "trycloudflare.com", "workers.dev", "pages.dev", "web.app", "firebaseapp.com",
    "netlify.app", "vercel.app", "herokuapp.com", "glitch.me", "repl.co", "blogspot.com", "weebly.com",
    "wixsite.com", "000webhostapp.com", "infinityfreeapp.com", "r2.dev", "github.io", "gitbook.io",
    "weeblysite.com", "sites.google.com", "myshopify.com", "square.site",
)
FREE_DNS_NS = ("freedns.afraid.org", "duckdns.org", "no-ip.com", "dynu.com", "he.net-free")
KNOWN_DOH = "https://cloudflare-dns.com/dns-query"
SECURITY_HEADERS = ("strict-transport-security", "content-security-policy", "x-content-type-options",
                    "x-frame-options", "referrer-policy")


def _doh(name, rtype, timeout=4):
    url = f"{KNOWN_DOH}?name={quote(name)}&type={rtype}"
    try:
        data = wa._read_json(url, {"cloudflare-dns.com"}, timeout=timeout, headers={"Accept": "application/dns-json"})
    except Exception:
        return None
    return [str(a.get("data", "")) for a in data.get("Answer", []) if isinstance(a, dict)]


def dns_profile(hostname, query=_doh):
    """MX / NS / SPF / DMARC / CAA of the registrable domain (public DNS over HTTPS)."""
    base = lc.split_host(hostname)[0] or hostname
    mx, ns, txt, dmarc, caa = (query(base, "MX"), query(base, "NS"), query(base, "TXT"),
                               query("_dmarc." + base, "TXT"), query(base, "CAA"))
    if all(x is None for x in (mx, ns, txt)):
        return {"status": "unavailable"}
    txt = txt or []
    return {"status": "ok", "domain": base, "mx": mx or [], "ns": [n.rstrip(".").lower() for n in ns or []],
            "spf": any("v=spf1" in t.lower() for t in txt),
            "dmarc": any("v=dmarc1" in t.lower() for t in (dmarc or [])), "caa": bool(caa)}


def host_findings(hostname):
    out = []
    host = (hostname or "").lower()
    for suffix in FREE_HOSTING:
        if host == suffix or host.endswith("." + suffix):
            out.append({"title": "Hosted on a free or throwaway hosting domain", "points": 12, "severity": "Medium",
                        "stage": "address",
                        "description": f"The site lives on a free subdomain of {suffix}. Anyone can create these in minutes and they are widely used for short-lived phishing pages."})
            break
    return out


def dns_findings(profile, has_login_form=False):
    out, evidence = [], []
    if profile.get("status") != "ok":
        return out, evidence
    if any(any(n.endswith(f) for f in FREE_DNS_NS) for n in profile["ns"]):
        out.append({"title": "Uses a free or dynamic DNS service", "points": 12, "severity": "Medium", "stage": "server",
                    "description": "The domain's name servers belong to a free dynamic-DNS service, common for throwaway infrastructure."})
    if not profile["ns"]:
        out.append({"title": "No name servers found", "points": 10, "severity": "Medium", "stage": "server",
                    "description": "Public DNS returned no name servers for this domain, which is unusual for a live site."})
    if profile["mx"] and (profile["spf"] or profile["dmarc"]):
        evidence.append(("mail_auth", 5, "Domain has working email and sender-authentication records (SPF/DMARC)."))
    return out, evidence


def tls_signals(tls):
    out, evidence = [], []
    if tls.get("status") != "valid":
        return out, evidence
    age = tls.get("cert_age_days")
    if age is not None and age <= 7:
        out.append({"title": "Certificate was issued within the last 7 days", "points": 8, "severity": "Low", "stage": "server",
                    "description": "The HTTPS certificate is brand new. Normal for fresh sites and for phishing pages alike, so it only counts alongside other signals."})
    if tls.get("subject_org"):
        evidence.append(("org_cert", 8, f"Certificate names an organisation ({tls['subject_org']}), meaning the owner was vetted."))
    if tls.get("version") in {"TLSv1.3", "TLSv1.2"}:
        evidence.append(("tls_modern", 3, "Uses a modern TLS version."))
    return out, evidence


def header_evidence(headers):
    present = [h for h in SECURITY_HEADERS if h in (headers or {})]
    if len(present) >= 3:
        return [("headers", 5, f"Sends {len(present)} of 5 standard security headers.")]
    return []


def age_signals(reg):
    out, evidence = [], []
    days = reg.get("registered_days_ago") if reg.get("status") == "available" else None
    if days is None:
        return out, evidence
    if 30 <= days < 180:
        out.append({"title": "Domain is less than 6 months old", "points": 8, "severity": "Low", "stage": "authenticity",
                    "description": f"The domain was registered {days} days ago. Young domains have little track record."})
    elif days >= 365 * 3:
        evidence.append(("age", 20, f"Domain registered over {days // 365} years ago."))
    elif days >= 365:
        evidence.append(("age", 12, "Domain registered over a year ago."))
    return out, evidence


# --- well-known sites ---------------------------------------------------------

POPULAR_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "popular_domains.txt")
_POPULAR = None


def _read_popular(path, ranked):
    found = {}
    try:
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip().lower()
                if not line or line.startswith("#"):
                    continue
                rank, domain = None, line
                if "," in line:
                    left, _, domain = line.partition(",")
                    if not left.strip().isdigit():
                        continue  # header row
                    rank = int(left)
                if domain and "." in domain:
                    found.setdefault(domain.strip(), rank if ranked else None)
    except OSError:
        pass
    return found


def load_popular(reload=False):
    """Bundled starter list, plus an optional Tranco-style CSV named by EXTENSIONGUARD_TOP_SITES."""
    global _POPULAR
    if _POPULAR is None or reload:
        merged = _read_popular(POPULAR_PATH, ranked=False)
        extra = os.environ.get("EXTENSIONGUARD_TOP_SITES", "").strip()
        if extra:
            merged.update(_read_popular(extra, ranked=True))
        _POPULAR = merged
    return _POPULAR


def popularity(hostname):
    """Evidence that a host belongs to a widely used site. Shared hosting never counts: anyone can publish there."""
    import lookalike_checker as lc
    import threat_feeds
    host = (hostname or "").lower().strip(".")
    if not host or any(host == s or host.endswith("." + s) for s in FREE_HOSTING):
        return None
    if any(host == s or host.endswith("." + s) for s in threat_feeds.SHARED_HOSTS):
        return None
    registrable = lc.split_host(host)[0]
    table = load_popular()
    if registrable not in table:
        return None
    rank = table[registrable]
    if rank is None:
        return {"registrable": registrable, "rank": None, "points": 15,
                "text": f"{registrable} is on the list of widely used sites bundled with this tool."}
    points = 18 if rank <= 10000 else 12 if rank <= 100000 else 6
    return {"registrable": registrable, "rank": rank, "points": points,
            "text": f"{registrable} ranks #{rank:,} on the top-sites list you provided."}
