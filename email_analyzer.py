"""Offline phishing signals for pasted or uploaded email messages."""

from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
import hashlib
from html.parser import HTMLParser
import os
import re
from urllib.parse import urlsplit

from website_analyzer import (
    BRAND_DOMAINS,
    WebsiteUrlError,
    _brand_impersonation,
    analyze_website_url,
)


MAX_EMAIL_BYTES = 1_048_576
MAX_LINKS = 20
MAX_LINK_CANDIDATES = 500
MAX_ATTACHMENTS = 20
MAX_LINK_LENGTH = 4096
URL_PATTERN = re.compile(r"(?:https?|hxxps?)://[^\s<>\"']+", re.IGNORECASE)
DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".ps1", ".msi",
    ".jar", ".iso", ".img", ".lnk", ".hta",
}
MACRO_EXTENSIONS = {".docm", ".xlsm", ".pptm"}
ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z"}
CONTENT_TYPES_BY_EXTENSION = {
    ".exe": {"application/x-msdownload", "application/vnd.microsoft.portable-executable", "application/x-dosexec", "application/octet-stream"},
    ".scr": {"application/x-msdownload", "application/vnd.microsoft.portable-executable", "application/octet-stream"},
    ".js": {"text/javascript", "application/javascript", "application/x-javascript", "text/plain", "application/octet-stream"},
    ".vbs": {"text/vbscript", "application/x-vbscript", "text/plain", "application/octet-stream"},
    ".bat": {"text/plain", "application/octet-stream", "application/x-bat"},
    ".cmd": {"text/plain", "application/octet-stream", "application/x-bat"},
    ".ps1": {"text/plain", "application/octet-stream", "text/x-powershell"},
    ".msi": {"application/x-msi", "application/octet-stream"},
    ".jar": {"application/java-archive", "application/octet-stream"},
    ".iso": {"application/x-iso9660-image", "application/octet-stream"},
    ".img": {"application/octet-stream", "application/x-raw-disk-image"},
    ".lnk": {"application/x-ms-shortcut", "application/octet-stream"},
    ".hta": {"application/hta", "application/octet-stream"},
    ".pdf": {"application/pdf"},
    ".docm": {"application/vnd.ms-word.document.macroenabled.12", "application/octet-stream"},
    ".xlsm": {"application/vnd.ms-excel.sheet.macroenabled.12", "application/octet-stream"},
    ".pptm": {"application/vnd.ms-powerpoint.presentation.macroenabled.12", "application/octet-stream"},
    ".zip": {"application/zip", "application/x-zip-compressed", "application/octet-stream"},
    ".rar": {"application/vnd.rar", "application/x-rar-compressed", "application/octet-stream"},
    ".7z": {"application/x-7z-compressed", "application/octet-stream"},
    ".html": {"text/html", "application/xhtml+xml"},
    ".htm": {"text/html", "application/xhtml+xml"},
}
RISKY_SENDER_TLDS = {"top", "xyz", "tk", "ml", "ga", "cf", "gq", "click", "link", "zip", "country", "icu", "cyou", "buzz", "monster"}
SCAM_PATTERNS = (
    ("Payment or gift-card request typical of business email compromise", 32,
     r"gift ?cards?|itunes card|steam card|western union|moneygram|wire transfer|new bank (?:details|account)|change (?:of )?(?:our )?bank|update (?:our |the )?payment details|bitcoin|crypto ?wallet",
     "Fraudsters pose as bosses or suppliers and ask for urgent payments. Confirm by phone using a number you already have."),
    ("Secrecy or do-not-call pressure", 18,
     r"keep (?:this|it) (?:confidential|private|secret|between us)|do not (?:call|phone|tell)|don'?t (?:call|tell)|are you available\??|at your earliest convenience",
     "Scammers discourage verification. A real colleague will accept a confirmation call."),
    ("Prize, lottery or inheritance claim", 32,
     r"you(?:'ve| have)? won|lottery|inheritance|beneficiary|next of kin|unclaimed (?:funds|package)|million (?:dollars|usd)|claim your (?:prize|reward|gift)",
     "Unexpected prizes and inheritances are advance-fee scams. Never pay a fee or share ID to receive money."),
    ("Asks for codes, ID or card details", 32,
     r"(?:send|provide|reply with|share|confirm|enter).{0,50}(?:passport|cnic|ssn|social security|bank details|card number|cvv|otp|one[- ]time (?:code|password)|\bpin\b|seed phrase|recovery phrase)",
     "Real organisations never ask for one-time codes, PINs or full card details by email."),
    ("Account-suspension or verification threat", 20,
     r"verify your (?:account|identity|password|email)|confirm your (?:password|identity|account)|account (?:has been |is |will be )?(?:suspended|locked|limited|restricted|closed)|unusual (?:sign|log)[- ]?in|re-?activate your",
     "Threats about your account are the most common phishing lure. Open the service by typing its address yourself."),
    ("Short deadline or legal threat", 12,
     r"within (?:24|48|72) hours|will be (?:closed|terminated|deleted|suspended)|final notice|legal action|last warning",
     "Deadlines are used to rush you. Take a moment and verify through an official channel."),
    ("Asks to enable macros or editing", 28,
     r"enable (?:macros|content|editing)|click (?:enable|enable content)",
     "Malicious documents ask you to enable macros to run hidden code. Do not enable them."),
    ("Mentions a dangerous file type or double extension", 30,
     r"\b[\w-]+\.(?:pdf|docx?|xlsx?|jpe?g|png|txt|zip)\.(?:exe|scr|js|vbs|bat|cmd|jar|lnk|ps1)\b|\b[\w-]+\.(?:exe|scr|vbs|bat|cmd|jar|lnk|ps1|iso|hta)\b",
     "The message names an attachment that is really a program. Never open files like invoice.pdf.exe."),
    ("Mentions scanning a QR code", 15,
     r"scan (?:the|this|below|attached) qr|qr[- ]code",
     "QR codes hide the destination address. Do not scan codes from unexpected emails."),
)
FREE_MAIL_DOMAINS = {"gmail.com", "outlook.com", "yahoo.com", "hotmail.com", "proton.me", "protonmail.com"}
SENSITIVE_DISPLAY_TERMS = {"bank", "support", "security", "billing"}
KNOWN_BRANDS = tuple(brand for brand, _ in BRAND_DOMAINS)


def _load_phishing_phrases():
    phrase_path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "data",
        "phishing_phrases.txt",
    )
    sections = {"subject": [], "body": [], "greeting": []}
    section = None
    with open(phrase_path, encoding="utf-8") as phrase_file:
        for raw_line in phrase_file:
            line = raw_line.strip()
            if not line:
                continue
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1].lower()
                if section not in sections:
                    raise ValueError(f"Unknown phishing phrase section: {section}")
                continue
            if section is None:
                raise ValueError("Phishing phrases must be grouped into sections.")
            if section == "body" and line.lower().startswith("greeting:"):
                sections["greeting"].append(line.split(":", 1)[1].strip().casefold())
            else:
                sections[section].append(line.casefold())
    return sections


_PHRASES = _load_phishing_phrases()
SUBJECT_PHRASES = tuple(_PHRASES["subject"])
BODY_PHRASES = tuple(_PHRASES["body"])
GENERIC_GREETING_PHRASES = tuple(_PHRASES["greeting"])


class EmailAnalysisError(ValueError):
    """Raised when an email message cannot be analyzed safely."""


class _HTMLLinkParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.text_chunks = []
        self._active_link = None

    def handle_starttag(self, tag, attrs):
        if tag.lower() != "a":
            return
        href = dict(attrs).get("href")
        if href:
            self._active_link = {"href": href, "text": ""}
            self.links.append(self._active_link)

    def handle_data(self, data):
        if self._active_link is not None:
            self._active_link["text"] += data
        else:
            self.text_chunks.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a":
            self._active_link = None


def _decode_part(part):
    payload = part.get_payload(decode=True)
    if payload is None:
        value = part.get_payload()
        return value if isinstance(value, str) else ""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except LookupError:
        return payload.decode("utf-8", errors="replace")


def _message_bodies(message):
    plain_parts = []
    html_parts = []
    parts = message.walk() if message.is_multipart() else (message,)
    for part in parts:
        if part.get_content_disposition() == "attachment" or part.get_filename():
            continue
        content_type = part.get_content_type().lower()
        if content_type == "text/plain":
            plain_parts.append(_decode_part(part))
        elif content_type == "text/html":
            html_parts.append(_decode_part(part))
    return "\n".join(plain_parts), "\n".join(html_parts)


def _attachment_extension(filename):
    base_name = filename.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return os.path.splitext(base_name)[1], base_name


def _inspect_attachments(message):
    attachments = []
    findings = []
    limit_reached = False
    parts = message.walk() if message.is_multipart() else (message,)
    for part in parts:
        filename = part.get_filename()
        if part.get_content_disposition() != "attachment" and not filename:
            continue
        if len(attachments) >= MAX_ATTACHMENTS:
            limit_reached = True
            break

        filename = str(filename or "Unnamed attachment")
        extension, basename = _attachment_extension(filename)
        content_type = part.get_content_type().lower()
        payload = part.get_payload(decode=True)
        if payload is None:
            payload = part.get_payload()
            if isinstance(payload, str):
                payload = payload.encode("utf-8", errors="replace")
            elif isinstance(payload, list):
                payload = b"".join(
                    nested_part.as_bytes(policy=policy.default)
                    for nested_part in payload
                )
            else:
                payload = b""
        digest = hashlib.sha256(payload).hexdigest()
        attachment_findings = []

        if extension in DANGEROUS_EXTENSIONS:
            attachment_findings.append((
                "Dangerous attachment extension",
                28,
                "This attachment type can carry executable or active content. Do not open it unless independently verified.",
            ))
        extension_parts = basename.split(".")
        if (
            len(extension_parts) >= 3
            and f".{extension_parts[-1]}" in DANGEROUS_EXTENSIONS
            and extension_parts[-2]
        ):
            attachment_findings.append((
                "Double file extension",
                30,
                "The final extension can disguise the apparent file type. Verify the file through a trusted channel.",
            ))
        if extension in MACRO_EXTENSIONS:
            attachment_findings.append((
                "Macro-enabled Office attachment",
                18,
                "Macro-enabled documents can run active content. Do not enable macros in unexpected files.",
            ))
        if extension in ARCHIVE_EXTENSIONS or extension in {".html", ".htm"}:
            attachment_findings.append((
                "Archive or HTML attachment",
                12,
                "Archives and standalone HTML files can contain or present unsafe content. Treat unexpected files cautiously.",
            ))
        expected_types = CONTENT_TYPES_BY_EXTENSION.get(extension)
        if expected_types and content_type not in expected_types:
            attachment_findings.append((
                "Attachment type mismatch",
                12,
                "The declared content type does not match the filename extension.",
            ))

        attachments.append({
            "filename": filename[:80],
            "content_type": content_type,
            "sha256": digest,
            "finding_titles": [item[0] for item in attachment_findings],
        })
        findings.extend(attachment_findings)

    return attachments, findings, limit_reached


def _domain_from_address(address):
    if "@" not in address:
        return ""
    domain = address.rsplit("@", 1)[-1].strip().rstrip(".").lower()
    try:
        return domain.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return domain


def _normalized_link(value):
    candidate = value.strip()
    candidate = re.sub(
        r"(?i)\bhxxps?(?=://)",
        lambda match: "https" if match.group(0).lower().endswith("s") else "http",
        candidate,
    )
    candidate = candidate.replace("[.]", ".").replace("[:]", ":")
    candidate = candidate.rstrip(".,;:!?)]}>")
    if len(candidate) > MAX_LINK_LENGTH:
        return None
    try:
        parsed = urlsplit(candidate)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return None
    except ValueError:
        return None
    return candidate


def _host_from_text(value):
    match = URL_PATTERN.search(value or "")
    candidate = _normalized_link(match.group(0)) if match else None
    if candidate is None:
        candidate = _normalized_link("https://" + (value or "").strip())
    if candidate is None:
        return None
    try:
        host = urlsplit(candidate).hostname
        host = host.encode("idna").decode("ascii").lower()
        return host[4:] if host.startswith("www.") else host
    except (UnicodeError, ValueError):
        return None


def _extract_links(plain_text, html_text):
    html_parser = _HTMLLinkParser()
    html_parser.feed(html_text)
    candidates = []
    for link in html_parser.links:
        candidates.append((link["href"], link["text"]))
    candidates.extend((match.group(0), "") for match in URL_PATTERN.finditer(plain_text))
    candidates.extend(
        (match.group(0), "")
        for match in URL_PATTERN.finditer(" ".join(html_parser.text_chunks))
    )

    results = []
    link_targets = []
    seen = set()
    mismatches = 0
    raw_seen = set()
    for raw_url, display_text in candidates[:MAX_LINK_CANDIDATES]:
        if (raw_url, display_text) in raw_seen:
            continue  # identical repeats cost time and add no information
        raw_seen.add((raw_url, display_text))
        url = _normalized_link(raw_url)
        if url is None:
            continue
        try:
            assessment = analyze_website_url(url)
        except WebsiteUrlError:
            continue
        key = (assessment["hostname"], assessment["url"])
        if key in seen:
            continue
        seen.add(key)
        results.append({
            "hostname": assessment["hostname"],
            "score": assessment["score"],
            "risk_level": assessment["risk_level"],
            "signal_titles": [item["title"] for item in assessment["findings"][:3]],
        })
        link_targets.append(url)
        if display_text:
            displayed_host = _host_from_text(display_text)
            actual_host = assessment["hostname"]
            if actual_host.startswith("www."):
                actual_host = actual_host[4:]
            if displayed_host and displayed_host != actual_host:
                mismatches += 1
        if len(results) >= MAX_LINKS:
            break
    return results, mismatches, link_targets


def analyze_email(raw_message, include_link_targets=False):
    """Return bounded phishing signals without retaining or returning message content."""
    if isinstance(raw_message, str):
        try:
            message_bytes = raw_message.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise EmailAnalysisError("The email could not be decoded as UTF-8 text.") from exc
    elif isinstance(raw_message, bytes):
        message_bytes = raw_message
    else:
        raise EmailAnalysisError("Provide an email message as text or bytes.")

    if not message_bytes.strip():
        raise EmailAnalysisError("Paste or upload an email message to analyze.")
    if len(message_bytes) > MAX_EMAIL_BYTES:
        raise EmailAnalysisError("The email exceeds the 1 MB analysis limit.")

    try:
        message = BytesParser(policy=policy.default).parsebytes(message_bytes)
    except (ValueError, UnicodeError) as exc:
        raise EmailAnalysisError("The email could not be parsed.") from exc

    findings = []
    total_points = 0
    finding_titles = set()
    wording_points = 0

    def add_finding(title, points, advice):
        nonlocal total_points
        if title in finding_titles:
            return False
        finding_titles.add(title)
        severity = "High" if points >= 25 else "Medium" if points >= 10 else "Low"
        findings.append({
            "title": title,
            "severity": severity,
            "points": points,
            "advice": advice,
        })
        total_points += points
        return True

    def add_wording_finding(title, points, advice):
        nonlocal wording_points
        if title in finding_titles:
            return
        allowed_points = min(points, 25 - wording_points)
        if allowed_points > 0 and add_finding(title, allowed_points, advice):
            wording_points += allowed_points

    from_header = str(message.get("From", ""))
    display_name, sender_address = parseaddr(from_header)
    raw_sender_domain = sender_address.rsplit("@", 1)[-1].strip().rstrip(".") if "@" in sender_address else ""
    sender_domain = _domain_from_address(sender_address)
    if not sender_domain:
        add_finding(
            "Sender address is missing or unclear",
            20,
            "Verify the sender using a contact method you already trust.",
        )

    display_and_from = f"{display_name} {from_header}".casefold()
    mentioned_brands = [
        (brand, official_domain)
        for brand, official_domain in BRAND_DOMAINS
        if re.search(rf"(?<![a-z0-9]){re.escape(brand)}(?![a-z0-9])", display_and_from)
    ]
    if any(
        sender_domain != official and not sender_domain.endswith(f".{official}")
        for _, official in mentioned_brands
    ):
        add_finding(
            "Display name impersonates a known brand",
            30,
            "The sender name mentions a brand but the sender domain does not match that brand's official domain.",
        )

    lookalike = _brand_impersonation(sender_domain) if sender_domain else None
    if lookalike:
        add_finding(
            "Sender domain resembles a known brand",
            32,
            "The sender domain resembles a known brand but is not its official domain. Verify it independently.",
        )

    if raw_sender_domain and (
        not raw_sender_domain.isascii() or "xn--" in sender_domain
    ):
        add_finding(
            "Sender domain uses IDN or Punycode",
            16,
            "Internationalized domains can visually resemble other names. Verify the exact sender domain.",
        )

    display_terms = set(re.findall(r"[a-z0-9]+", display_name.casefold()))
    brand_or_trust_name = bool(
        mentioned_brands
        or display_terms.intersection(KNOWN_BRANDS)
        or display_terms.intersection(SENSITIVE_DISPLAY_TERMS)
    )
    if sender_domain in FREE_MAIL_DOMAINS and brand_or_trust_name:
        add_finding(
            "Brand-like display name uses a free email provider",
            28,
            "A brand or trusted-role display name uses a free-mail sender address. Confirm it through an official channel.",
        )

    return_path = parseaddr(str(message.get("Return-Path", "")))[1]
    return_domain = _domain_from_address(return_path)
    if sender_domain and return_domain and sender_domain != return_domain:
        add_finding(
            "Return-Path domain differs from sender",
            14,
            "The envelope return path uses a different domain from the visible sender.",
        )

    if not str(message.get("Message-ID", "")).strip():
        add_finding(
            "Missing Message-ID header",
            3,
            "The message does not include a Message-ID header; this is a low-confidence signal.",
        )
    if not str(message.get("Date", "")).strip():
        add_finding(
            "Missing Date header",
            3,
            "The message does not include a Date header; this is a low-confidence signal.",
        )

    reply_to = parseaddr(str(message.get("Reply-To", "")))[1]
    reply_domain = _domain_from_address(reply_to)
    if sender_domain and reply_domain and sender_domain != reply_domain:
        add_finding(
            "Reply-to domain differs from sender",
            25,
            "The reply address uses a different domain. Confirm it independently before responding.",
        )

    auth_headers = " ".join(str(value) for value in message.get_all("Authentication-Results", []))
    received_spf = " ".join(str(value) for value in message.get_all("Received-SPF", []))
    auth_text = f"{auth_headers} {received_spf}".lower()
    auth_methods = (
        ("spf", "SPF authentication did not pass"),
        ("dkim", "DKIM authentication did not pass"),
        ("dmarc", "DMARC authentication did not pass"),
    )
    saw_auth_result = False
    for method, title in auth_methods:
        statuses = re.findall(
            rf"\b{method}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b",
            auth_text,
        )
        if not statuses and method == "spf":
            statuses = re.findall(
                r"\b(pass|fail|softfail|neutral|none|temperror|permerror)\b",
                received_spf,
            )
        if statuses:
            saw_auth_result = True
            if any(status != "pass" for status in statuses):
                add_finding(
                    title,
                    18 if method != "dmarc" else 22,
                    f"The available {method.upper()} result was not a pass. Treat the sender identity with caution.",
                )
    if not saw_auth_result:
        add_finding(
            "Email authentication results are unavailable",
            5,
            "This message does not provide usable SPF, DKIM, or DMARC results; this alone does not prove spoofing.",
        )

    subject_text = str(message.get("Subject", ""))
    subject = subject_text.casefold()
    if any(term in subject for term in SUBJECT_PHRASES):
        add_wording_finding(
            "Urgent or pressure-based subject",
            12,
            "Urgency can be used to discourage careful review. Verify unusual requests through a separate channel.",
        )

    plain_text, html_text = _message_bodies(message)
    body_text = f"{plain_text}\n{html_text}".casefold()
    if any(term in body_text for term in BODY_PHRASES):
        add_wording_finding(
            "Message requests sensitive action",
            15,
            "Avoid entering credentials or sending money through an unexpected email link or reply.",
        )
    if any(greeting in body_text for greeting in GENERIC_GREETING_PHRASES):
        add_wording_finding(
            "Generic email greeting",
            4,
            "A generic greeting can appear in bulk email. Consider it alongside stronger signals.",
        )
    letters = [character for character in subject_text if character.isalpha()]
    if (
        (len(letters) >= 6 and all(character.isupper() for character in letters))
        or subject_text.count("!") >= 2
    ):
        add_wording_finding(
            "All-caps or excessive exclamation in subject",
            5,
            "Unusual subject formatting can be used to create pressure; it is not proof of fraud.",
        )

    scam_text = f"{subject_text}\n{plain_text}\n{re.sub(r'<[^>]+>', ' ', html_text)}".casefold()
    for title, points, pattern, advice in SCAM_PATTERNS:
        if re.search(pattern, scam_text):
            add_finding(title, points, advice)
    if re.search(r"[\u200b-\u200f\u2060\ufeff]", subject_text + display_name):
        add_finding(
            "Hidden characters in subject or sender name", 12,
            "Invisible characters are used to slip past filters or fake a name. Treat the message with extra care.",
        )
    if sender_domain:
        from lookalike_checker import best_domain_match, load_protected_sites
        sender_match = best_domain_match(sender_domain)
        if sender_match and "Sender domain resembles a known brand" not in finding_titles:
            add_finding(
                f"Sender domain looks like {sender_match['site']}", min(40, sender_match["points"]),
                f"{sender_match['explanation']} The real domain is {sender_match['official_domain']}.",
            )
        shown = re.sub(r"[^a-z0-9 ]+", " ", display_name.casefold())
        for site in load_protected_sites():
            official = any(sender_domain == d or sender_domain.endswith("." + d) for d in site["domains"])
            names = {site["name"].casefold(), *[k for k in site.get("keywords", []) if len(k) >= 3]}
            if not official and any(re.search(rf"\b{re.escape(n)}\b", shown) for n in names):
                add_finding(
                    f"Sender name claims to be {site['name']}", 28,
                    f"The display name mentions {site['name']} but the address comes from {sender_domain}. Check the real address, not the name.",
                )
                break
        if sender_domain.rsplit(".", 1)[-1] in RISKY_SENDER_TLDS:
            add_finding(
                "Sender uses an ending often abused for scams", 10,
                "The sender's domain ending is common in spam and phishing campaigns. Many legitimate senders avoid it.",
            )

    attachments, attachment_findings, attachment_limit_reached = _inspect_attachments(message)
    for title, points, advice in attachment_findings:
        add_finding(title, points, advice)
    if any(part.defects for part in message.walk()):
        add_finding(
            "Malformed MIME structure",
            12,
            "The email has a MIME parsing defect. Treat its structure and attachments cautiously.",
        )

    links, mismatches, link_targets = _extract_links(plain_text, html_text)
    highest_link_score = max((link["score"] for link in links), default=0)
    if highest_link_score > 0:
        add_finding(
            "Email contains a link with URL risk signals",
            min(45, highest_link_score),
            "At least one link has suspicious URL characteristics. Verify its exact host before opening it.",
        )
    if mismatches:
        add_finding(
            "Displayed link does not match its destination",
            20,
            "A clickable link's displayed address differs from its target host. Do not rely on link text alone.",
        )

    score = min(total_points, 100)
    risk_level = "Low" if score <= 30 else "Medium" if score <= 60 else "High"
    findings.sort(key=lambda item: (-item["points"], item["title"]))
    highest_risk_link = max(links, key=lambda link: link["score"], default=None)
    result = {
        "score": score,
        "risk_level": risk_level,
        "sender_domain": sender_domain,
        "sender_display_name": display_name[:120],
        "link_count": len(links),
        "links": links,
        "highest_risk_link": highest_risk_link,
        "attachments": attachments,
        "attachment_limit_reached": attachment_limit_reached,
        "findings": findings,
        "recommendations": [
            "Do not open unexpected links or attachments; verify requests through a separate trusted channel.",
            "A missing or passing email-authentication result is only one signal and does not prove a message is safe.",
            "Attachment checks use names, declared content types, and SHA-256 fingerprints; file contents are not classified or executed.",
        ],
    }
    if include_link_targets:
        result["link_targets"] = link_targets
    return result
