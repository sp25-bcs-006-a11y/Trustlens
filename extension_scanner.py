"""Static scan of an extension package (.zip or .crx). Nothing is ever executed.

The scan reads JavaScript/HTML/JSON text inside the archive and looks for code
patterns that real malicious extensions use: reading cookies or passwords and
sending data out, decoding then running hidden code, known exfiltration
channels, miners and obfuscation. These are indicators for a human reviewer.
Benign extensions can trigger some of them, and clever malware can avoid all.
"""

import io
import json
import re
import zipfile

MAX_PACKAGE_BYTES = 8 * 1024 * 1024
MAX_FILES = 600
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_TOTAL_BYTES = 25 * 1024 * 1024
MAX_RATIO = 120
TEXT_EXTENSIONS = (".js", ".mjs", ".cjs", ".html", ".htm", ".json")
BINARY_FLAGS = (".exe", ".dll", ".bat", ".cmd", ".ps1", ".scr", ".msi", ".vbs", ".jar", ".so", ".dylib")

NET = re.compile(r"\bfetch\s*\(|XMLHttpRequest|navigator\.sendBeacon|new\s+WebSocket|\.ajax\s*\(|axios", re.I)
EVAL = re.compile(r"\beval\s*\(|new\s+Function\s*\(|setTimeout\s*\(\s*[\"'`]|setInterval\s*\(\s*[\"'`]")
HOST_RE = re.compile(r"https?://([a-z0-9][a-z0-9.\-]{1,200}\.[a-z]{2,24})(?::\d+)?", re.I)
IP_URL = re.compile(r"https?://(?!127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)(\d{1,3}(?:\.\d{1,3}){3})")
BENIGN_HOSTS = (
    "w3.org", "chrome.google.com", "chromewebstore.google.com", "developer.chrome.com", "mozilla.org",
    "googleapis.com", "gstatic.com", "github.com", "githubusercontent.com", "schema.org", "reactjs.org",
    "jquery.com", "npmjs.com", "apache.org", "creativecommons.org", "google.com", "microsoft.com",
    "stackoverflow.com", "wikipedia.org", "example.com", "localhost",
)
RISKY_TLDS = {"top", "xyz", "tk", "ml", "ga", "cf", "gq", "click", "link", "zip", "country", "stream", "icu", "cyou", "buzz"}

# (id, title, severity points, description, test)
def _both(*patterns):
    compiled = [re.compile(p, re.I) for p in patterns]
    return lambda text: all(c.search(text) for c in compiled)


def _net_and(pattern):
    compiled = re.compile(pattern, re.I)
    return lambda text: bool(compiled.search(text)) and bool(NET.search(text))


RULES = (
    ("known_exfil", "Sends data to a known exfiltration channel", 35,
     "The code references a chat-bot webhook, paste site or tunnel service that attackers use to receive stolen data.",
     lambda t: bool(re.search(r"api\.telegram\.org/bot|discord(?:app)?\.com/api/webhooks|pastebin\.com/api|hooks\.slack\.com/services|\.ngrok(?:-free)?\.(?:io|app|dev)|webhook\.site|requestbin|pipedream\.net", t, re.I))),
    ("miner", "Cryptocurrency miner signature", 45,
     "Strings used by in-browser miners were found (coinhive, cryptonight, stratum, xmrig…).",
     lambda t: bool(re.search(r"coinhive|coin-hive|cryptonight|stratum\+tcp|xmrig|webminer|minero\.cc|authedmine", t, re.I))),
    ("cookie_theft", "Reads cookies and contains network code", 30,
     "The same file reads cookies (chrome.cookies or document.cookie) and can send data out.",
     _net_and(r"chrome\.cookies\.(?:getAll|get)\b|document\.cookie")),
    ("password_grab", "Reads password fields and contains network code", 30,
     "The file looks up password inputs and also contains code that can send data to a server.",
     _net_and(r"input\[type\s*=\s*[\"']?password|type\s*=\s*[\"']password[\"']|\.type\s*===?\s*[\"']password")),
    ("keylogger", "Keystroke capture with network code", 25,
     "The file listens for key presses and also contains code that can send data out, a keylogger pattern.",
     lambda t: bool(re.search(r"addEventListener\(\s*[\"']key(?:down|press|up)[\"']", t)) and bool(NET.search(t))),
    ("form_hook", "Hooks form submissions with network code", 15,
     "The file intercepts form submits and can send data out. Legitimate form helpers do this too.",
     lambda t: bool(re.search(r"addEventListener\(\s*[\"']submit[\"']", t)) and bool(NET.search(t))),
    ("history_harvest", "Reads browsing history and contains network code", 20,
     "The file reads chrome.history and can send data out.",
     _net_and(r"chrome\.history\.(?:search|getVisits)")),
    ("screenshot", "Captures the visible tab and contains network code", 15,
     "captureVisibleTab is used alongside code that can send data out.",
     _net_and(r"captureVisibleTab")),
    ("clipboard", "Reads the clipboard", 12,
     "The code reads clipboard contents, which can include copied passwords or keys.",
     lambda t: bool(re.search(r"clipboard\.readText|execCommand\(\s*[\"']paste", t))),
    ("remote_code", "Loads or runs code from the network", 35,
     "The code fetches content and passes it to eval or Function, or imports a script from an http(s) address. Remote code lets an extension change behaviour after review.",
     lambda t: bool(re.search(r"importScripts\(\s*[\"']https?:|import\(\s*[\"']https?:|createElement\(\s*[\"']script[\"']\s*\)[\s\S]{0,200}\.src\s*=\s*[\"']https?:|<script[^>]+src=[\"']https?:", t, re.I))
     or (bool(re.search(r"\bfetch\s*\(|XMLHttpRequest", t)) and bool(EVAL.search(t)) and bool(re.search(r"\.(?:text|json)\s*\(\)\s*\.then[\s\S]{0,300}(?:eval|Function)|(?:eval|Function)\s*\([^)]{0,80}(?:response|res|data|text)", t)))),
    ("decode_run", "Decodes hidden text then runs it", 30,
     "atob or String.fromCharCode output is passed to eval or Function, a common way to hide a payload.",
     lambda t: bool(re.search(r"(?:eval|Function)\s*\(\s*(?:atob|unescape|decodeURIComponent|String\.fromCharCode)", t))
     or bool(re.search(r"(?:eval|Function)\s*\([^)]{0,60}atob\s*\(", t))),
    ("obfuscated", "Heavily obfuscated code", 22,
     "Many machine-generated identifiers (_0x1a2b…) suggest obfuscation. Obfuscation is not allowed in the Chrome Web Store and hides what the code does.",
     lambda t: len(re.findall(r"\b_0x[0-9a-f]{3,6}\b", t)) >= 25),
    ("charcode_chain", "Strings built from character codes", 12,
     "Long String.fromCharCode chains are used to hide URLs and commands from simple searches.",
     lambda t: len(re.findall(r"String\.fromCharCode", t)) >= 6),
    ("big_blob", "Large embedded encoded blob", 12,
     "A very long base64 string is embedded in the code, which can hide a payload or an image used for tracking.",
     lambda t: bool(re.search(r"[\"'`][A-Za-z0-9+/]{20000,}={0,2}[\"'`]", t))),
    ("raw_ip", "Connects to a raw IP address", 15,
     "A hard-coded public IP address appears in the code. Legitimate services normally use domain names.",
     lambda t: bool(IP_URL.search(t))),
    ("native_msg", "Uses native messaging", 10,
     "The extension can talk to a program installed on the computer, which can run outside the browser sandbox.",
     lambda t: bool(re.search(r"chrome\.runtime\.(?:connectNative|sendNativeMessage)", t))),
    ("dnr_redirect", "Redirects web requests", 10,
     "Network rules redirect page requests elsewhere. Ad and affiliate hijackers use this.",
     lambda t: bool(re.search(r"[\"']type[\"']\s*:\s*[\"']redirect[\"']", t)) and bool(re.search(r"regexSubstitution|[\"']url[\"']\s*:\s*[\"']https?:", t))),
)


class PackageError(ValueError):
    """Unusable package; the message is safe to show."""


def _zip_bytes(blob):
    if blob[:4] == b"Cr24":
        if len(blob) < 16:
            raise PackageError("The CRX file is truncated.")
        version = int.from_bytes(blob[4:8], "little")
        if version == 3:
            start = 12 + int.from_bytes(blob[8:12], "little")
        elif version == 2:
            start = 16 + int.from_bytes(blob[8:12], "little") + int.from_bytes(blob[12:16], "little")
        else:
            raise PackageError("Unsupported CRX version.")
        blob = blob[start:]
    if blob[:2] != b"PK":
        raise PackageError("This is not a .zip or .crx extension package.")
    return blob


def _open(blob):
    if len(blob) > MAX_PACKAGE_BYTES:
        raise PackageError("The package is larger than 8 MB.")
    try:
        archive = zipfile.ZipFile(io.BytesIO(_zip_bytes(blob)))
    except zipfile.BadZipFile as exc:
        raise PackageError("The archive is damaged or not a zip file.") from exc
    infos = [i for i in archive.infolist() if not i.is_dir()]
    if len(infos) > MAX_FILES:
        raise PackageError(f"The package has more than {MAX_FILES} files.")
    total = sum(i.file_size for i in infos)
    if total > MAX_TOTAL_BYTES:
        raise PackageError("The package expands to more than 25 MB, so it was not opened.")
    for info in infos:
        if info.compress_size and info.file_size / max(info.compress_size, 1) > MAX_RATIO and info.file_size > 100_000:
            raise PackageError("The archive has an unusual compression ratio and was not opened.")
    return archive, infos


# --- data-flow: sensitive data read in a file + a network call to a third-party host in the same file ---
SOURCES = {
    "cookies": r"chrome\.cookies\.(?:getAll|get)\b|document\.cookie",
    "passwords": r"input\[type\s*=\s*[\"']?password|type\s*=\s*[\"']password[\"']|\.type\s*===?\s*[\"']password",
    "form_data": r"new\s+FormData\s*\(|querySelectorAll\(\s*[\"'](?:input|form|textarea)|\.elements\b|addEventListener\(\s*[\"']submit[\"']",
    "keystrokes": r"addEventListener\(\s*[\"']key(?:down|press|up)[\"']",
    "history": r"chrome\.history\.(?:search|getVisits)",
    "tab_urls": r"chrome\.tabs\.(?:query|onUpdated|get)\b[\s\S]{0,200}\.url\b|location\.href",
    "page_text": r"document\.body\.(?:innerText|textContent|innerHTML)|document\.documentElement\.outerHTML",
    "storage": r"(?:localStorage|sessionStorage)\.(?:getItem|key)\b|chrome\.storage\.(?:local|sync)\.get\b",
    "clipboard": r"clipboard\.readText|execCommand\(\s*[\"']paste",
    "screenshot": r"captureVisibleTab",
}
_SOURCE_RE = {k: re.compile(v, re.I) for k, v in SOURCES.items()}
SENSITIVE_SOURCES = {"cookies", "passwords", "form_data", "keystrokes", "history", "tab_urls", "page_text", "clipboard", "screenshot"}
SINK_LITERAL = re.compile(
    r"(?:fetch|\.open|sendBeacon|WebSocket|\.ajax|axios(?:\.\w+)?|\.post|\.get|\.send|new\s+Image\(\)\.src\s*=|\.src\s*=)\s*\(?\s*(?:[\"'`]\s*(?:GET|POST|PUT)[\"'`]\s*,\s*)?[\"'`](?:https?|wss?)://([a-z0-9][a-z0-9.\-]{1,200}\.[a-z]{2,24})",
    re.I)
SINK_DYNAMIC = re.compile(r"(?:fetch|sendBeacon)\s*\(\s*[A-Za-z_$][\w$.]*\s*[,)]|new\s+WebSocket\s*\(\s*[A-Za-z_$]", re.I)


def _declared_hosts(manifest):
    """Hosts the extension itself says it talks to (first party)."""
    hosts = set()
    values = list(manifest.get("host_permissions", []) or []) + [p for p in manifest.get("permissions", []) or [] if isinstance(p, str) and "://" in p]
    for cs in manifest.get("content_scripts", []) or []:
        if isinstance(cs, dict):
            values += [m for m in cs.get("matches", []) or [] if isinstance(m, str)]
    for value in values:
        m = re.match(r"^(?:\*|https?|wss?)://(?:\*\.)?([a-z0-9.\-]+)", str(value), re.I)
        if m and "." in m.group(1):
            hosts.add(m.group(1).lower())
    return hosts


def _is_first_party(host, declared):
    return any(host == d or host.endswith("." + d) or d.endswith("." + host) for d in declared) or \
        any(host == b or host.endswith("." + b) for b in BENIGN_HOSTS)


def file_dataflow(text, declared):
    """Return (sources, third_party_sink_hosts, dynamic_sink) for one file."""
    sources = sorted(k for k, rx in _SOURCE_RE.items() if rx.search(text))
    sinks = set()
    for host in SINK_LITERAL.findall(text):
        host = host.lower().rstrip(".")
        if not _is_first_party(host, declared):
            sinks.add(host)
    return sources, sorted(sinks), bool(SINK_DYNAMIC.search(text))


def _entropy_like_minified(text):
    return len(text) > 20000 and text.count("\n") < len(text) / 4000


def scan_package(blob):
    """Return {manifest, files_scanned, findings, hosts, points, notes}."""
    archive, infos = _open(blob)
    names = {i.filename: i for i in infos}
    manifest_name = next((n for n in names if n == "manifest.json"), None)
    if manifest_name is None:
        tops = {n.split("/", 1)[0] for n in names if "/" in n}
        if len(tops) == 1:
            candidate = f"{next(iter(tops))}/manifest.json"
            manifest_name = candidate if candidate in names else None
    if manifest_name is None:
        raise PackageError("No manifest.json was found in the package.")
    prefix = manifest_name[: -len("manifest.json")]
    try:
        manifest = json.loads(archive.read(manifest_name).decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PackageError("The manifest.json inside the package is not valid JSON.") from exc

    hits = {}
    hosts = {}
    notes = []
    scanned = 0
    declared = _declared_hosts(manifest)
    flows = []  # one entry per file where sensitive data and a third-party send meet
    all_sources = set()
    all_sink_hosts = set()
    dynamic_files = 0
    minified_files = 0
    flagged_binaries = []
    for info in infos:
        name = info.filename
        if ".." in name.split("/") or name.startswith("/"):
            continue
        lower = name.lower()
        if lower.endswith(BINARY_FLAGS):
            flagged_binaries.append(name)
            continue
        if not lower.endswith(TEXT_EXTENSIONS) or info.file_size > MAX_FILE_BYTES:
            if lower.endswith(TEXT_EXTENSIONS):
                notes.append(f"{name} was skipped because it is larger than 2 MB.")
            continue
        try:
            text = archive.read(info).decode("utf-8", errors="ignore")
        except (RuntimeError, zipfile.BadZipFile, NotImplementedError):
            notes.append(f"{name} could not be read.")
            continue
        scanned += 1
        if _entropy_like_minified(text):
            minified_files += 1
        sources, sink_hosts, dynamic = file_dataflow(text, declared)
        all_sources.update(sources)
        all_sink_hosts.update(sink_hosts)
        dynamic_files += 1 if dynamic else 0
        sensitive = [x for x in sources if x in SENSITIVE_SOURCES]
        if sensitive and sink_hosts:
            flows.append({"file": name, "sources": sensitive, "hosts": sink_hosts[:3]})
        for rule_id, title, points, description, test in RULES:
            try:
                matched = test(text)
            except re.error:
                matched = False
            if matched:
                hits.setdefault(rule_id, []).append(name)
        for host in HOST_RE.findall(text):
            host = host.lower().rstrip(".")
            if any(host == b or host.endswith("." + b) for b in BENIGN_HOSTS):
                continue
            hosts.setdefault(host, set()).add(name)

    findings = []
    for rule_id, title, points, description, _ in RULES:
        if rule_id in hits:
            files = sorted(set(hits[rule_id]))
            findings.append({"id": rule_id, "title": title, "points": points,
                             "severity": "High" if points >= 25 else "Medium" if points >= 10 else "Low",
                             "description": description, "files": files[:4], "file_count": len(files)})
    if flagged_binaries:
        findings.append({"id": "bundled_binary", "title": "Bundles a native executable or script", "points": 30,
                         "severity": "High",
                         "description": "Extensions rarely need to ship .exe, .dll, .bat or .ps1 files. They can run outside the browser sandbox.",
                         "files": flagged_binaries[:4], "file_count": len(flagged_binaries)})
    if flows:
        kinds = sorted({k for f in flows for k in f["sources"]})
        hosts_txt = ", ".join(sorted({h for f in flows for h in f["hosts"]})[:3])
        pts = 40 if {"cookies", "passwords", "keystrokes"} & set(kinds) else 30
        findings.append({"id": "dataflow_exfil", "title": "Reads sensitive data and sends it to a third-party server", "points": pts,
                         "severity": "High",
                         "description": f"The same file reads {', '.join(kinds)} and sends data to {hosts_txt}, which the extension does not declare as its own. This is the core pattern of data theft, though legitimate analytics and sync tools can look similar.",
                         "files": [f["file"] for f in flows[:4]], "file_count": len(flows)})
    risky_hosts = sorted(h for h in hosts if h.rsplit(".", 1)[-1] in RISKY_TLDS)
    if risky_hosts:
        findings.append({"id": "risky_hosts", "title": "Contacts domains with abuse-prone endings", "points": 12,
                         "severity": "Medium",
                         "description": "Code references " + ", ".join(risky_hosts[:5]) + ". These endings are common in malware and phishing reports.",
                         "files": [], "file_count": 0})
    findings.sort(key=lambda f: -f["points"])
    host_rows = [{"host": h, "files": sorted(hosts[h])[:3]} for h in sorted(hosts)][:25]
    points = min(60, sum(f["points"] for f in findings))
    if scanned == 0:
        notes.append("No script files were found to scan.")
    return {"manifest": manifest, "files_scanned": scanned, "findings": findings, "hosts": host_rows,
            "points": points, "notes": notes[:5], "prefix": prefix,
            "dataflow": {"flows": flows[:10], "flow_count": len(flows), "sources": sorted(all_sources),
                         "third_party_hosts": sorted(all_sink_hosts)[:25], "dynamic_sink_files": dynamic_files},
            "minified_files": minified_files, "all_hosts": sorted(hosts)[:200]}
