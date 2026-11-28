"""Plain-language answer to "what could this do to me?".

Each sentence describes what a permission *allows*, not what the extension does with it. The list is
meant for people who do not know what `cookies` or `<all_urls>` means. Only permissions that carry real
exposure have a sentence; harmless ones (storage, alarms, ...) are left out on purpose.
"""

INTRO = "If this extension were malicious, or its developer account were hijacked, this access would let it:"
NOTE = "This describes what the access allows, not what the extension does."

BROAD_HOSTS = {"<all_urls>", "*://*/*", "http://*/*", "https://*/*", "*://*/", "https://*/", "http://*/"}

SENTENCES = {
    "history": "read your full browsing history",
    "tabs": "see the address and title of every tab you have open",
    "cookies": "read and change cookies, which can include the logins of sites it has access to",
    "webRequest": "watch the requests your browser makes, which reveals the sites you visit",
    "webRequestBlocking": "block or alter your web requests as they happen",
    "declarativeNetRequest": "block or redirect requests to websites",
    "scripting": "run its own code inside the pages it has access to",
    "debugger": "take full control of a tab, like developer tools, and read or change anything on it",
    "downloads": "start downloads and see your download list",
    "clipboardRead": "read whatever you last copied, including a password you just copied",
    "clipboardWrite": "replace what you copy",
    "nativeMessaging": "talk to programs installed on your computer",
    "management": "see, disable or change your other extensions",
    "proxy": "route your traffic through a server it chooses",
    "bookmarks": "read and change your bookmarks",
    "topSites": "see the sites you visit most",
    "geolocation": "ask for your location",
    "identity": "get sign-in tokens for your account",
    "tabCapture": "record the audio and video of a tab",
    "desktopCapture": "record your screen",
    "pageCapture": "save complete copies of the pages you view",
    "privacy": "change your browser's privacy settings",
    "contentSettings": "change which sites may use scripts, cameras or location",
    "browsingData": "delete your browsing data",
    "webNavigation": "follow every page you move to",
    "sessions": "see your recently closed tabs and tabs from your other devices",
}

BROAD_HOST_TEXT = "read and change every website you open, including what you type into the pages"


def _host_sentence(permission):
    host = permission.strip()
    if host in BROAD_HOSTS:
        return BROAD_HOST_TEXT
    if "://" in host:
        name = host.split("://", 1)[1].split("/", 1)[0].lstrip("*.").strip()
        if name:
            return f"read and change the pages of {name}"
    return None


def build(result, limit=6):
    """Return {"intro", "note", "items": [{"permission", "text"}], "combined": str|None} or None if nothing applies."""
    rows = sorted(result.get("required_rows") or [], key=lambda r: (-r.get("points", 0), r.get("permission", "")))
    items, seen_text, names = [], set(), set()
    for row in rows:
        name = row.get("permission", "")
        names.add(name)
        text = SENTENCES.get(name) or _host_sentence(name)
        if text and text not in seen_text:
            seen_text.add(text)
            items.append({"permission": name, "text": text})
    broad = bool(names & BROAD_HOSTS)
    combined = None
    if broad and "cookies" in names:
        combined = "Together, cookies and access to every site could let it use your logged-in sessions without your password."
    elif broad and ("webRequest" in names or "history" in names or "tabs" in names):
        combined = "Together, access to every site and your browsing activity could let it build a profile of what you do online."
    if not items:
        return None
    return {"intro": INTRO, "note": NOTE, "items": items[:limit], "combined": combined, "more": max(0, len(items) - limit)}
