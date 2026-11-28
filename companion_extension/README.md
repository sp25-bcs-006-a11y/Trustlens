# ExtensionGuard Companion (Chrome extension)

A small Manifest V3 extension that reports which browser extensions are installed to **your own** ExtensionGuard server, so the server can score them, apply your allow/block lists and tell you when an update adds new permissions.

It follows the same least-privilege rules the project preaches: no `tabs`, `history`, `cookies`, `webRequest` or `<all_urls>` access, no remote code and no third-party libraries.

## Install (unpacked)
1. Start the ExtensionGuard server (default `http://127.0.0.1:5000`) and sign in as an admin.
2. In the server, open **Admin → API tokens**, create a token and copy it (it is shown once).
3. In Chrome open `chrome://extensions`, turn on **Developer mode**, choose **Load unpacked** and select this `companion_extension/` folder.
4. Open the extension's **Settings** (it opens automatically from the popup's Settings link), enter the server URL, paste the token, choose a device label and press **Save**.
5. Press **Test connection**, then **Sync now** in the popup.

If the server is not on `127.0.0.1`/`localhost`, use an `https://` address. Chrome will ask you to allow access to that one address; the extension never asks for access to all websites. Plain `http://` is refused for non-local servers so the token is not sent in clear text.

## What it does
- Every 30 minutes, and when any extension is installed, removed, enabled or disabled, it reads the list of installed extensions and sends it to `POST /api/v1/inventory`.
- It shows a notification for alerts (for example "permissions added") and for extensions on your block list. The same alert is not shown twice within 24 hours.
- It keeps a copy of your block list. If the server is unreachable it still warns about blocked extensions that are installed and enabled.
- Right-click a link → **Check this link with ExtensionGuard** sends that link to `POST /api/v1/check-url` and shows the verdict. A link is sent **only** after you click that menu item.
- The toolbar badge shows `!` when the last sync failed or any alert exists.
- It keeps a hash-chained local event log (up to 500 entries) that can be exported as JSON Lines. The Settings page shows `Log integrity: OK` or `BROKEN at entry N`.

## Exactly what is sent
`POST /api/v1/inventory` (schema: `inventory.schema.json`), max 200 extensions and under 256 KB:

```json
{
  "device_label": "My browser",
  "extensions": [{
    "id": "abcdefghijklmnopabcdefghijklmnop",
    "name": "Example", "version": "1.2.3", "enabled": true,
    "permissions": ["storage"], "host_permissions": ["https://example.com/*"],
    "install_type": "normal", "update_url": "https://clients2.google.com/service/update2/crx"
  }]
}
```
`update_url` is included only when the extension declares one. Themes and this extension itself are skipped.

`POST /api/v1/check-url` sends `{"url": "<the link you clicked>"}`. `GET /api/v1/policy` sends nothing but the token.

Every request carries `Authorization: Bearer <token>`, uses no cookies, and refuses redirects so the token can never be forwarded elsewhere. The token is stored in `chrome.storage.local`, is never shown again after saving and is never written to the log or to notifications. Nothing else is sent: no browsing history, page contents, cookies or analytics.

## Why each permission is needed
| Permission | Reason |
|---|---|
| `management` | Read the list of installed extensions and watch install/remove/enable/disable events. |
| `storage` | Keep settings, the last result, the cached policy and the local log. |
| `alarms` | Run the 30-minute sync even when the service worker is asleep. |
| `notifications` | Show alerts, blocked-extension warnings and link-check results. |
| `contextMenus` | Add the "Check this link" menu item. |
| Host access to `127.0.0.1:5000` / `localhost:5000` | Talk to a locally running ExtensionGuard server. |
| Optional host access (`https://*/*`, `http://*/*`) | Never granted by default. Requested for **one** origin only, when you configure a different server. |

## What it cannot do
Chrome does not let one extension see what other extensions do with their permissions. This companion only observes installs, updates, enable/disable events and permission changes (by comparing each sync with the previous snapshot on the server). It cannot see their network traffic, data access or code behaviour, and a clean verdict is not proof that an extension is safe.

The local log is tamper-evident, not tamper-proof: it detects edited, removed or reordered entries, but someone who can rewrite the whole log and recompute every hash could replace it.

## Manual test checklist
1. Load the extension unpacked; confirm no errors on `chrome://extensions` and that it requests only the five permissions above.
2. Open Settings, save an invalid URL (e.g. `ftp://x`) → error. Save `http://example.org` → refused (non-local http). Save `http://127.0.0.1:5000` with a valid token → "Settings saved". Confirm the token field is cleared and shows "A token is saved (hidden)".
3. Press **Test connection** → "Connection OK". With a wrong token → "token rejected by server".
4. Press **Sync now** in the popup → extensions listed with risk badges; the server's inventory page shows this device.
5. Disable then re-enable an extension → a new sync happens and the log grows.
6. Add an installed extension to the server's block list and sync → a "Blocked extension" notification; stop the server and sync again → badge shows `!`, but the blocked warning still appears once (24-hour de-duplication).
7. Right-click a link → **Check this link with ExtensionGuard** → notification with the verdict; non-http(s) links are rejected.
8. Settings → **Export as JSON Lines**; confirm the file has no token. Edit one stored log entry in DevTools (Application → Storage) and reload Settings → `BROKEN at entry N`.
9. Stop the server and press **Sync now** → status shows "server unreachable" and the badge shows `!`.


## Check this page (popup)

Open the popup on any http(s) page and press **Check this page**. Nothing is sent until you press it. The popup shows exactly what is sent: the page's scheme, host and path only (never the query string, fragment, cookies or page content). The server compares the address with known brands and scores it; it does not fetch the page.

Verified in Chromium (Playwright, unpacked): the extension loads, the popup checks a look-alike (`paypa1-login.com`, High), a normal site (Low), an admin-blocked domain (Blocked) and refuses `chrome://` pages, and **Sync now** works against a local server. Please repeat once in your own Chrome after loading the folder from `chrome://extensions` (Developer mode, Load unpacked).
