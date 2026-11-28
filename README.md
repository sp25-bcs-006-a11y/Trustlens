# ExtensionGuard – Browser Extension Permission Risk Analyzer

ExtensionGuard is a local Flask app for reviewing Chrome Manifest V3 extension permissions, suspicious website URLs, password strength, and email phishing signals. It uses transparent rules and selected public signals to support a review; it does not prove that software, messages, or websites are malicious, authentic, or safe.

## Run locally on Windows

From the project directory:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

Open <http://127.0.0.1:5000>. The Flask development server is intended for local demonstrations, not production deployment.

To enable optional VirusTotal domain reputation, set `VIRUSTOTAL_API_KEY` before starting the app. No VirusTotal request is made when this setting is absent.

## Features

### Extension analyzer

- Accepts a Manifest V3 JSON upload (maximum 1 MB) or a manually entered permission list.
- Validates and scores required permissions, displays optional permissions separately, and provides recommendations.
- Classifies each permission as Expected, Plausible, or Unexpected against one of 14 purpose profiles, with a reason and a count of permissions that appear unnecessary. This is a declared-category heuristic, not a review of extension behavior.
- Loads named permission combinations and purpose profiles from `data/combination_rules.json` and `data/purpose_profiles.json`. MITRE ATT&CK badges are indicative mappings, not claims that the extension performed those techniques.
- Assesses up to ten unique hosts referenced by host permissions, content scripts, external connections, exposed resources, homepage, or update URL. It applies the website checker's offline URL heuristics and, when configured, checks eligible hostnames against threat feeds.
- Combines the permission-only score with the highest referenced-domain score (70% permission score / 30% domain score, never below the permission-only score). A threat-feed match raises the combined score to at least 61 and creates a critical alert.
- Generates an in-memory PDF report.
- Does not execute extension code or save uploaded manifests or contents.
- `high_risk.json` is 100/High: its 90 permission points receive 27 combination points (15 for sensitive-data plus broad-host access and 12 for history/tabs plus broad hosts), producing an uncapped 117 that is capped at 100.

The combination and purpose JSON files are validated at import; malformed files stop startup with a clear error. To edit them, preserve the documented fields and JSON types. Purpose profiles define labels, inference keywords, expected/plausible permissions, and whether host access is relevant. Additions should remain heuristic and should not be treated as evidence of code behavior.

The optional `PermissionJudgement` interface in `analyzer.py` is disabled unless `EXTENSIONGUARD_LLM_JUDGEMENT=1` and a hook is explicitly supplied to `analyze_manifest`. A hook receives only permission names and the manifest description, never the manifest source or uploaded file. No model provider is bundled or called by default.

### Website checker

- Checks URL characteristics including unencrypted HTTP, credentials in the address, IP hosts, Punycode, unusual ports, suspicious sign-in/payment wording, redirects, and possible brand impersonation.
- Performs best-effort public DNS, TLS certificate, and RDAP registration checks. VirusTotal reputation is optional.
- Optional threat feeds include Google Safe Browsing, URLhaus, OpenPhish, PhishTank, and VirusTotal. Email checks require explicit online-check consent; extension checks send only eligible hostnames (and a synthetic root URL where a provider requires a URL). External requests can be disabled globally.
- Feed matching reports whether a result was an exact URL or a dedicated-host match. Shared hosting suffixes are listed in `data/shared_hosts.txt`; hostname-only matches are suppressed for those platforms, and OpenPhish requires an exact URL or an explicit feed root entry there.
- Safe Browsing and URLhaus omit URL query strings by default; `EXTENSIONGUARD_FEED_SEND_QUERY=1` opts in to sending them. OpenPhish's 12-hour feed is stored in an indexed SQLite table and matched locally.
- Follows redirect chains only for the known shortener domains in `website_analyzer.py` (including bit.ly, tinyurl.com, cutt.ly, shorturl.at, tiny.cc, and rb.gy). Each hop is resolved and restricted to public IP addresses. It uses HEAD requests, falling back to a Range-limited GET with at most 64 response bytes when HEAD is rejected. It does not download or inspect page content.
- Re-analyzes a completed redirect chain's final URL and combines its URL heuristics with the shortener result. The checker displays sanitized redirect URLs without credentials, query strings, or fragments.

DNS and RDAP lookups disclose the domain to Cloudflare and the appropriate public registry. VirusTotal receives the domain only when configured. For redirect following, the app contacts the shortener and each public redirect destination to obtain redirect headers; credentials are not included in those requests. Do not submit a URL whose query string contains information you do not want sent to its destination.

### Password checker

- Estimates strength from length, character variety, common-password matches, repeated blocks, sequences, dates, and a rough entropy calculation.
- Uses the bundled 500-entry candidate list in `data/common_passwords.txt`; it is a small heuristic corpus, not a complete password dictionary or breach database.
- The optional Have I Been Pwned range lookup sends only the first five characters of a locally computed SHA-1 hash over HTTPS. The password and full hash are not sent. The provider still observes the request prefix, IP address, and request time.
- Includes browser-side password and passphrase generators using the Web Crypto API. Generated values are not submitted to the app.
- The submitted password is processed in memory only. It is not echoed in the result, saved to history, or written to application logs.

Strength and entropy are estimates, not guarantees. A password not found by the optional breach lookup may still have been exposed elsewhere. Disable external lookups with `EXTENSIONGUARD_DISABLE_EXTERNAL=1`.

### Email phishing analyzer

- Accepts pasted message source or an `.eml` file up to 1 MB.
- Reviews sender and Return-Path identity, available SPF/DKIM/DMARC results, wording and subject formatting, displayed-link mismatches, and up to 20 HTTP/HTTPS links.
- Checks up to 20 attachment names and declared content types for risky extensions and mismatches, and computes each attachment's SHA-256 in memory. It does not classify attachment contents, save them, or execute them; displayed filenames are truncated to 80 characters.
- Uses the website checker's offline URL heuristics for link hosts only. It does not open links, perform DNS/TLS/RDAP requests for message links, or contact reputation services.
- Does not echo the full message or retain message/header/body data. History stores only the fixed subject `Email analysis`, score, risk level, finding counts, finding titles, and compact critical alerts (hostname/item plus finding title). Sender domains are deliberately not used as history subjects, because even a domain may disclose private correspondence.
- Phishing wording is loaded from `data/phishing_phrases.txt`; wording-based points are capped at 25 so those signals alone cannot reach High risk.
- The email page can load only the three synthetic, server-side-whitelisted examples in `samples/emails/`: `legitimate.eml`, `suspicious.eml`, and `phishing.eml`.

Email authentication headers can be missing, forged, or incomplete. Sender and link heuristics can produce false positives or miss phishing, so verify unexpected requests through another trusted channel.

### Unified dashboard

- `/dashboard` summarizes scan totals, average score, counts by tool/risk level, daily activity, and recent scans. Tool and risk-level counts link to the corresponding filtered history view.
- The security posture card counts High-risk scans during the last seven days (also honoring a selected tool) and shows the most frequently recorded finding among those High-risk scans. The separate Top findings list counts each finding at most once per scan across the selected tool and period and shows the top five. Highest-risk scans are the five largest scores in that same selection.
- A separate critical-alert count and recent list covers threat-feed matches from extension and email scans during the last seven days, independent of dashboard filters. Alerts link to their compact history details.
- Filters cover all four tools and 7-, 30-, or 90-day periods. Scores are tool-specific and should not be interpreted as a shared probability.
- Provides aggregate CSV and PDF exports with posture, top-finding, and highest-risk summaries alongside recent compact scan rows; neither export includes password values or email message contents.

### Local scan history

- Stores an extension name, website hostname, or fixed password/email label with score, risk level, timestamp, and a compact summary. Extension/email critical alerts retain only the hostname/item label and finding title—never full URLs, queries, or attachment hashes.
- Does not store complete manifests, uploaded email contents, passwords, website query strings, URL credentials, or fragments.
- Includes filtering, pagination, details, delete/clear, history CSV export, dashboard aggregates, and spreadsheet formula-injection protection in CSV cells.
- Password history omits Low-severity/positive findings, including length-only feedback. On startup, schema version 2 removes legacy password finding titles because earlier summaries did not retain severity metadata.
- History is local SQLite data and has no authentication or encryption layer; protect access to the machine and database file.

## Routes

| Route | Purpose |
|---|---|
| `/` | Security workspace |
| `/tools/extension-analyzer` | Extension analyzer |
| `/tools/website-checker` | Website checker |
| `/tools/password-checker` | Local password strength checker and optional breach lookup |
| `/tools/email-analyzer` | Offline email phishing signal review |
| `/tools/email-analyzer?sample=legitimate` | Load a whitelisted synthetic email sample (also `suspicious` or `phishing`) |
| `/tools/lookalike-checker` | Look-alike (typosquat / homoglyph / subdomain trick) site check |
| `/tools/store-reputation` | Chrome Web Store upkeep and trust signals (users, last update, publisher changes) |
| `/tools/breach-checker` | "Am I pwned?" email breach lookup (consent required, nothing stored) |
| `/login`, `/logout`, `/account/password` | Sign in, sign out, change password |
| `/admin/domains` | Domain watch: look-alikes of your domains (administrator) |
| `/admin`, `/admin/lists`, `/admin/users`, `/admin/tokens`, `/admin/inventory`, `/admin/events`, `/admin/audit` | Admin area (administrator role) |
| `/api/v1/inventory`, `/api/v1/check-url`, `/api/v1/policy` | Bearer-token API used by the companion extension |
| `/dashboard` | Filterable scan aggregates and recent history |
| `/dashboard/export.csv` | Dashboard aggregate CSV export |
| `/dashboard/report.pdf` | Dashboard summary PDF export |
| `/history` | Filterable scan history |
| `/history/<id>` | Stored scan summary |
| `/history/export.csv` | CSV export |
| `/history/<id>/delete` | Delete one scan (POST + CSRF token) |
| `/history/clear` | Clear history (POST + CSRF token) |
| `/tools/extension-analyzer/report` | PDF report download (POST + CSRF token) |

Compatibility aliases remain available: `/analyze`, `/website-analyzer`, and `/report`. All POST forms, including the compatibility routes, require a valid session CSRF token.

## Configuration

| Environment variable | Default | Description |
|---|---|---|
| `EXTENSIONGUARD_DB` | `instance/extensionguard.db` | SQLite database path; the parent folder is created automatically. Relative paths are resolved from the process working directory. |
| `FLASK_SECRET_KEY` | Random per process | Flask session signing key. Set a stable secret for sessions that must survive restarts. |
| `FLASK_COOKIE_SECURE` | `false` | Set to `1`, `true`, `yes`, or `on` when serving over HTTPS. Do not enable for plain HTTP local testing. |
| `EXTENSIONGUARD_ANALYSIS_RATE_LIMIT` | `30` | Maximum extension, password, email, and PDF analysis POST requests per client IP per minute. |
| `EXTENSIONGUARD_WEBSITE_RATE_LIMIT` | `10` | Maximum website-check POST requests per client IP per minute. |
| `EXTENSIONGUARD_DISABLE_EXTERNAL` | `false` | Set to `1`, `true`, `yes`, or `on` to disable external threat-feed, DNS/TLS/RDAP, VirusTotal, and Have I Been Pwned requests. Current cached results may still be read. |
| `EXTENSIONGUARD_FEED_SEND_QUERY` | `false` | Set to `1`, `true`, `yes`, or `on` to include query strings in URLs sent to Google Safe Browsing and URLhaus. Fragments and credentials are always removed. |
| `EXTENSIONGUARD_LLM_JUDGEMENT` | `false` | Enables the optional permission-judgment hook only when a hook implementation is explicitly provided. |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Unset | Enables Google Safe Browsing lookups. Safe Browsing v4 is non-commercial. |
| `URLHAUS_AUTH_KEY` | Unset | Enables URLhaus lookups. Follow current Auth-Key and usage terms. |
| `EXTENSIONGUARD_OPENPHISH_ENABLED` | On | The OpenPhish community feed needs no key and is on by default. Set to `0` to turn it off. Its terms restrict commercial use. |
| `PHISHTANK_API_KEY` | Unset | Enables PhishTank URL checks. |
| `HIBP_API_KEY` | Unset | Use Have I Been Pwned (paid key) for the email breach check. Without it the free XposedOrNot service is used. |
| `EXTENSIONGUARD_WATCH_INTERVAL_HOURS` | `0` (off) | Run a background domain-watch scan every N hours (one loop per process; with several workers prefer `python manage.py scan-domains` from cron). |
| `EXTENSIONGUARD_REQUIRE_LOGIN` | `false` | Require sign-in for every page, not only `/admin`. |
| `EXTENSIONGUARD_ENABLE_SANDBOX` | `false` | Enable the optional look-alike screenshot comparison. Needs Playwright and Pillow (see `requirements-optional.txt`). |
| `EXTENSIONGUARD_LOGIN_RATE_LIMIT` | `10` | Sign-in attempts per client IP per minute. |
| `EXTENSIONGUARD_API_RATE_LIMIT` | `120` | API requests per client IP per minute. |
| `VIRUSTOTAL_API_KEY` | Unset | Enables optional VirusTotal domain reputation lookup. Queried indicators may be retained by VirusTotal. |

The in-memory rate limiter is per process and is disabled in tests unless `app.config["ENABLE_RATE_LIMITING"]` is enabled. The 30-request analysis limit is shared by extension, password, email, and PDF analysis routes; website checks use their separate 10-request limit. Production deployments with multiple workers need a shared rate-limit store. Do not expose the Flask development server directly to the internet.

## Scoring and limitations

Extension permission-only scores are based on declared required permissions. Low API permissions score 5, Medium 15, and High 25; host access scores 5–25 depending on scope. Named permission combinations, manifest signals, and purpose mismatch/bonus are also included; that score is capped at 100. Optional permissions are not counted. For up to ten distinct referenced hosts, the highest offline/feed domain score is combined as `max(permission score, round(0.70 × permission score + 0.30 × highest domain score))`, capped at 100. A listed feed match applies a minimum combined score of 61. Non-VirusTotal feed points are 65 per distinct provider, capped at 80; VirusTotal contributes 65 for malicious and 20 for suspicious results. A feed listing is a critical alert, not proof of malicious activity.

Current sample-manifest results (score / level): `low_risk.json` 10/Low; `medium_risk.json` 35/Medium; `high_risk.json` 100/High; `manifest_signals.json` 100/High; `session_stealer.json` 100/High; `note_taking_overreach.json` 100/High. For `high_risk.json`, the 90-point permission subtotal plus 27 combination points yields 117 before the 100-point cap.

Combination rules and purpose profiles are editable JSON inputs, loaded and validated at import. To add a combination, use an existing rule's fields and provide a short description plus an indicative ATT&CK tag/name. Purpose profiles must define `label`, `keywords`, `expected_permissions`, `plausible_permissions`, and `expected_host_access`. The app intentionally keeps unknown permission names Unclassified.

Website scores combine URL heuristics and available live signals, including certificate verification, recent registration, VirusTotal reports, and the final URL heuristics for followed short links. A known shortener alone adds only a small informational score. DNS or service failures are not treated as proof of safety. Brand matching is limited to a curated list, recent registration is not proof of fraud, and heuristics may produce false positives or miss malicious sites. Redirect following is limited to five hops, known shortener hosts, public IPs, standard HTTP/HTTPS ports, and a four-second time budget per hop. Redirect protections cannot guarantee that a destination is safe.

Email results are limited to the supported headers, phrase checks, 20 first links, and 20 attachment metadata records. Email feed points use the same provider weights; a listed link or cached attachment hash produces a high-risk result and a compact critical alert. Online email-link checks require consent and are limited to ten URLs; remaining links and attachment fingerprints use local cached data only. URL analysis is otherwise offline and does not establish that a site is live or malicious. Password estimates depend on a small bundled list and simple patterns; generated passwords are only displayed in the browser and should be stored in a trusted password manager.

OpenPhish matching uses exact canonical URLs (query parameter order is ignored), explicit feed-root entries, or exact registrable hosts. The shared-host list is editable but not a complete Public Suffix List; unusual public suffixes and newly popular hosting platforms can still affect dedicated-host classification. A missing feed match never establishes safety.

Neither analyzer reviews extension source code or website page content. Low risk does not guarantee safety or authenticity.

## Security design

- Every POST route, including the password and email analyzers, checks a random token stored in Flask's signed session using constant-time comparison.
- Session cookies are HttpOnly and SameSite=Lax; the Secure flag is configurable for HTTPS.
- Analysis POST routes use configurable per-process sliding-window limits: 30/minute by default for extension, password, email, and PDF analysis; 10/minute for website checks.
- Stale rate-limit windows are purged when the in-memory key map grows beyond 1,000 entries. The limiter remains process-local; multi-worker deployments need shared storage.
- Response headers include a same-origin Content Security Policy, frame/content/referrer protections, Permissions-Policy, and Cross-Origin-Opener-Policy. Bootstrap 5.3.3 and Bootstrap Icons 1.11.3 assets are served locally from `static/vendor/`; no inline styles/scripts are required by the templates.
- Compact scan history is stored using SQLite parameterized queries. It records combined verdict scores and only host/finding-title critical alert summaries; it never stores the uploaded manifest, email content, full URLs, or hashes. History-write errors are logged as warnings and do not prevent analysis.
- Safe Browsing and URLhaus receive URL paths without query strings by default; query transmission requires `EXTENSIONGUARD_FEED_SEND_QUERY=1`. PhishTank may receive a sanitized full URL including its query when enabled. OpenPhish is downloaded to the local indexed `feed_openphish` table and refreshed atomically with a 12-hour TTL.
- Rotating one-line JSON logs are written to `logs/app.log`. Logs contain event, method/path/status or tool metadata only; they do not include form data, full URLs, query strings, passwords, uploaded contents, or manifests.
- Short-link requests are made only after public DNS resolution and are pinned to resolved public IPs; the DNS check is repeated for every redirect hop to reduce DNS-rebinding/SSRF risk. Requests do not send cookies or download page content.
- Email parsing is local and bounded to 1 MB; attachment handling is capped at 20, and attachment bytes are used only for in-memory SHA-256 calculation. Filenames, content types, and hashes appear in the response but are not persisted. Only compact counts and finding titles enter scan history. Link analysis calls only the offline URL heuristic and does not resolve or fetch message links.
- Passwords are not retained in history or logs. If a user opts into Have I Been Pwned, only a five-character SHA-1 prefix is sent; disabling external lookups turns off both that lookup and VirusTotal.
- Dashboard charts use local history only. Top findings are based on recorded titles, not a standardized cross-tool severity scale; score rankings likewise compare tool-specific scores. CSV formula-like cells are prefixed to reduce spreadsheet formula injection; exported reports remain sensitive local files.
- Extension checks do not connect to manifest-referenced hosts. They run local URL heuristics and send only eligible hostnames (or a synthetic HTTPS root URL for URL-based feeds) to configured providers. At most ten distinct hosts are checked; reserved, private, or invalid hostnames are not sent externally. Feed/cache availability and provider coverage are incomplete.
- `.gitignore` excludes the runtime `instance/` database and `logs/` files, as well as Python caches and `.venv/`; the local database and log are runtime data, not distributable source files.

These controls are a foundation for a local project, not a substitute for deployment review, authentication, process-wide shared rate limiting, database access controls, or security monitoring.

## Tests

Run the complete test suite:

```powershell
python -m unittest discover -s tests -v
```

Network-dependent behavior is mocked in tests.

## Manual verification checklist

1. Upload `samples/manifest_signals.json`; confirm the permission report and referenced-domain section render, and reserved `.invalid` hosts are not sent to providers.
2. With a configured provider, scan a manifest referencing a host known to be listed in that feed; confirm the combined score is at least 61 and the critical alert contains only the hostname and finding title.
3. Set `EXTENSIONGUARD_DISABLE_EXTERNAL=1`, restart, and repeat with an eligible host; confirm no external requests are made (current local cache entries may still appear).
4. Open `/dashboard`; verify the critical-alert count/list shows recent extension and email matches and each View link opens stored compact history.
5. Submit a synthetic phishing email with the online-check box cleared and verify the link results are local-only; inspect history for absence of the message, query strings, and attachment hashes.

## Project layout

```text
BrowserExtensionRiskAnalyzer/
├── .gitignore                     Excludes runtime databases, logs, caches, and the virtual environment
├── app.py                         Flask routes, security controls, logging, PDF generation/exports
├── analyzer.py                    Manifest validation and permission scoring
├── database.py                    SQLite history schema and query functions
├── email_analyzer.py              Offline email phishing signals and link heuristics
├── password_checker.py            Local password estimates and optional HIBP lookup
├── risk_engine.py                 Shared bounded feed scoring and combined verdicts
├── risk_rules.py                  Permission rules and validated JSON rule loaders
├── website_analyzer.py            URL heuristics, public checks, safe redirect following
├── threat_feeds.py                 Optional provider adapters and indexed local feed matching
├── data/
│   ├── common_passwords.txt       Small local weak-password candidate list
│   ├── phishing_phrases.txt       Email subject/body signal phrases
│   ├── combination_rules.json     Named permission combinations and indicative ATT&CK mappings
│   ├── purpose_profiles.json      Editable purpose inference and permission-fit profiles
│   └── shared_hosts.txt           Shared-host suffixes excluded from hostname-only matches
├── samples/
│   ├── high_risk.json             High-risk extension example (100/High)
│   ├── low_risk.json              Low-risk extension example (10/Low)
│   ├── medium_risk.json           Medium-risk extension example (35/Medium)
│   ├── manifest_signals.json      Broad manifest-surface example (100/High)
│   ├── session_stealer.json       Synthetic session-risk example (100/High)
│   ├── note_taking_overreach.json Synthetic notes overreach example (100/High)
│   └── emails/                    Three synthetic whitelisted email samples
├── templates/                      Flask/Jinja pages, including email/password/dashboard
├── static/
│   ├── css/                        Application styles
│   ├── data/                       Browser-side passphrase wordlist
│   ├── js/                         Local interactions and form behavior
│   └── vendor/                     Self-hosted Bootstrap and Bootstrap Icons
└── tests/                          Unit and Flask route tests, including risk-engine tests
```

`instance/` and `logs/` are created at runtime and ignored by version control; do not include their generated database or log files in a source distribution.



## Phase 4: look-alike detection, administration and companion extension

**Look-alike checker.** Compares a domain with `data/protected_sites.json` (48 editable brands, including Pakistani banks and services) for subdomain tricks, other-TLD copies, look-alike characters (`paypa1`, `rnicrosoft`), typos, hyphen tricks and combosquatting (`paypal-login`). Legitimate regional domains such as `google.com.pk` are not flagged. Results are indicators, not proof.

**Accounts and admin.** There is no default account. Create one on the server:

```
python manage.py create-admin
python manage.py create-user <name> --role viewer
python manage.py reset-password <name>
python manage.py verify-audit
```

Passwords are hashed with scrypt, need 12+ characters, and five failures lock the account for 15 minutes. Sessions end after 30 minutes idle and are rotated on sign-in. A block-list entry forces a High result; an allow-list entry caps heuristic scores at 30 but never hides a threat-feed listing. The audit log is hash-chained, so editing or deleting rows is detected.

**Companion extension.** Folder `companion_extension/` (Manifest V3, least privilege). Create a token under Admin > API tokens, paste it into the extension options with your server address, and it reports installed extensions. First sync is a baseline; later permission increases raise alerts. It is untested in a live Chrome here, so use `companion_extension/README.md` as a checklist.

**Limits.** Heuristics can miss new or well-made fakes and can flag odd but legitimate domains. The sandbox is optional and only compares a hash. Sessions and rate limits are per process.

## Realism upgrades (Phase 4B)

- **Website checker:** now scores look-alike brands (including `g00gle`, `paypa1-login`, `login.microsoftonline.com.evil.ru`), abuse-prone endings, scam wording, random-looking or hyphen-stuffed names, brand names in the path, very long or heavily encoded URLs, and direct downloads of risky file types. Legitimate regional domains such as `google.com.pk` stay Low.
- **Extension analyzer:** besides `manifest.json` it accepts a `.zip` or `.crx` package (up to 8 MB) and statically scans the code without running it: cookie/password/keystroke access plus network code, known exfiltration channels (Telegram/Discord webhooks, paste sites, tunnels), eval of decoded or downloaded text, obfuscation, miners, raw IPs and bundled executables. Code findings add up to 60 points to the combined score. Archives are checked for size, file count and compression ratio before reading.
- **Email analyzer:** adds business-email-compromise wording (gift cards, wire/bank changes, secrecy), prize and inheritance scams, requests for OTP/ID/card data, account-suspension threats, macro and QR lures, hidden characters, sender names that claim a brand, sender domains that imitate a brand, and abuse-prone sender endings.
- **Email breach check:** looks an address up in public breach records. It needs a tick-box confirming the address is yours, sends it only to the chosen provider, and never stores or logs it. Only breach names, dates and data types are shown. The provider calls could not be tested against the live services in the build environment; they are unit-tested with simulated responses, so try it once with your own address.

## Chunk updates: email upload, popup page check, store reputation

- **Email input:** tabbed Paste / Upload `.eml` with drag and drop, a paste-from-clipboard button and a short guide for getting the raw email from Gmail, Outlook and Yahoo. Outlook `.msg` is not supported.
- **Popup "Check this page":** see `companion_extension/README.md`. Verified in Chromium.
- **Store reputation:** Google has no public API, so the live lookup reads the public listing page best-effort (JSON-LD, meta tags and text patterns). It could not be tested against the live page in the build environment; the parser is tested on a representative sample. If the layout is not recognised the tool says so and offers a manual form (type the users, last-updated date and publisher from the store page). Scoring rules: very few users, no update for 1-2+ years, poor ratings, publisher not shown, publisher changed since the last check, user count collapsing, and listing not found.

### Domain watch

Admin > Domain watch. Add up to 20 of your own domains. A scan generates about 100-300 likely look-alikes (look-alike characters, swapped or missing letters, hyphens, other endings, bait words such as `-login` or `-secure`), checks which now exist in DNS, optionally checks crt.sh for a certificate issued in the last 30 days, scores each with the look-alike engine and lists them. From the list an administrator can **Block** (adds a domain block-list entry, recorded in the audit log) or **Dismiss**. Run it manually, with `EXTENSIONGUARD_WATCH_INTERVAL_HOURS`, or `python manage.py scan-domains` from cron.

Honest limits: it finds look-alikes that *exist in DNS*, not every registration (a paid domain-registration feed would be needed for that); a domain that exists is not necessarily malicious (some will be harmless or defensive registrations); it only tries generated variants, so a creative impersonation can be missed. DNS and crt.sh could not be tested live in the build environment, so the logic is covered by tests with simulated answers; run one scan on your own domain to confirm.

## Unified website review (Chunk B)
The Website checker now runs one staged review: (1) address and short-link check, (2) server DNS/HTTPS, (3) threat databases (Safe Browsing, URLhaus, OpenPhish, PhishTank, VirusTotal), (4) domain authenticity (brand look-alikes, domain age), (5) a page crawler (`content_analyzer.py`) that reads the page and up to three same-site pages (no JavaScript executed, public addresses only, 512 KB cap) for credential forms posting to other sites, brand impersonation, scam wording, hidden frames and obfuscated scripts. `website_review.py` combines them into a trust score (100 minus risk) with a confidence level showing how many steps could run. The separate Look-alike checker is folded in (its route still works).

## Paste an extension ID (Chunk A)
The Extension analyzer can take a Chrome Web Store link or 32-character ID. It downloads the package from Google's update service (clients2.google.com only), scans the code, and an authenticity toggle verifies the package key matches the ID. Needs internet; disabled by EXTENSIONGUARD_DISABLE_EXTERNAL=1.

## Latest additions
- `/check` ("Check anything"): one box; links/domains get the website review, email addresses get the breach check (with consent).
- Trust score now needs positive evidence; unknown sites show as "Unverified". Plain-language headline and next step on every website result; comparison with the previous check; print/save as PDF; light/dark theme.
- Companion popup: "Analyze in ExtensionGuard" per installed extension (opens `/tools/extension-analyzer?ext=<id>`).
- `evaluation/evaluate.py --csv file.csv` and `evaluation/build_dataset.py` for a real-world test set.
- Deployment: `Dockerfile`, `DEPLOY.md`.

## QA sweep (latest)
Fuzzed every route with hostile and odd input, load-tested the parsers against adversarial text, and ran a Chromium pass over all pages at desktop and phone width. Fixes are covered by `tests/test_regressions.py`. Full suite: 251 tests.

## Extension evidence (latest)
- Data-flow check in the code scan: sensitive data read (cookies, passwords, form data, history, page text…) in the same file as a send to a server the extension does not declare as its own.
- Version diffing (`version_diff.py`): each analysed extension id is stored; later checks show what an update added (permissions, site access, new third-party servers, same version with different code).
- Feature extraction (`extension_signals.py`), dataset collector and evaluation/model tool (`evaluation/extensions/`), and an optional learned estimate (`extension_model.py`, `data/extension_model.json`). No model ships with the project: train it on real data (see `evaluation/extensions/README.md`).

## Extension risk model (access vs. risk)

The extension analyzer reports two separate things:

- **Access level** (Minimal / Limited / Broad / Very high): what the extension *can* do, from permissions alone. A VPN legitimately has Very high access.
- **Risk** (Low / Medium / High, 0-100): how likely it is to hurt you. `risk_assessment.py` starts from access, discounts permissions that fit the extension's purpose (scaled by how sure we are of that purpose), then adds evidence: package code findings, data flow, version changes, referenced-domain reputation and the store record.

Floors apply: VPN/proxy, password manager and crypto wallet categories are never Low when access is high ("trust required"); data-flow exfiltration, known exfil hosts and miners force High. Every result lists what moved the score, a confidence level, and what could not be verified. The weights are hand-tuned (see `tests/test_risk_assessment.py` for the calibration scenarios), not learned from real data.

## Email breach check: providers

`breach_checker.py` queries every configured provider in parallel and merges the answers by breach name (a breach reported by two or more is marked "confirmed"). If one provider is blocked, rate-limited or rejects its key, the rest still answer and the page names the one that failed; an error is shown only if all fail.

| Provider | Needs | Notes |
|---|---|---|
| XposedOrNot | nothing | free, rate-limited per network |
| LeakCheck | nothing (public) or `LEAKCHECK_API_KEY` | key gives full source detail |
| Have I Been Pwned | `HIBP_API_KEY` (paid) | broadest coverage |
| Demo data | address `anyone@demo.test` | works offline, for presentations |

Complete answers are cached in memory for 24 hours (keyed by a SHA-256 hash of the address). The live providers could not be called from the development sandbox, so they are tested with simulated responses only; check each one once from a connected machine.

### If a breach service keeps failing

Use **Test connection to breach services** on the breach page: it probes each service from your server and shows the HTTP status. The client retries transient errors, retries a 403 once with a browser-style User-Agent, spaces requests (the free XposedOrNot tier allows 2 per second and 25 per hour per IP; a found result uses two requests), and pauses a service for 15 minutes after a rate limit so quota is not wasted. `BREACH_EXTRA_PROVIDERS=hackmyip` adds an optional small third-party service (off by default; it is not vetted, so only enable it for addresses you are happy to share with it).

## Result pages and monitoring

- Every result page starts with a plain-language verdict banner (`templates/_verdict.html`: colour, icon, one sentence, one action). Numbers and details come below it.
- The extension permission table is collapsed unless the extension has three or more High-risk permissions.
- The dashboard shows a "security health" percentage for the chosen period (Low counts fully, Medium half, High zero).
- `GET /health` returns `{"status":"ok"}` (HTTP 503 if the database is unreachable) for hosting platforms and uptime monitors.
- The companion extension already lists installed extensions and re-syncs on a schedule; the server now scores them with the same context-aware risk model as the analyzer page.

### Breach check: browser fallback

If the breach service refuses this server (for example it shows a bot-check or firewall page), the error page offers **Try from my browser**. Your browser asks XposedOrNot directly (only the breach page's security policy allows this one address), posts the raw answer back, and the server parses it with the same code and sanitising as a server-side answer. A web page returned instead of data is now reported as such ("bot-check page", "firewall or block page") instead of "unexpected answer". The browser path depends on the service allowing browser requests (CORS); if it does not, the page says so.

## Design system

The interface uses one small system, defined in `static/css/style.css` (tokens first, then base, layout, header, controls, surfaces, verdict and scale, tags and tables, tool pages, home, print and motion).

- **Colour:** plum ink (`--ink`) on cool mist paper (`--paper`); grape (`--grape`) is the only action colour. Green, amber and brick red are reserved for verdicts and appear nowhere else. Dark mode redefines the same tokens (`data-bs-theme="dark"`).
- **Type:** Caladea for headlines and big numbers, Inter for the interface; both are open-licensed (OFL), subset and self-hosted in `static/fonts/` (licences in `LICENSES.txt`), so the strict content security policy still holds.
- **Structure:** flat surfaces with hairline borders, one radius scale, no gradients or decorative shadows. Every result opens with the same verdict banner (`templates/_verdict.html`) and, where a score exists, the same Low / Medium / High scale.
- **Labels:** sentence case throughout; no tracked-out capitals.

### Breach check: what real networks do

Observed on a real machine: XposedOrNot answers server-side requests with a Cloudflare bot-check page (HTTP 403), while LeakCheck answers normally. LeakCheck reports an address that is in no breach as `{"success": false, "error": "Not found"}`, which is a clean result, not a failure. The checker therefore returns whatever the reachable services found, says which service was blocked, and offers a one-click "Add results from my browser" step that asks XposedOrNot from the browser (which passes the bot check) and merges it with the server-side answers.

## Website checker: trust signals

- **Well-known sites.** A domain on `data/popular_domains.txt` earns trust evidence. The bundled list is a small starter set. For wider coverage, download a Tranco top-sites CSV and set `EXTENSIONGUARD_TOP_SITES=/path/to/top-1m.csv` (`rank,domain` per line); the closer to rank 1, the more evidence. Shared hosting (github.io, blogspot.com, sites.google.com and similar) never counts, because anyone can publish there.
- **What moved the score.** The result lists each risk and each piece of evidence with its effect on the trust score.
- **What we could not verify.** Checks that did not run (DNS, domain age, a database that timed out, an unread page) are listed. They count neither for nor against the site.
- **Cloaking check.** The page is fetched twice, once as a scanner and once like a normal browser. A password form or entirely different wording that appears only for browsers adds 15 risk points.
- No site scores above 95: no red flags is not proof of safety.

## Showing uncertainty honestly

- **Plausible range.** When checks are missing, the risk marker is drawn as a band, not a dot. The band is a documented heuristic, not a statistical interval: an unread package widens it upward by 12 and downward by 4, an unchecked store record by 6 and 2, an unknown purpose downward by 10 (a known purpose could lower the score), a guessed purpose by 5. Hard evidence (a code or feed floor) stops the low end from dropping below it. Website checks widen by 7 up and 3 down for every check that did not run.
- **"Nothing alarming, but too little was checked."** If no code, store record or purpose is known and the score is low, the result says so instead of calling it low risk.
- **Access and risk plot.** What it can do (x) against how likely it is to hurt you (y), with the plausible range as a vertical bar.
- **What it could do if misused.** Plain sentences per permission (`consequences.py`). They describe what the access allows, never what the extension does.
- **Named loading steps.** Slow forms show real stages on the button (`data-steps="A|B|C"`).

## Extension risk: reliability rules

- **The manifest alone is never High.** Without the package code, the score stops at Medium (`MANIFEST_ONLY_CEILING`). High needs code behaviour or a threat-feed match. The result says so under "What we could not verify".
- **Unknown purpose is a gap, not a verdict.** Broad permissions count at 75% when no purpose is given (`UNKNOWN_PURPOSE_WEIGHT`). A purpose that clashes with the permissions still counts in full.
- **Self-described purpose counts for less until the code is read.** The purpose discount is 70% of its usual size without code (`UNREAD_CODE_PURPOSE_DISCOUNT`).
- **Measure it.** `evaluate_risk.py` reports false alarms (safe rated High) and misses (unsafe rated Low) against labelled extensions. `eval/labels.csv` is a template with invented examples; replace them with real, labelled extensions before quoting any accuracy figure. See `eval/README.txt`.
- **Content scripts on sensitive sites.** A content script that matches a protected service (a bank, payment provider, email or major account site) adds a High manifest signal. Lookalike domains and shared hosting do not match.
- **Not yet built, and why.** A peer baseline (what typical extensions in a category request) needs a labelled sample of real manifests, which this project does not have yet. A runtime sandbox run needs real extensions to test against. Both are the next steps once you supply the data.

## Compare two extensions

`/tools/compare-extensions` scores two manifests or packages with the same checks as a single review and shows them side by side: risk, access, confidence, plausible range, permission counts, the main reasons and what each could do if misused. The verdict says which one has the lower risk score and never calls either one safe. A difference under 8 points is reported as similar.

## Threat databases

- **Works without any keys.** The OpenPhish community feed is on by default and is matched locally. It is the only database that answers out of the box.
- **Optional keys.** Google Safe Browsing (`GOOGLE_SAFE_BROWSING_API_KEY`), URLhaus (`URLHAUS_AUTH_KEY`), PhishTank (`PHISHTANK_API_KEY`) and VirusTotal (`VIRUSTOTAL_API_KEY`). Without a key they are listed once under "Not set up", not as a row of errors.
- **Clear answers.** The page says how many databases answered. A listing from any database makes the threat check High.
- **Not verified here.** These feeds could not be reached from the build sandbox, so the live responses are not tested. Run a known-bad and a known-good address on your own machine to confirm.
