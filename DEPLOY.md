# Deploying ExtensionGuard

## Docker
```
docker build -t extensionguard .
docker run -d -p 8000:8000 \
  -e FLASK_SECRET_KEY="$(python3 -c 'import secrets;print(secrets.token_hex(32))')" \
  -e SESSION_COOKIE_SECURE=1 \
  -v eg-data:/srv/extensionguard/instance \
  extensionguard
```
Put it behind HTTPS (Caddy, nginx or a platform proxy). Never expose port 8000 directly.

## Environment variables
| Variable | Purpose |
|---|---|
| FLASK_SECRET_KEY | Required in production; keeps sessions valid across restarts |
| EXTENSIONGUARD_DB | SQLite path (mount a volume) |
| EXTENSIONGUARD_DISABLE_EXTERNAL=1 | Turn off all outbound lookups (offline mode) |
| EXTENSIONGUARD_REQUIRE_LOGIN=1 | Require sign-in for all tools |
| VIRUSTOTAL_API_KEY, HIBP_API_KEY, LEAKCHECK_API_KEY | Optional reputation and breach providers. Breach checks query every configured provider and merge the answers; each key adds coverage. |
| EXTENSIONGUARD_WATCH_INTERVAL_HOURS | Enable scheduled domain-watch scans |

## First admin
`python manage.py` (see README) creates the first administrator; use a 12+ character password.

## Before going public
- Run behind HTTPS and keep SESSION_COOKIE_SECURE on.
- Back up the `instance/` volume (SQLite file).
- Rate limits are per process and in memory; keep one worker or put limits at the proxy.
- Outbound access: the app needs HTTPS to Cloudflare DNS, RDAP servers, Google (extension download), and your enabled feeds.
