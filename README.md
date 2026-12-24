# Digital Identity Risk Scanner

**GitHub repository:** https://github.com/Hassano00/DigitalIdentityRiskScanner

A Flask web app that checks an **email** against public breach records
(free XposedOrNot API, optional Have I Been Pwned support) or searches a
**username** across public platforms (OSINT: 13 curated checks plus the local
WhatsMyName dataset), then produces a 0-100 risk score, interactive analytics
and a downloadable PDF report.

The home page also includes two client-side tools: a privacy-preserving
**Password Check** (k-anonymity) and a **Browser Fingerprint** demo. When a
scan finds leaked or weak passwords, the results page offers a local strong
**Password Generator**. On phones the app can be installed as a Progressive Web
App (PWA).

## Features

### Scanning and analysis

- **Breach lookup** through XposedOrNot (free, no API key) or HIBP (paid key)
- **OSINT username search** across 13 curated public platforms plus 675 extra
  WhatsMyName sites (688 checks total; public pages only)
- **Breach analytics**: breaches by year, exposed data types, affected
  industries, password strength in leaks, plus a six-axis **Risk Radar**
- **Expandable leaked-data details**: every breach has a "Leaked data details"
  disclosure showing the exposed data classes, affected record count,
  industry, password risk, verification status, a short description of what
  happened and safe reference links (from XposedOrNot or HIBP). The fields
  are bounded, sanitised and kept with the saved scan, exports and API.
- **One-tap scan, questions afterwards**: the home page only asks for the
  identifier. Under the score, a small card asks at most two one-tap questions
  (Yes / No / Not sure) and only when they fit the result: "did you use the
  leaked password elsewhere?" appears only if passwords were leaked, the
  two-factor question only if a breach was found, and a clean scan asks
  nothing. Answers re-score the saved scan instantly (no new lookup). "Not
  sure" leaves the axis **not assessed** (faded on the radar) instead of
  looking safe. Signed-in users answer once: the answers are remembered
  (Account -> Security profile) and applied to later scans, watchlist checks and
  API scans. The old exposure checkboxes were removed because public exposure
  is detected automatically.
- **Email domain security posture**: SPF, DMARC, DKIM, MX, DNSSEC and an A-F
  grade with concrete recommendations (public DNS only)
- **Identity graph**: links the username to the profiles that were found
- **Avatar reuse detection**: perceptual hash (pHash) of public avatars, so the
  same picture on several platforms is flagged as one identity cluster
- **Infostealer and paste exposure** (opt-in consent): Hudson Rock aggregate
  counts with no credentials, IPs or computer names displayed or stored.
- **Results-page password generator**: shown only when a scan found leaked
  passwords, weak/crackable password strength or infostealer credential
  exposure. Lengths 12-24, `crypto.getRandomValues`, copy button and entropy
  note; the generated password stays in the browser and is never stored.
- **Zero-risk celebration**: a 0 / 100 result shows a short happy message and
  CSS confetti (disabled when the system requests reduced motion).
- Public Gravatar check for email scans
- Heuristic risk score (Low / Moderate / High) with a score breakdown
- Personalised recommendations and a digital-footprint list
- PDF report for every scan (includes analytics, domain posture and profiles)

### Accounts and privacy

- **One-time browser confirmation**: a signed-in user who scans an email or
  username that differs from their account's own username or registered email
  must first confirm one 6-digit code sent to the account's registered email
  (not the scanned address). Once confirmed, the browser is remembered for up
  to 180 days and later scans skip the code entirely, even for different
  targets; the same trusted browser also skips the authenticator prompt at
  login. The account's own email and username never need a code. Requires
  `SMTP_HOST`; without it the check is off. A "Forget this browser" button on
  the account page removes the trust.
- **Watchlist monitoring**: add emails/usernames, re-scan on demand or on a
  schedule, and get "new since last scan" notifications (optionally by email)
- **Active sessions** list with revoke-one / sign-out-other-devices
- **API keys** for the REST API
- **GDPR-style export** of all account data and permanent account deletion
- **Password change** and a **forgot-password / reset-link** flow
- **English / Arabic interface with full RTL layout**
- Admin dashboard with usage statistics

### Advanced home-page tools

- **Password Check**: the browser hashes the password with Web Crypto and only
  the first 5 hex characters of SHA-1 are sent to the server. The server proxies
  the Pwned Passwords range API (with `Add-Padding: true`), and the browser
  matches the remaining 35 characters locally. zxcvbn is lazy-loaded for an
  offline crack-time estimate and pattern warnings.
- **Browser Fingerprint**: browser, platform, languages, timezone, screen, CPU
  cores, GPU, canvas hash, a combined fingerprint ID and approximate public IP
  location. Everything is display-only and is not stored.

### Installable PWA

- `/manifest.webmanifest` (served as `application/manifest+json`) with local
  icons in `static/icons/`, and `/sw.js` served at the root scope with
  `Service-Worker-Allowed: /`.
- The service worker caches only same-origin `/static/` GET assets (bounded
  cache) and a static offline notice; navigations always go to the network so
  scans, account data and API responses are never cached.
- The CSP allows the worker and manifest (`worker-src 'self'; manifest-src
  'self'`). Registration is progressive: without a service worker the app works
  exactly as before.

## Breach data sources

| Provider      | Key required | Notes                                                |
|---------------|--------------|------------------------------------------------------|
| XposedOrNot   | No           | Default. Free public API, no sign-up.                |
| HIBP          | Yes (paid)   | Used automatically when a real `HIBP_API_KEY` is set. |

`BREACH_PROVIDER` can force one provider: `auto` (default), `xposedornot`, or
`hibp`. In `auto` mode a failing HIBP key falls back to XposedOrNot instead of
breaking the scan. XposedOrNot also supplies the analytics data
(`BreachMetrics`) used by the charts and the PDF.

## OSINT username search

`osint.py` combines two sources:

1. **Curated checks (13 enriched platforms)**: GitHub, Bitbucket, Docker Hub,
   Hugging Face, Keybase, SoundCloud, DeviantArt, Pastebin, Mastodon, Hacker
   News, Steam, Telegram, Stack Exchange. Some use public JSON APIs, and the
   GitHub API adds public profile metadata.
2. **WhatsMyName dataset**: the vendored copy at `data/wmn-data.json`
   (691 entries, CC BY-SA 4.0, <https://whatsmyname.app>; upstream has been
   archived since November 2026, so the dataset is kept locally and never
   fetched at runtime). Disabled (`valid: false`), malformed, and duplicate
   entries are skipped, and so are entries already covered by the curated
   checks (same platform name or host). That leaves 675 extra sites for 688
   checks in total.

How a result is decided:

- Curated status checks: HTTP 200 on a profile URL means the account exists,
  404/410 means it does not.
- A few sites return 200 for every username, so they are checked with a text
  marker instead (for example Hacker News returns `No such user.`).
- Docker Hub, Mastodon and Stack Exchange use their public JSON APIs.
- WhatsMyName entries use the dataset's positive/negative status code and body
  marker (case-insensitive). If both markers appear in one response the answer
  is ambiguous and reported as **not checked**. POST-based entries send the
  username in the documented request body. Only harmless headers (`Accept`,
  `Accept-Language`, `Content-Type`, `Origin`, `Referer`, `Cache-Control`,
  `DNT`, `TE`, `User-Agent`, `X-Requested-With`) are forwarded from the
  dataset; cookies, authorization and `Host` are never sent.
- Sites whose `strip_bad_char` rule excludes a character in the username (for
  example dots for subdomain-based blogs) are skipped, not counted as missing.
- Checks run in a bounded daemon-thread pool (80 workers) with per-request
  timeouts and an overall 15-second deadline. A single shared `ssl.SSLContext`
  and a direct `http.client` transport avoid building a new TLS stack for
  every one of the 688 checks, and avatar hashing runs under its own 8-worker
  / 8-second budget. Sites that block the request, time out or answer
  ambiguously — including anything still pending at the deadline — are
  reported as **not checked**, never as "not found", so the result is marked
  partial instead of pretending those accounts do not exist.
- Public avatars are downloaded through an SSRF-safe HTTPS fetcher
  (public-IP validation, redirect re-validation, size and content-type limits)
  and hashed with pHash; near-identical hashes are grouped.
- The 10-minute result cache and avatar cache are size-bounded so repeated or
  unusual usernames cannot grow memory without limit.

Only public pages are read. Nothing is logged in to, no private data is
accessed, and the scanned username is not stored for guest users. Results are
cached in memory for 10 minutes to avoid hammering the same platforms.

> Use this only on your own username or with permission. Mass enumeration of
> usernames is abuse and will get the IP blocked by the platforms.

## Project structure

```
app.py                       Flask application (routes, auth, admin, API, PWA files)
database.py                  SQLite connection and base schema
mailer.py                    Outgoing email
ratelimit.py                 In-memory rate limiter
scoring.py                   Risk scoring, radar and recommendations
pdf_report.py                PDF report (English and Arabic)
twofa.py                     TOTP (RFC 6238) with secrets encrypted at rest
captcha.py                   Image CAPTCHA
osint.py                     Username search (curated + WhatsMyName), avatar
                             pHash, XposedOrNot/HIBP lookups, Hudson Rock
domain_check.py              SPF / DMARC / DKIM / MX / DNSSEC posture
i18n.py                      English -> Arabic strings (server + JS UI keys)
data/wmn-data.json           Vendored WhatsMyName dataset (CC BY-SA 4.0)
templates/                   HTML templates (_body_i18n.html, _pwa_head.html)
static/i18n.js               window.DIRS_T helper (reads inert data-i18n JSON)
static/app.js                Password check + browser fingerprint, lazy zxcvbn
static/password-generator.js Results-page strong password generator (local)
static/password.js           Show/hide password toggle
static/charts.js             Chart.js charts with localized labels
static/identity-graph.js     Username identity graph (SVG)
static/ui.js                 Scroll/confirm helpers, service-worker registration
static/sw.js                 Service worker (static assets + offline notice only)
static/offline.html          Static offline page
static/manifest.webmanifest  Web app manifest
static/icons/                PWA icons (192, 512, maskable, apple-touch-icon)
static/style.css             Styles (dark theme, RTL, responsive)
static/vendor/               Chart.js, zxcvbn and Swagger UI (served locally)
static/fonts/                DejaVu fonts used by the PDF report
tests/                       pytest suite (offline, mocked network, temp database)
docs/                        Risk score methodology (English + Arabic)
requirements.txt             Runtime dependencies (installed in the Docker image)
requirements-dev.txt         Runtime + test dependencies (pytest), used by CI
How_To_Run.pdf / .docx       Step-by-step setup and running guide (companion to this README)
Dockerfile                   Production image (non-root, waitress, healthcheck)
docker-compose.yml           One-command deployment with a persistent volume
.github/workflows/           GitHub Actions CI (audit, compile, smoke import,
                             pytest, lint, security scan, Docker build)
```

## Setup

Python 3.12 is recommended (the project was tested with Python 3.12.3). A printable walkthrough for Windows is in [`How_To_Run.pdf`](How_To_Run.pdf) (editable: `How_To_Run.docx`).

```powershell
pip install -r requirements.txt          # run the app
pip install -r requirements-dev.txt      # also install pytest to run the tests
```

## Run

Generate strong secrets once and keep them stable (see the warning below):

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

PowerShell:

```powershell
$env:SECRET_KEY="<output of the command above, at least 32 characters>"
$env:ADMIN_PASSWORD="<a strong admin password, at least 10 characters>"
python app.py
```

Then open http://127.0.0.1:5000

> If signing in over plain HTTP on `127.0.0.1` does not persist, set
> `$env:SESSION_COOKIE_SECURE="0"` in the same PowerShell window before starting
> the app (local development only; keep the default `1` for HTTPS deployments).

> **Development only.** `python app.py` starts Flask's built-in development
> server. It is not designed for production traffic and must never be exposed
> to the internet. Use waitress (below) or the Docker image for any real
> deployment.

`SECRET_KEY` must be at least 32 characters and must not contain placeholder
markers such as `change-me` or `dev-only`. `ADMIN_PASSWORD` must be at least
10 characters and must not be a known default. The app refuses to start if
either check fails. Keep `SECRET_KEY` stable: it signs Flask session cookies
and keys the encryption of TOTP secrets. Changing it logs users out and makes
existing 2FA enrolments unreadable (users must re-enrol; for a locked-out
admin start once with `ADMIN_RESET_2FA=1`). Identifier hashes for the admin
"unique identities" statistic use a salt stored in the database and API keys
are plain SHA-256 hashes, so those survive a rotation.

For production, serve with waitress instead of the Flask development server:

```powershell
waitress-serve --host=127.0.0.1 --port=5000 app:app
```

### Environment variables

| Variable | Purpose |
|---|---|
| `SECRET_KEY` | **Required.** Signs Flask session cookies and keys the encryption of TOTP secrets. At least 32 random characters; weak/placeholder values are rejected at startup. Keep it stable between runs (see Setup). |
| `ADMIN_PASSWORD` | **Required.** Admin login password. At least 10 characters; known defaults are rejected at startup. |
| `SCANNER_DB` | SQLite path (default: `scans.db` next to `app.py`). |
| `HIBP_API_KEY` | Optional HIBP key. Without a real key (the 32-zero placeholder counts as unset) XposedOrNot is used. |
| `BREACH_PROVIDER` | `auto` (default), `xposedornot`, or `hibp`. |
| `ENABLE_MONITOR` | `1`/`true`/`yes` starts the background watchlist scheduler. |
| `MONITOR_INTERVAL_MINUTES` | Scheduler interval (default 60; 1440 for daily). |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM`, `SMTP_TLS` | Optional SMTP settings for watchlist alert emails and password-reset links. Without SMTP, reset links are not delivered. |
| `SESSION_DAYS` | Login session lifetime in days (default 30). |
| `TRUSTED_DEVICE_DAYS` | How long a confirmed browser stays trusted for one-time codes and 2FA (default 180 days, minimum 1). |
| `PUBLIC_BASE_URL` | Canonical base URL used in API/PDF links and password-reset links (defaults to the current request origin). |
| `RETENTION_DAYS` | Scan retention window in days (default 30). Expired scans and stale auth records are purged at startup and during monitoring. |
| `MAX_WATCHLIST` | Maximum watchlist items per account (default 20). |
| `MAX_API_KEYS` | Maximum active API keys per account (default 10). |
| `TRUST_PROXY` | `1` enables one-hop `ProxyFix` (`X-Forwarded-For`/`Proto`/`Host`) when running behind a trusted reverse proxy. Leave `0` otherwise. |
| `SESSION_COOKIE_SECURE` | Defaults to enabled. Set to `0` only for plain-HTTP local development; use HTTPS in production. |
| `WATCHLIST_BATCH_TIMEOUT` | Overall time budget in seconds for a check-all batch (default 40, minimum 5). |
| `DOMAIN_CHECK_TIMEOUT` | Overall DNS posture deadline in seconds (default 12, minimum 2). |
| `SCANNER_USER_AGENT` | User-Agent used for public OSINT requests. Set a contact URL/email for polite identification. |
| `REQUIRE_EMAIL_VERIFICATION` | `1` forces email verification; defaults to `1` when `SMTP_HOST` is set, otherwise `0`. |
| `CAPTCHA` | `1` (default) enables the image CAPTCHA on the web scan form; `0` disables it locally. |
| `PUBLIC_DEPLOYMENT` | `1` requires `SMTP_HOST` and turns on email verification and CAPTCHA. |
| `ADMIN_RESET_2FA` | Start once with `1` to clear the admin's TOTP enrolment if the authenticator is lost. |

## Watchlist and monitoring

Each account can monitor emails and usernames. A check stores a baseline and
compares later scans against it; new breach names or new profile sites generate
an in-app notification (and an email if SMTP is configured). If a check fails,
the existing baseline is left untouched so a temporary API outage never looks
like "new breaches". With `ENABLE_MONITOR=1` the scheduler runs every
`MONITOR_INTERVAL_MINUTES`. Manual check-all batches respect
`WATCHLIST_BATCH_TIMEOUT`.

Monitoring is consent-based: the infostealer/paste option is only used when the
user ticks the ownership/consent checkbox.

## Privacy centre and account security

`/account` contains the profile, password change, active sessions with revoke
controls, API keys, a JSON data export and permanent account deletion.

- Login sessions are tracked server-side; revoking a device invalidates its
  cookie immediately, and a forged cookie without a matching server-side
  session is rejected.
- Changing the password signs out all other sessions.
- The forgot-password flow (`/forgot`) always returns the same generic message,
  stores only a hash of the reset token, and links are single-use and expire
  after 30 minutes. Links are delivered by SMTP.
- Exporting data and deleting the account require the account password.
- One-time secrets such as a newly created API key are stored server-side with
  a short TTL rather than in the cookie.
- Account deletion removes the user row, scans, watchlist, notifications,
  sessions, API keys and other account records.
- Authenticator-app two-factor login (TOTP, RFC 6238) is optional and can be
  enabled from `/account`; setup shows a QR code and 10 one-time backup codes.
  TOTP secrets are stored encrypted at rest with a key derived from
  `SECRET_KEY`, backup codes are stored as password hashes, and used time steps
  and backup codes cannot be replayed. The admin can enable TOTP for `/admin`
  too. Email codes remain separate and are used for sign-up verification and
  email scans (see below).

## Security notes

- Every POST form is protected by a CSRF token; all POST bodies are checked.
- Post-login/post-action redirects only allow same-site absolute paths
  (`_safe_next` also rejects protocol-relative and backslash tricks).
- Login, admin login, password reset, scans, watchlist checks, API key use and
  credential re-checks are rate-limited in memory. Failed logins are counted per
  account **and** client IP: 5 failures lock that account for that IP for 15
  minutes, so someone else cannot lock you out of your own account from a
  different address. Failed logins are also limited per IP overall.
- Passwords are stored with Werkzeug's salted password hashes. Password length
  is capped at 128 characters, and login timing is equalised for unknown users.
- Security headers include a strict CSP (`default-src 'self'`), `X-Frame-Options:
  DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `no-store`
  caching for authenticated/dynamic pages. Scripts are only loaded from files
  (`script-src 'self'`, no `unsafe-inline`); page data and localized strings
  reach the scripts as inert JSON blocks. The CSP also limits workers and the
  manifest to the same origin (`worker-src 'self'; manifest-src 'self'`).
- Login sessions are tracked server-side and can be revoked per device; API
  keys are random `ds_…` tokens stored only as SHA-256 hashes and accepted only
  in the `X-API-Key` header (never in a query string).
- New and changed passwords are checked against Pwned Passwords through the
  same k-anonymity range API (only a 5-character SHA-1 prefix is sent). If the
  service is unreachable the check is skipped so sign-up keeps working.
- SQLite uses WAL mode, foreign keys, a busy timeout and guaranteed
  commit/rollback/close through a context-managed connection helper.
- OSINT avatar fetching and outbound requests validate hosts and redirects to
  prevent SSRF; dynamic text is HTML-escaped and never injected as raw markup.
- Hudson Rock infostealer results expose only aggregate counts and dates; no
  credentials, IP addresses or computer names are returned, cached or saved.
- OSINT breach data classes are normalised to known canonical categories so
  placeholder labels cannot inflate the risk score.

## REST API

1. Create a key in **Account -> API keys**. The key is shown once.
2. Send it only as the `X-API-Key` header. Keys are stored as SHA-256 hashes;
   query-string keys are rejected.

```bash
curl -X POST http://127.0.0.1:5000/api/v1/scan \
  -H "Content-Type: application/json" \
  -H "X-API-Key: ds_your_key_here" \
  -d '{"identifier":"test@example.com","reuse":"same","mfa":"none","threat_check":false}'
```

- `POST /api/v1/scan` starts a scan and returns JSON (score, factors,
  breaches, profiles, analytics, domain posture, radar, PDF URL).
- `GET /api/v1/scans/<id>` returns one of your saved scans.
- `GET /api/v1/scans/<id>/pdf` downloads the PDF for one of your scans; it also
  requires the `X-API-Key` header and checks ownership.
- `GET /api/openapi.json` is the OpenAPI 3 document.
- `GET /api/docs` is a local Swagger UI (Swagger assets are vendored).
- `threat_check` must be a real JSON boolean (`true`/`false`); truthy strings
  are not treated as consent.

Rate limit: 60 API requests per minute per API key (in memory), plus a
separate limit on account credential re-checks.

## Docker

```bash
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export ADMIN_PASSWORD="a-strong-admin-password"
docker compose up --build
```

The database is stored in the `scanner-data` volume at `/data/scans.db`. The
Compose file requires `SECRET_KEY` and `ADMIN_PASSWORD` (it refuses to start if
they are unset), runs the container as a non-root user with a read-only root
filesystem, drops privileges with `no-new-privileges`, and publishes the app
on `127.0.0.1` by default. Run a single container: rate limits, caches and the
watchlist scheduler are per process.
Put a TLS-terminating reverse proxy in front for
internet-facing deployments and set `TRUST_PROXY=1` only when that proxy is
trusted.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

The suite currently contains **150 tests in nine files**. It blocks network
access, uses a unique temporary SQLite database, and includes a smoke test that imports the app with a throwaway database. It covers
the app routes, security controls, TOTP, scoring, DNS parsers, OSINT
normalisation/SSRF logic, the WhatsMyName loader/matcher/deadline/cache, the
results-page password generator and zero-risk celebration, PWA
manifest/icons/service-worker routes, localization coverage (every template
and client-script string has Arabic with matching placeholders), CSP safety
(no inline scripts or event handlers), API, sessions, watchlist and admin
flows. The test fixture never touches
`scans.db`. GitHub Actions runs pip-audit, a compile check, an import smoke
check, the test suite, lint, a security scan and a Docker build on every push.

## Admin dashboard

Open http://127.0.0.1:5000/admin and sign in with `ADMIN_PASSWORD`. The
dashboard shows usage statistics with masked identifiers and hash prefixes
rather than full addresses.

## PDF notes

PDF reports are generated with reportlab and local DejaVu fonts. The report is in Arabic when the
interface is Arabic and the DejaVu font and shaping libraries are available;
otherwise it is in English. Email-domain advice may remain in English.

## Privacy

- Guests: only an HMAC hash of the identifier, its domain, and a masked label
  (for example `a***@example.com`) are stored.
- Signed-in users: their scans, including the scanned identifier, are saved in
  their private history, visible only to them. Guest scans are visible only to
  the guest session that created them.
- Username scans keep the list of public profile URLs, which are public by
  definition. Avatar URLs are public images.
- Passwords typed in the Password Check box never leave the browser and are
  never saved; only a 5-character SHA-1 prefix is proxied to the Pwned
  Passwords range API. Passwords never appear in URLs, logs or responses.
- Passwords from the results-page generator are created locally with
  `crypto.getRandomValues` and are never sent, saved or logged.
- Browser fingerprint values and the public IP lookup are display-only and are
  not stored in the database.
- Infostealer results are reduced to aggregate counts and dates; no
  credentials, IPs or computer names are kept.
- Scan results are only shown to the visitor who ran the scan or to the
  signed-in owner; PDF downloads enforce the same ownership checks.
- Exports omit password hashes and API key secrets (only key metadata is exported).
- Scans older than `RETENTION_DAYS` and stale sessions/tokens are purged
  automatically.

## Limitations and disclaimers

- **The risk score is a heuristic.** It adds weighted points for exposed data
  types, breach count, the optional self-assessment answers and a few public
  signals, then caps the result at 100. It is an indication of risk, not a
  measurement or a guarantee of safety, and the weights are not calibrated
  against real incident data. The factors, weights and level thresholds are
  explained in [`docs/risk-score-rationale.en.md`](docs/risk-score-rationale.en.md)
  (Arabic: [`docs/risk-score-rationale.md`](docs/risk-score-rationale.md)).
- **OSINT results can be wrong.** Username matches only show that a public
  profile page with that name exists. They do not prove it belongs to the same
  person, and some platforms block or rate-limit automated requests. Blocked
  checks are reported as "not checked", but a site that changes its page layout
  can still cause false positives or misses. Verify findings manually.
  WhatsMyName entries are unmaintained upstream (archived November 2026), so
  some of those 675 sites may have changed or disappeared; the scanner counts
  failures as "not checked" rather than "not found".
- **Breach data is third-party.** Results depend on the coverage and
  availability of XposedOrNot, HIBP and Hudson Rock. "No breaches found" does
  not mean an identifier was never exposed.
- **DKIM detection is limited.** DKIM selectors cannot be listed through DNS, so
  the scanner only probes a fixed list of common selectors. A domain that uses
  a custom selector can be reported as "no DKIM selector found" even though it
  signs its mail. Treat that line as a hint, not proof.
- **Other DNS checks are best-effort.** The SPF lookup count is estimated from
  the published record and does not follow every nested `include:`. DNSSEC
  validation depends on the public resolvers reachable from the server.
- **Single-worker design.** Rate limiting, caches and the watchlist scheduler
  live in process memory. They are suitable for one server process (the Docker
  image runs a single waitress process with several threads). With several
  workers or containers each one keeps its own counters, so limits are
  multiplied, and with `ENABLE_MONITOR=1` each process would start its own
  scheduler and send duplicate checks and notifications. Run exactly one
  instance with the monitor enabled, or move limits and scheduling to shared
  infrastructure (for example Redis and a separate job runner).
- **Development server.** `python app.py` uses Flask's built-in server, which is
  for local development only.

## Before deploying

- Set `SECRET_KEY` and `ADMIN_PASSWORD` to strong, unique values; never reuse
  the example commands' output in public. Treat any secret that was ever
  committed, pasted into a chat, or saved in editor settings (`.vscode/`,
  `.env`, notes) as exposed: rotate `SECRET_KEY`, `ADMIN_PASSWORD`, SMTP
  credentials and any `HIBP_API_KEY`, and keep secrets out of the project
  folder.
- Use a production server (`waitress` in the Docker image), not the Flask
  development server.
- Serve over HTTPS and keep `SESSION_COOKIE_SECURE=1` (the default).
- Configure `PUBLIC_BASE_URL` and SMTP if you want working reset links and
  alert emails behind a proxy.
- Leave `TRUST_PROXY=0` unless the app is behind a trusted reverse proxy, and
  configure that proxy to overwrite forwarded headers.
- Rate limiting, caches and the scheduler are in-memory, reset on restart and
  assume a single worker (see "Limitations and disclaimers"). Do not scale the
  container horizontally with `ENABLE_MONITOR=1`.
- Nothing in this project sends test emails or probes "forgot password" pages;
  all checks use public pages and documented APIs only.

### Admin controls

From `/admin` the administrator can disable or enable accounts, unlock them, sign them out, revoke their API keys, delete them, and purge expired data. Deleting and purging ask for the admin password again. Admin sessions are checked server-side, expire after 30 minutes, and only one is active at a time. Admin actions are recorded in an activity log.

### Email verification

When `SMTP_HOST` is set (or `REQUIRE_EMAIL_VERIFICATION=1`), new accounts need a 6-digit code sent by email (10 minutes, 5 attempts), and each email can register one account. Without it, registration is not verified.

### Email ownership and passwords

With verification on, scanning an email needs a code sent to it (username scans do not). The API accepts only the key owner's verified email. Existing accounts can verify from the account page. New passwords need letters and numbers.

When `SMTP_HOST` is configured, a signed-in user who scans an email or username that differs from their account's own username or registered email must first enter a 6-digit code sent to the account's registered email. Confirmation is **once per browser, not once per identifier**: a successful code creates a trusted-browser record (`trusted_devices`, valid for `TRUSTED_DEVICE_DAYS`, default 180) and an HttpOnly cookie, so later scans skip the email code entirely, even for different targets, and logging in from the same browser skips the authenticator prompt too. The same trust is granted when a code is confirmed at login (TOTP), sign-up email verification, account email verification or 2FA enrolment. The account's own username and registered email never need this code. If the account has no registered email, the scan form asks the user to add and verify one on the account page first. A different browser or a different account is never trusted; account deletion clears all records, password reset revokes every trusted browser, and "Forget this browser" on `/account` (or `/account/trusted-device/forget`) restores the code and 2FA prompts immediately. When `SMTP_HOST` is not set, or for guests, the existing scan rules apply unchanged; the REST API and watchlist keep their own ownership checks.

### 2FA, CAPTCHA and public deployment

TOTP is optional for users (account page) and the admin (dashboard). A locked-out admin can start once with `ADMIN_RESET_2FA=1`. The web scan form needs an image CAPTCHA (`CAPTCHA=0` turns it off locally). Set `PUBLIC_DEPLOYMENT=1` when publishing: the app then requires `SMTP_HOST`, email verification and CAPTCHA.
