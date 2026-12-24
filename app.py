import base64
from PIL import Image
import captcha
import osint
import twofa
import concurrent.futures
import hashlib
import hmac
import html
import io
import ipaddress
import json
import logging
import os
import re
import secrets
import smtplib
import sqlite3
import threading
import time
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from functools import wraps
from urllib.parse import quote, urlsplit
from xml.sax.saxutils import escape

import requests
from werkzeug.exceptions import HTTPException
from flask import (Flask, Response, abort, g, jsonify, redirect, render_template,
                   request, session, url_for)
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

from domain_check import check_domain
from i18n import LANGUAGES, translate, ui_strings
from osint import fetch_hudsonrock, fetch_xposedornot_full, scan_username
from scoring import (  # noqa: F401
    DATA_WEIGHTS,
    EXPOSURE_POINTS,
    GRAVATAR_POINTS,
    MFA_POINTS,
    REUSE_POINTS,
    _clean_exposure,
    build_radar,
    build_recommendations,
    compute_risk,
)
from pdf_report import (  # noqa: F401
    FONTS_DIR,
    FONT_BOLD,
    FONT_REGULAR,
    HAS_ARABIC_SHAPING,
    HAS_PDF,
    LEVEL_COLORS,
    PUBLIC_PROVIDERS,
    TOP_BREACHES,
    _DYNAMIC_AR,
    _own_domain,
    _worst_first,
    build_pdf,
    build_pdf_ar,
    translate_dynamic,
)
from mailer import (  # noqa: F401
    SMTP_FROM,
    SMTP_HOST,
    SMTP_PASSWORD,
    SMTP_PORT,
    SMTP_TLS,
    SMTP_USER,
    _send_alert_email,
    log,
)
from ratelimit import (  # noqa: F401
    Limiter,
)
from database import (  # noqa: F401
    DB_PATH,
    get_db,
    init_db,
)


BASE_DIR = os.path.dirname(os.path.abspath(__file__))

logging.basicConfig(level=logging.INFO)

app = Flask(__name__)
if os.environ.get("TRUST_PROXY", "0") not in ("0", "false", "no"):
    # Behind nginx / Docker: trust one proxy hop so request.remote_addr and
    # request.is_secure reflect the real client and scheme.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

# ---------------------------------------------------------------- settings --
HIBP_API_KEY = os.environ.get("HIBP_API_KEY", "00000000000000000000000000000000")
HIBP_URL = "https://haveibeenpwned.com/api/v3/breachedAccount/{}"
BREACH_PROVIDER = os.environ.get("BREACH_PROVIDER", "auto").lower().strip()
DEFAULT_HIBP_KEY = "0" * 32

ENABLE_MONITOR = os.environ.get("ENABLE_MONITOR", "").lower() in ("1", "true", "yes")
MONITOR_INTERVAL_MINUTES = int(os.environ.get("MONITOR_INTERVAL_MINUTES", "60") or 60)
SESSION_DAYS = int(os.environ.get("SESSION_DAYS", "30") or 30)
TRUSTED_DEVICE_DAYS = max(1, int(os.environ.get("TRUSTED_DEVICE_DAYS", "180") or 180))
TRUSTED_DEVICE_COOKIE = "dirs_trust"
PUBLIC_BASE_URL = (os.environ.get("PUBLIC_BASE_URL") or "").rstrip("/")
RETENTION_DAYS = max(1, int(os.environ.get("RETENTION_DAYS", "30") or 30))
MAX_WATCHLIST = max(1, int(os.environ.get("MAX_WATCHLIST", "20") or 20))
MAX_API_KEYS = max(1, int(os.environ.get("MAX_API_KEYS", "10") or 10))
WATCHLIST_BATCH_TIMEOUT = max(5.0, float(os.environ.get("WATCHLIST_BATCH_TIMEOUT", "40") or 40))
MIN_PASSWORD_LEN = 8
MAX_PASSWORD_LEN = 128
RESET_TOKEN_TTL = 1800       # seconds a password-reset link stays valid
ONE_TIME_SECRET_TTL = 900    # seconds a one-time API key/backup code is shown
MAX_FAILED_LOGINS = 5
LOCKOUT_MINUTES = 15

# Refuse to start with a missing or publicly known secret.  A weak SECRET_KEY
# lets anybody forge the signed session cookie (including {"admin": True}).
WEAK_SECRETS = {
    "", "dev-only-change-me", "change-this-before-real-use", "change-me",
    "changeme", "secret", "secret-key", "flask-secret", "development",
}
# Values that look random enough by length but are obvious placeholders/docs.
WEAK_SECRET_MARKERS = ("change-me", "changeme", "dev-only", "secret-key",
                       "replace-me", "insecure", "example-secret")
SECRET_KEY = (os.environ.get("SECRET_KEY") or "").strip()
_lowered_secret = SECRET_KEY.lower()
if (_lowered_secret in WEAK_SECRETS or len(SECRET_KEY) < 32
        or any(marker in _lowered_secret for marker in WEAK_SECRET_MARKERS)):
    raise RuntimeError(
        "SECRET_KEY is missing or too weak. Set a random value of at least 32 "
        "characters, for example: python -c \"import secrets; print(secrets.token_urlsafe(48))\"")
app.secret_key = SECRET_KEY

WEAK_ADMIN_PASSWORDS = {"", "admin", "admin123", "admin12345", "password",
                        "password123", "changeme", "letmein"}
ADMIN_PASSWORD = (os.environ.get("ADMIN_PASSWORD") or "").strip()
if ADMIN_PASSWORD.lower() in WEAK_ADMIN_PASSWORDS or len(ADMIN_PASSWORD) < 10:
    raise RuntimeError(
        "ADMIN_PASSWORD is missing or too weak. Set at least 10 characters that "
        "are not a known default (admin12345 is rejected).")

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "1") not in ("0", "false", "no"),
    MAX_CONTENT_LENGTH=1_000_000,
    PERMANENT_SESSION_LIFETIME=timedelta(days=SESSION_DAYS),
)

# Used when a username does not exist so login timing does not reveal accounts.
_DUMMY_PASSWORD_HASH = generate_password_hash(secrets.token_urlsafe(16))


EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
HANDLE_RE = re.compile(r"^[A-Za-z0-9_.\-]{3,64}$")   # username to scan
ACCOUNT_RE = re.compile(r"^[A-Za-z0-9_.\-]{3,32}$")  # account name on this site

ANSWER_REUSE = {"yes": "some", "no": "unique", "unsure": None}
ANSWER_MFA = {"yes": "app", "no": "none", "unsure": None}


HIBP_MIN_INTERVAL = 1.6  # HIBP asks clients to wait between requests
_hibp_lock = threading.Lock()
_hibp_last_request = 0.0


def _hibp_throttle():
    """Space HIBP calls out so a busy scanner does not get rate-limited."""
    global _hibp_last_request
    with _hibp_lock:
        wait = HIBP_MIN_INTERVAL - (time.monotonic() - _hibp_last_request)
        if wait > 0:
            time.sleep(wait)
        _hibp_last_request = time.monotonic()


def _clean_breach_description(raw, limit=600):
    """Turn a provider's HTML description into bounded plain text."""
    text = re.sub(r"<[^>]+>", " ", str(raw or ""))
    text = html.unescape(text)
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", text).strip()[:limit]


def _clean_breach_classes(raw):
    if not isinstance(raw, (list, tuple)):
        return None
    classes = [str(item).strip()[:80] for item in raw if str(item).strip()]
    return classes[:50] or None


def _fetch_hibp(account):
    """Ask HIBP about an email. Returns (status, breaches)."""
    url = HIBP_URL.format(quote(account, safe="")) + "?truncateResponse=false"
    headers = {"hibp-api-key": HIBP_API_KEY, "user-agent": "DigitalIdentityRiskScanner"}
    _hibp_throttle()
    try:
        response = requests.get(url, headers=headers, timeout=15)
    except requests.RequestException as exc:
        log.error("HIBP request failed: %s", exc)
        return "error", []

    code = response.status_code
    if code == 200:
        try:
            data = response.json()
        except ValueError:
            log.error("HIBP returned invalid JSON")
            return "error", []
        if not isinstance(data, list):
            log.error("HIBP returned an unexpected payload")
            return "error", []
        breaches = []
        for item in data:
            if not isinstance(item, dict):
                continue
            name = str(item.get("Name") or item.get("Title") or "").strip()[:200]
            if not name:
                continue
            breach = {
                "Name": name,
                "Domain": str(item.get("Domain") or "").strip()[:255],
                "BreachDate": str(item.get("BreachDate") or "").strip()[:32],
                "DataClasses": _clean_breach_classes(item.get("DataClasses")),
            }
            description = _clean_breach_description(item.get("Description"), 600)
            if description:
                breach["Description"] = description
            try:
                records = int(item.get("PwnCount") or 0)
            except (TypeError, ValueError):
                records = 0
            if records > 0:
                breach["Records"] = records
            if isinstance(item.get("IsVerified"), bool):
                breach["Verified"] = item["IsVerified"]
            breaches.append(breach)
        return "found", breaches
    if code == 404:
        return "clean", []
    if code == 401:
        log.error("HIBP rejected the API key (401)")
        return "auth_error", []
    if code == 429:
        log.warning("HIBP rate limit hit (429)")
        return "rate_limited", []
    log.error("Unexpected HIBP status %s: %s", code, response.text[:200])
    return "error", []


def fetch_breaches(account):
    """Pick a breach provider and return (status, breaches, source, analytics).

    HIBP is used only when a real API key is configured, because the public
    all-zeros key works for test addresses only.  Otherwise the free
    XposedOrNot API is used, so the project works without any paid key.
    Set BREACH_PROVIDER=hibp or BREACH_PROVIDER=xposedornot to force one.
    Analytics (timeline, exposed data types, industries) come from XposedOrNot
    and are None when HIBP answers.
    """
    has_real_key = bool(HIBP_API_KEY) and HIBP_API_KEY != DEFAULT_HIBP_KEY
    use_hibp = BREACH_PROVIDER == "hibp" or (BREACH_PROVIDER == "auto" and has_real_key)
    if use_hibp:
        status, breaches = _fetch_hibp(account)
        if status not in ("found", "clean") and BREACH_PROVIDER == "auto":
            log.warning("HIBP returned %s; falling back to XposedOrNot", status)
            status, breaches, analytics = fetch_xposedornot_full(account)
            return status, breaches, "XposedOrNot (HIBP unavailable)", analytics
        return status, breaches, "Have I Been Pwned", None
    status, breaches, analytics = fetch_xposedornot_full(account)
    return status, breaches, "XposedOrNot", analytics


def check_gravatar(email):
    """True if a public Gravatar image exists, None if unknown (hash only is sent)."""
    digest = hashlib.md5(email.encode(), usedforsecurity=False).hexdigest()
    try:
        response = requests.get(f"https://gravatar.com/avatar/{digest}",
                                params={"d": "404"}, timeout=5)
        try:
            return response.status_code == 200
        finally:
            response.close()
    except requests.RequestException:
        return None


def _clean_choice(value, allowed):
    return value if isinstance(value, str) and value in allowed else None


def utcnow():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _utc_after(seconds):
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).strftime(
        "%Y-%m-%d %H:%M:%S")


def _pack_names(values):
    """Store name lists as JSON so commas inside names never split a value."""
    return json.dumps(sorted({str(v) for v in values if v}), ensure_ascii=False)


def _unpack_names(raw):
    if not raw:
        return []
    raw = str(raw).strip()
    if raw.startswith("["):
        try:
            data = json.loads(raw)
            if isinstance(data, list):
                return [str(x) for x in data if isinstance(x, str) and x]
        except ValueError:
            pass
    return [part for part in raw.split(",") if part]


def _store_one_time(user_id, kind, value, ttl=ONE_TIME_SECRET_TTL):
    """Keep a value shown only once server-side; the session cookie stays tiny."""
    with get_db() as db:
        db.execute(
            "INSERT INTO one_time_secrets (user_id, kind, value, expires_at)"
            " VALUES (?,?,?,?)", (user_id, kind, value, _utc_after(ttl)))


def _pop_one_time(user_id, kind):
    """Return and consume the newest unexpired one-time value for a user."""
    now = utcnow()
    with get_db() as db:
        row = db.execute(
            "SELECT id, value FROM one_time_secrets WHERE user_id=? AND kind=?"
            " AND used=0 AND expires_at>? ORDER BY id DESC LIMIT 1",
            (user_id, kind, now)).fetchone()
        if not row:
            return None
        db.execute("UPDATE one_time_secrets SET used=1 WHERE id=?", (row["id"],))
    return row["value"]


def purge_expired():
    """Drop expired scans (retention) and stale auth/one-time records."""
    try:
        with get_db() as db:
            db.execute(
                "DELETE FROM scans WHERE created_at < datetime('now', ?)",
                (f"-{RETENTION_DAYS} days",))
            db.execute("DELETE FROM one_time_secrets WHERE expires_at<=? OR used=1",
                       (utcnow(),))
            db.execute("DELETE FROM password_resets WHERE expires_at<=? OR used=1",
                       (utcnow(),))
            db.execute("DELETE FROM login_attempts WHERE updated_at<?",
                       (_utc_after(-max(LOCKOUT_MINUTES * 60, 3600)),))
            for table in ("email_codes", "pending_signups"):
                db.execute(f"DELETE FROM {table} WHERE expires_at<=?", (utcnow(),))
            db.execute(
                "DELETE FROM user_sessions WHERE revoked=1 OR last_seen < datetime('now', ?)",
                (f"-{max(SESSION_DAYS * 2, 30)} days",))
            db.execute("DELETE FROM trusted_devices WHERE expires_at<=? OR revoked=1",
                       (utcnow(),))
    except sqlite3.Error as exc:
        log.warning("Cleanup failed: %s", exc)


def mask(identifier):
    """b***@x.com / jo***  : used for guest reports so nothing identifying is stored."""
    if "@" in identifier:
        name, domain = identifier.rsplit("@", 1)
        return f"{name[:1]}***@{domain}"
    return f"{identifier[:2]}***"


# ------------------------------------------------------- sessions + privacy --
def _token_hash(value):
    return hashlib.sha256(value.encode()).hexdigest()


def reset_session(keep=()):
    """Clear the Flask session but keep harmless preferences (language etc.)."""
    saved = {key: session[key] for key in keep if key in session}
    session.clear()
    session.update(saved)


def create_session(user_id):
    """Start a tracked login session so the user can review/revoke devices."""
    raw = secrets.token_urlsafe(32)
    now = utcnow()
    with get_db() as db:
        db.execute(
            "INSERT INTO user_sessions (user_id, token_hash, created_at, last_seen, ip,"
            " user_agent) VALUES (?,?,?,?,?,?)",
            (user_id, _token_hash(raw), now, now, client_ip(),
             (request.headers.get("User-Agent") or "")[:220]))
    session["sid"] = raw
    session.permanent = True
    return raw


def revoke_session_raw(raw):
    with get_db() as db:
        db.execute("UPDATE user_sessions SET revoked=1 WHERE token_hash=?",
                   (_token_hash(raw),))


def _trusted_token():
    """The raw trusted-device cookie value, or an empty string."""
    token = request.cookies.get(TRUSTED_DEVICE_COOKIE) or ""
    if not isinstance(token, str) or not (20 <= len(token) <= 256):
        return ""
    return token


def _trusted_device_valid(uid):
    """True when this browser has an unexpired trust token for this account."""
    token = _trusted_token()
    if not uid or not token:
        return False
    now = utcnow()
    with get_db() as db:
        row = db.execute(
            "SELECT id, user_id, expires_at, revoked, last_used FROM trusted_devices"
            " WHERE token_hash=?", (_token_hash(token),)).fetchone()
        if (not row or row["revoked"] or row["user_id"] != uid
                or row["expires_at"] <= now):
            return False
        if not row["last_used"] or row["last_used"] < _utc_after(-60):
            db.execute("UPDATE trusted_devices SET last_used=? WHERE id=?",
                       (now, row["id"]))
    return True


def _remember_device(uid):
    """Trust this browser after a successful code check (login, scan or signup).

    One confirmation covers later logins and scans from this browser until
    the token expires or is revoked.
    """
    if not uid:
        return
    token = secrets.token_urlsafe(32)
    now = utcnow()
    previous = _trusted_token()
    with get_db() as db:
        if previous:
            db.execute("UPDATE trusted_devices SET revoked=1 WHERE token_hash=?",
                       (_token_hash(previous),))
        db.execute("DELETE FROM trusted_devices WHERE expires_at<=? OR revoked=1",
                   (now,))
        db.execute(
            "INSERT INTO trusted_devices (user_id, token_hash, created_at, last_used,"
            " user_agent, expires_at, revoked) VALUES (?,?,?,?,?,?,0)",
            (uid, _token_hash(token), now, now,
             (request.headers.get("User-Agent") or "")[:220],
             _utc_after(TRUSTED_DEVICE_DAYS * 86400)))
    g.new_trust_token = token


def _revoke_trusted_devices(uid, keep_current=False, db=None, forget_cookie=True):
    """Revoke trust tokens for an account (optionally keeping this browser's)."""
    if not uid:
        return
    keep = _trusted_token() if keep_current else ""
    sql = "UPDATE trusted_devices SET revoked=1 WHERE user_id=?"
    params = [uid]
    if keep:
        sql += " AND token_hash<>?"
        params.append(_token_hash(keep))
    if db is not None:
        db.execute(sql, tuple(params))
    else:
        with get_db() as conn:
            conn.execute(sql, tuple(params))
    if forget_cookie and not keep_current:
        g.clear_trust_cookie = True


def notify(user_id, title, message, watch_id=None):
    with get_db() as db:
        db.execute(
            "INSERT INTO notifications (user_id, watch_id, title, message, created_at)"
            " VALUES (?,?,?,?,?)", (user_id, watch_id, title, message, utcnow()))


def unread_notifications(user_id):
    if not user_id:
        return 0
    with get_db() as db:
        row = db.execute(
            "SELECT COUNT(*) FROM notifications WHERE user_id=? AND read_at IS NULL",
            (user_id,)).fetchone()
    return int(row[0]) if row else 0


def _identifier_hash(identifier):
    """Stable HMAC so admin unique counts survive SECRET_KEY rotation."""
    with get_db() as db:
        row = db.execute("SELECT value FROM meta WHERE key='identifier_salt'").fetchone()
    salt = row["value"] if row else "missing-salt"
    return hmac.new(salt.encode(), identifier.encode(), hashlib.sha256).hexdigest()


BREACH_PASSWORD_RISKS = frozenset({
    "PlainText", "EasyToCrack", "MediumToCrack", "HardToCrack", "StrongHash",
})


def _safe_breach_references(raw):
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, (list, tuple)):
        return []
    links = []
    for value in raw:
        if not isinstance(value, str):
            continue
        url = value.strip()
        if not url or len(url) > 500 or any(ch.isspace() for ch in url):
            continue
        try:
            parts = urlsplit(url)
        except ValueError:
            continue
        if (parts.scheme.lower() not in ("http", "https") or not parts.hostname
                or parts.username or parts.password):
            continue
        if url not in links:
            links.append(url)
        if len(links) >= 3:
            break
    return links


def _slim_breach(breach):
    """Keep the display-safe breach fields only, with bounded sizes."""
    if not isinstance(breach, dict):
        breach = {}
    item = {
        "Name": str(breach.get("Name") or "").strip()[:200],
        "Domain": str(breach.get("Domain") or "").strip()[:255],
        "BreachDate": str(breach.get("BreachDate") or "").strip()[:32],
        "DataClasses": _clean_breach_classes(breach.get("DataClasses")),
    }
    description = _clean_breach_description(breach.get("Description"), 600)
    if description:
        item["Description"] = description
    industry = str(breach.get("Industry") or "").strip()
    if industry:
        item["Industry"] = industry[:60]
    records = breach.get("Records")
    if isinstance(records, int) and not isinstance(records, bool) and records > 0:
        item["Records"] = records
    risk = breach.get("PasswordRisk")
    if isinstance(risk, str) and risk in BREACH_PASSWORD_RISKS:
        item["PasswordRisk"] = risk
    if isinstance(breach.get("Verified"), bool):
        item["Verified"] = breach["Verified"]
    references = _safe_breach_references(breach.get("References"))
    if references:
        item["References"] = references
    return item


def save_scan(identifier, status, score, level, breaches, factors, footprint, user_id,
              profiles=None, source="", scan_type="email", sites_checked=0, sites_failed=0,
              analytics=None, domain_result=None, threat=None, avatar_groups=None,
              radar=None, reuse=None, mfa=None, gravatar=None, exposure=None,
              answered=None):
    """Save a completed scan. Guests: anonymous hash + masked name."""
    profiles = profiles or []
    reuse = _clean_choice(reuse, REUSE_POINTS)
    mfa = _clean_choice(mfa, MFA_POINTS)
    if answered is None:
        answered = [key for key, value in (("reuse", reuse), ("mfa", mfa)) if value]
    h = _identifier_hash(identifier)
    domain = identifier.rsplit("@", 1)[-1] if "@" in identifier else "(username)"
    slim = [_slim_breach(b) for b in breaches]
    details = {
        "identifier": identifier if user_id else mask(identifier),
        "status": status, "breaches": slim, "risk_score": score, "risk_level": level,
        "risk_factors": factors, "footprint": footprint, "created_at": utcnow(),
        "profiles": profiles, "source": source, "scan_type": scan_type,
        "sites_checked": sites_checked, "sites_failed": sites_failed,
        "analytics": analytics, "domain": domain_result, "threat": threat,
        "avatar_groups": avatar_groups or [], "radar": radar or [],
        "reuse": reuse, "mfa": mfa, "answered": list(answered),
        "gravatar": bool(gravatar), "exposure": _clean_exposure(exposure or []),
    }
    names = _pack_names(b["Name"] for b in slim if b["Name"])
    with get_db() as db:
        cur = db.execute(
            "INSERT INTO scans (email_hash, email_domain, status, risk_score, risk_level,"
            " breach_count, breach_names, created_at, user_id, details)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            (h, domain, status, score, level, len(breaches), names, details["created_at"],
             user_id, json.dumps(details)))
        return cur.lastrowid


def load_scan(scan_id):
    """Return details dict if the current visitor may see this scan, else None."""
    with get_db() as db:
        row = db.execute("SELECT user_id, details FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not row or not row["details"]:
        return None
    return json.loads(row["details"]) if _scan_visible(row["user_id"], scan_id) else None


def _scan_visible(owner, scan_id):
    """Signed-in scans belong to their owner; guest scans to the browser that ran them."""
    uid = session.get("user_id")
    if owner is not None:
        return bool(uid and owner == uid)
    # A guest may open it right after scanning (even after signing up), nobody else can.
    return scan_id == session.get("last_scan")


# ---------------------------------------------------------- shared helpers --
def csrf_token():
    token = session.get("csrf")
    if not token:
        token = secrets.token_hex(16)
        session["csrf"] = token
    return token


def check_csrf():
    """Reject a missing/empty session token and non-constant-time matches."""
    expected = session.get("csrf")
    supplied = request.form.get("csrf") or ""
    if not expected or not supplied or not hmac.compare_digest(supplied, expected):
        abort(400)


@app.before_request
def load_session_state():
    """Resolve UI language and reject revoked/incomplete tracked sessions."""
    lang = session.get("lang", "en")
    g.lang = lang if lang in LANGUAGES else "en"
    if request.endpoint == "static":
        return None
    uid, sid = session.get("user_id"), session.get("sid")
    if not uid:
        return None
    # A cookie with user_id but no session id (e.g. forged or truncated) is
    # not a valid login: never skip the revocation check.
    raw_sid = sid if isinstance(sid, str) else ""
    with get_db() as db:
        row = db.execute(
            "SELECT id, user_id, revoked, created_at FROM user_sessions"
            " WHERE token_hash=?",
            (_token_hash(raw_sid),)).fetchone() if raw_sid else None
        if (not row or row["revoked"] or row["user_id"] != uid
                or row["created_at"] < _utc_after(-SESSION_DAYS * 86400)):
            reset_session(keep=("lang",))
            g.lang = session.get("lang", "en")
            return None
        now = time.time()
        if now - session.get("_seen", 0) > 300:
            db.execute("UPDATE user_sessions SET last_seen=? WHERE id=?",
                       (utcnow(), row["id"]))
            session["_seen"] = now
    return None


@app.after_request
def security_headers(response):
    """Baseline hardening headers (CSP, clickjacking, MIME sniffing, HSTS)."""
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; worker-src 'self'; "
        "manifest-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
        "frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy",
                                "geolocation=(), microphone=(), camera=()")
    if getattr(g, "clear_trust_cookie", False):
        response.delete_cookie(TRUSTED_DEVICE_COOKIE, path="/", httponly=True,
                               secure=bool(app.config["SESSION_COOKIE_SECURE"]),
                               samesite="Lax")
    token = getattr(g, "new_trust_token", None)
    if token:
        response.set_cookie(
            TRUSTED_DEVICE_COOKIE, token, max_age=TRUSTED_DEVICE_DAYS * 86400,
            httponly=True, secure=bool(app.config["SESSION_COOKIE_SECURE"]),
            samesite="Lax", path="/")
    if request.is_secure:
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    if response.mimetype in ("text/html", "application/json"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


@app.context_processor
def inject_globals():
    lang = getattr(g, "lang", "en")
    uid = session.get("user_id")
    two_factor = bool(uid) and request.endpoint == "account" and bool(_user(uid)["totp_enabled"])
    device_trusted = bool(uid) and _trusted_device_valid(uid)
    return {
        "csrf_token": csrf_token,
        "current_user": session.get("username"),
        "lang": lang,
        "text_dir": "rtl" if lang == "ar" else "ltr",
        "languages": LANGUAGES,
        "t": lambda text: translate(text, lang),
        "ui_i18n": ui_strings(lang),
        "tn": lambda title: localize_notification(title, lang),
        "unread": unread_notifications(uid),
        "email_required": EMAIL_VERIFICATION,
        "captcha_on": CAPTCHA_ENABLED,
        "two_factor": two_factor,
        "device_trusted": device_trusted,
        "reauth_code": two_factor and not device_trusted,
        "is_admin": _admin_active(),
        "account_notice": session.pop("account_notice", None)
        if request.endpoint == "account" else None,
        "email_verified": bool(uid) and request.endpoint == "account" and _is_verified(uid),
    }


NOTIFICATION_PREFIXES = (
    "Monitoring started for",
    "New breach found for",
    "New public profile for",
    "Watchlist check failed for",
)


def localize_notification(title, lang="en"):
    """Translate the fixed prefix of a generated notification title."""
    text = str(title or "")
    if lang != "ar":
        return text
    for prefix in NOTIFICATION_PREFIXES:
        if text.startswith(prefix):
            return translate(prefix, lang) + text[len(prefix):]
    return translate(text, lang)


def _safe_next(target):
    """Only allow same-site absolute paths as a post-action redirect target."""
    if not isinstance(target, str):
        return None
    target = target.strip()
    if not target or not target.startswith("/") or target.startswith("//"):
        return None
    if "\\" in target or any(ch in target for ch in "\r\n\t"):
        return None
    try:
        parts = urlsplit(target)
    except ValueError:
        return None
    if parts.scheme or parts.netloc or not parts.path.startswith("/"):
        return None
    return target


@app.route("/language/<code>", methods=["POST"])
def set_language(code):
    check_csrf()
    if code in LANGUAGES:
        session["lang"] = code
    target = _safe_next(request.form.get("next"))
    if not target:
        target = _safe_next(request.referrer)
    if not target:
        target = url_for("home")
    return redirect(target)


scan_limiter = Limiter(10, 600)    # 10 scans / 10 min / IP
login_limiter = Limiter(10, 600)   # 10 failed logins / 10 min / IP
admin_limiter = Limiter(5, 600)
watch_limiter = Limiter(20, 60)    # manual watchlist checks / min / IP
reset_limiter = Limiter(5, 600)    # password reset requests / 10 min / IP


def client_ip():
    """Client address; ProxyFix (TRUST_PROXY) makes this the forwarded IP."""
    return request.remote_addr or "?"


AVATAR_CACHE_MAX = 200
_avatar_thumbs = {}


def _avatar_sig(url):
    return hmac.new(app.secret_key.encode(), b"avatar:" + url.encode(), hashlib.sha256).hexdigest()


def _proxied(profiles):
    """Point avatars at our proxy so other sites never see the visitor's IP."""
    return [{**p, "avatar": url_for("avatar_proxy", u=p["avatar"], s=_avatar_sig(p["avatar"]))}
            if p.get("avatar") else p for p in profiles or []]


@app.route("/avatar")
def avatar_proxy():
    url, signature = request.args.get("u", ""), request.args.get("s", "")
    # only URLs this server signed: not an open proxy
    if not hmac.compare_digest(signature.encode(), _avatar_sig(url).encode()):
        abort(404)
    png = _avatar_thumbs.get(url)
    if png is None:
        data = osint.fetch_image(url)
        if not data:
            abort(404)
        try:
            with Image.open(io.BytesIO(data)) as image:
                image.thumbnail((96, 96))
                buf = io.BytesIO()
                image.convert("RGBA").save(buf, "PNG")
        except Exception:
            abort(404)
        png = buf.getvalue()
        while len(_avatar_thumbs) >= AVATAR_CACHE_MAX:
            _avatar_thumbs.pop(next(iter(_avatar_thumbs)), None)
        _avatar_thumbs[url] = png
    return Response(png, mimetype="image/png",
                    headers={"Cache-Control": "private, max-age=3600"})


@app.route("/health")
def health():
    try:
        with get_db() as db:
            db.execute("SELECT 1")
    except sqlite3.Error:
        return jsonify(status="error"), 503
    return jsonify(status="ok")


def _password_advice(status, breaches, analytics=None, threat=None):
    """Offer a new password only when the scan found leaked or weak passwords."""
    if status != "found":
        return False
    for breach in breaches or []:
        if not isinstance(breach, dict):
            continue
        classes = breach.get("DataClasses")
        if isinstance(classes, (list, tuple, set)) and "Passwords" in classes:
            return True
    strength = analytics.get("password_strength") if isinstance(analytics, dict) else None
    if isinstance(strength, dict):
        for label in ("EasyToCrack", "MediumToCrack", "PlainText"):
            try:
                if int(strength.get(label) or 0) > 0:
                    return True
            except (TypeError, ValueError):
                continue
    infostealer = threat.get("infostealer") if isinstance(threat, dict) else None
    if isinstance(infostealer, dict):
        try:
            if int(infostealer.get("count") or 0) > 0:
                return True
        except (TypeError, ValueError):
            pass
    return False


def results_page(identifier, status, breaches, score, level, factors, footprint, scan_id,
                 profiles=None, source="", scan_type="email", sites_checked=0, sites_failed=0,
                 analytics=None, domain_result=None, threat=None, avatar_groups=None,
                 radar=None, reuse=None, mfa=None, answered=None):
    profiles = profiles or []
    reuse = _clean_choice(reuse, REUSE_POINTS)
    mfa = _clean_choice(mfa, MFA_POINTS)
    accuracy = _accuracy_questions(status, breaches, reuse, mfa, answered, scan_id)
    public_domain = bool(domain_result) and _own_domain(domain_result) is None
    domain_result = _own_domain(domain_result)
    breaches = _worst_first(breaches)
    profiles = _proxied(profiles)
    return render_template(
        "results.html", public_domain=public_domain, top=TOP_BREACHES,
        identifier=identifier, status=status, breaches=breaches,
        risk_score=score, risk_level=level,
        risk_class=re.sub(r"[^a-z0-9]+", "-", level.lower()).strip("-"),
        risk_factors=factors, footprint=footprint,
        recommendations=build_recommendations(
            status, breaches, factors, footprint, profiles,
            threat=threat, domain_result=domain_result, reuse=reuse, mfa=mfa),
        scan_id=scan_id, profiles=profiles, source=source, scan_type=scan_type,
        sites_checked=sites_checked, sites_failed=sites_failed,
        analytics=analytics, domain_result=domain_result, threat=threat,
        avatar_groups=avatar_groups or [], radar=radar or [], accuracy=accuracy,
        password_advice=_password_advice(status, breaches, analytics, threat),
        zero_risk=score == 0 and status in ("found", "clean", "osint"))


def _accuracy_questions(status, breaches, reuse, mfa, answered, scan_id):
    """Which optional one-tap questions fit this result (none for a clean scan)."""
    exposed = set()
    for breach in breaches or []:
        classes = breach.get("DataClasses")
        if isinstance(classes, (list, tuple, set)):
            exposed.update(classes)
    ask_mfa = status == "found"
    ask_reuse = status == "found" and "Passwords" in exposed
    done = [key for key in (answered or []) if key in ("reuse", "mfa")]
    for key, value in (("reuse", reuse), ("mfa", mfa)):
        if value and key not in done:
            done.append(key)
    needed = [key for key, flag in (("reuse", ask_reuse), ("mfa", ask_mfa)) if flag]
    return {
        "show": bool(scan_id and needed), "reuse": ask_reuse, "mfa": ask_mfa,
        "reuse_value": reuse, "mfa_value": mfa, "answered": done,
        "done": all(key in done for key in needed),
    }


def _rescore(details, reuse, mfa):
    """Recompute score, factors, footprint and radar from a saved scan (no new lookup)."""
    status = details["status"]
    breaches = details.get("breaches") or []
    profiles = details.get("profiles") or []
    old_footprint = details.get("footprint") or []
    gravatar = details.get("gravatar")
    if gravatar is None:  # scans saved before this field existed
        gravatar = GRAVATAR_POINTS[1] in old_footprint
    exposure = details.get("exposure")
    if exposure is None:
        exposure = [key for key, (_, label) in EXPOSURE_POINTS.items()
                    if label in old_footprint]
    threat, domain = details.get("threat"), details.get("domain")
    score, level, factors, footprint = compute_risk(
        status, breaches, reuse, mfa, exposure, gravatar, profiles,
        threat=threat, domain_result=domain)
    radar = build_radar(status, breaches, reuse, mfa, exposure, gravatar, profiles,
                        threat=threat, domain_result=domain)
    return {"risk_score": score, "risk_level": level, "risk_factors": factors,
            "footprint": footprint, "radar": radar}


def _user_prefs(uid):
    """The signed-in user's remembered answers as (reuse, mfa), each possibly None."""
    if not uid:
        return None, None
    with get_db() as db:
        row = db.execute("SELECT pref_reuse, pref_mfa FROM users WHERE id=?",
                         (uid,)).fetchone()
    if not row:
        return None, None
    return (_clean_choice(row["pref_reuse"], REUSE_POINTS),
            _clean_choice(row["pref_mfa"], MFA_POINTS))


def _with_prefs(uid, reuse, mfa):
    """Clean the answers and fill missing ones from the user's remembered answers."""
    reuse = _clean_choice(reuse, REUSE_POINTS)
    mfa = _clean_choice(mfa, MFA_POINTS)
    if uid and (reuse is None or mfa is None):
        saved_reuse, saved_mfa = _user_prefs(uid)
        reuse = reuse or saved_reuse
        mfa = mfa or saved_mfa
    return reuse, mfa


def perform_email_scan(identifier, reuse=None, mfa=None, exposure=None, consent=False):
    """Run a breach scan and enrich it with analytics, domain posture and intel."""
    exposure = _clean_exposure(exposure or [])
    reuse = _clean_choice(reuse, REUSE_POINTS)
    mfa = _clean_choice(mfa, MFA_POINTS)
    status, breaches, source, analytics = fetch_breaches(identifier)
    breaches = [_slim_breach(b) for b in (breaches or [])]
    gravatar = check_gravatar(identifier) if status in ("found", "clean") else None
    domain_result = None
    if "@" in identifier and status in ("found", "clean"):
        domain_result = check_domain(identifier.rsplit("@", 1)[1])
    threat = None
    if consent and status in ("found", "clean"):
        pastes = (analytics or {}).get("pastes")
        threat = {"infostealer": fetch_hudsonrock(identifier, "email"),
                  "pastes": pastes or {"count": 0, "domains": "", "dates": ""}}
    score, level, factors, footprint = compute_risk(
        status, breaches, reuse, mfa, exposure, gravatar,
        threat=threat, domain_result=domain_result)
    radar = build_radar(status, breaches, reuse, mfa, exposure, gravatar,
                        threat=threat, domain_result=domain_result)
    return {
        "status": status, "breaches": breaches, "source": source,
        "analytics": analytics, "domain": domain_result, "threat": threat,
        "score": score, "level": level, "factors": factors, "footprint": footprint,
        "radar": radar, "profiles": [], "avatar_groups": [],
        "sites_checked": 0, "sites_failed": 0, "scan_type": "email",
        "reuse": reuse, "mfa": mfa, "gravatar": bool(gravatar), "exposure": exposure,
    }


def perform_username_scan(identifier, reuse=None, mfa=None, exposure=None, consent=False):
    """Run the OSINT username search, optionally adding infostealer intel."""
    exposure = _clean_exposure(exposure or [])
    reuse = _clean_choice(reuse, REUSE_POINTS)
    mfa = _clean_choice(mfa, MFA_POINTS)
    osint = scan_username(identifier)
    profiles = osint["profiles"]
    threat = None
    if consent:
        threat = {"infostealer": fetch_hudsonrock(identifier, "username"),
                  "pastes": None}
    score, level, factors, footprint = compute_risk(
        "osint", [], reuse, mfa, exposure, None, profiles, threat=threat)
    radar = build_radar("osint", [], reuse, mfa, exposure, None, profiles,
                        threat=threat)
    return {
        "status": "osint", "breaches": [], "source": "OSINT (public profiles)",
        "analytics": None, "domain": None, "threat": threat,
        "score": score, "level": level, "factors": factors, "footprint": footprint,
        "radar": radar, "profiles": profiles,
        "avatar_groups": osint.get("avatar_groups") or [],
        "sites_checked": osint["checked"], "sites_failed": osint["failed"],
        "scan_type": "username", "reuse": reuse, "mfa": mfa,
        "gravatar": False, "exposure": exposure,
    }


# ------------------------------------------------------------- user routes --
# ------------------------------------------------------------ error pages --
ERROR_PAGES = {
    400: ("Bad request", "Your session may have expired. Reload the page and try again."),
    403: ("Access denied", "You do not have permission to open this page."),
    404: ("Page not found", "The page you asked for does not exist."),
    405: ("Method not allowed", "This page cannot be opened this way. Start from the home page."),
    413: ("Request too large", "The data you sent is too large."),
    429: ("Too many requests", "Please wait a few minutes and try again."),
    500: ("Server error", "Something went wrong. Please try again later."),
}


def render_error(code):
    title, message = ERROR_PAGES.get(code, ERROR_PAGES[500])
    if request.path.startswith("/api/"):
        return jsonify(error=title, message=message, status=code), code
    try:
        return render_template("error.html", code=code, title=title,
                               message=message), code
    except Exception:  # the error page itself must never fail
        log.exception("Could not render the error page")
        return f"{code} {title}", code


@app.errorhandler(HTTPException)
def handle_http_error(exc):
    if exc.code is None or exc.code < 400:  # routing redirects
        return exc
    response = app.make_response(render_error(exc.code if exc.code in ERROR_PAGES else 500))
    response.status_code = exc.code
    allowed = getattr(exc, "valid_methods", None)
    if allowed:
        response.headers["Allow"] = ", ".join(allowed)
    return response


@app.errorhandler(Exception)
def handle_unexpected_error(exc):
    log.error("Unhandled error on %s", request.endpoint, exc_info=exc)
    return render_error(500)


@app.route("/scan")
def scan_get():
    """Reloading or switching language on a result page lands here."""
    last = session.get("last_scan")
    if last and load_scan(last):
        return redirect(url_for("view_scan", scan_id=last))
    return redirect(url_for("home"))


@app.route("/")
def home():
    return render_template("index.html")


# ---------------------------------------------------------------- PWA files --
@app.route("/manifest.webmanifest")
def pwa_manifest():
    """Serve the web app manifest with its registered media type."""
    response = app.send_static_file("manifest.webmanifest")
    response.mimetype = "application/manifest+json"
    response.headers["Cache-Control"] = "public, max-age=3600"
    return response


@app.route("/sw.js")
def pwa_service_worker():
    """Serve the service worker at the root so it can control the whole app."""
    response = app.send_static_file("sw.js")
    response.mimetype = "text/javascript"
    response.headers["Cache-Control"] = "no-cache"
    response.headers["Service-Worker-Allowed"] = "/"
    return response


@app.route("/scan", methods=["POST"])
def scan():
    check_csrf()
    ident = request.form.get("identifier", "").strip().lower()

    def fail(msg):
        return render_template("index.html", error=msg)

    if not ident:
        return fail("Please enter your email address or username.")
    is_email = bool(EMAIL_RE.match(ident))
    if not is_email and not HANDLE_RE.match(ident):
        return fail("Enter a valid email, or a username of 3 to 64 letters, numbers, . _ -")
    if scan_limiter.blocked(client_ip()):
        return fail("Too many scans. Please wait a few minutes and try again.")
    scan_limiter.hit(client_ip())
    if CAPTCHA_ENABLED and not _captcha_ok(request.form.get("captcha", "")):
        return fail("Wrong verification code. Try the new image.")

    uid = session.get("user_id")
    reuse, mfa = _with_prefs(uid, request.form.get("reuse"),
                             request.form.get("mfa"))
    exposure = request.form.getlist("exposure")
    consent = request.form.get("threat_check") == "1"

    # The first confirmed code on this browser (for login, a scan, e-mail
    # verification or sign-up) marks it as trusted. From then on this browser
    # is not asked for a code again for this account, whatever the scan target.
    trusted = bool(uid) and _trusted_device_valid(uid)
    if _account_otp_needed(uid, ident, trusted=trusted):
        account_email = _account_email(uid)
        if not account_email:
            return fail("Add and verify an email on your account before scanning "
                        "another email or username.")
        error = _send_code(account_email, {
            "kind": "scan",
            "args": [ident, reuse, mfa, exposure, consent],
            "authorize": {"uid": uid, "ident": ident},
        }, hint="Enter the 6-digit code sent to your account email to confirm this scan.")
        return fail(error) if error else redirect(url_for("verify_code"))

    if (is_email and EMAIL_VERIFICATION and not trusted
            and not _email_proven(ident)):
        error = _send_code(ident, {"kind": "scan", "args": [ident, reuse, mfa, exposure, consent]})
        return fail(error) if error else redirect(url_for("verify_code"))
    return _run_scan(ident, reuse, mfa, exposure, consent)


def _run_scan(ident, reuse, mfa, exposure, consent):
    is_email = bool(EMAIL_RE.match(ident))
    if is_email:
        result = perform_email_scan(ident, reuse, mfa, exposure, consent)
    else:
        result = perform_username_scan(ident, reuse, mfa, exposure, consent)

    status = result["status"]
    scan_id = None
    if status in ("found", "clean", "osint"):
        try:
            scan_id = save_scan(
                ident, status, result["score"], result["level"], result["breaches"],
                result["factors"], result["footprint"], session.get("user_id"),
                profiles=result["profiles"], source=result["source"],
                scan_type=result["scan_type"], sites_checked=result["sites_checked"],
                sites_failed=result["sites_failed"], analytics=result["analytics"],
                domain_result=result["domain"], threat=result["threat"],
                avatar_groups=result["avatar_groups"], radar=result["radar"],
                reuse=result.get("reuse"), mfa=result.get("mfa"),
                gravatar=result.get("gravatar"), exposure=result.get("exposure"))
            session["last_scan"] = scan_id
        except sqlite3.Error as exc:
            log.error("Could not save scan: %s", exc)

    return results_page(
        ident, status, result["breaches"], result["score"], result["level"],
        result["factors"], result["footprint"], scan_id,
        profiles=result["profiles"], source=result["source"],
        scan_type=result["scan_type"], sites_checked=result["sites_checked"],
        sites_failed=result["sites_failed"], analytics=result["analytics"],
        domain_result=result["domain"], threat=result["threat"],
        avatar_groups=result["avatar_groups"], radar=result["radar"],
        reuse=result.get("reuse"), mfa=result.get("mfa"))


@app.route("/scan/<int:scan_id>")
def view_scan(scan_id):
    d = load_scan(scan_id)
    if not d:
        abort(404)
    return results_page(
        d["identifier"], d["status"], d.get("breaches", []), d["risk_score"],
        d["risk_level"], d["risk_factors"], d["footprint"], scan_id,
        profiles=d.get("profiles", []), source=d.get("source", ""),
        scan_type=d.get("scan_type", "email"),
        sites_checked=d.get("sites_checked", 0), sites_failed=d.get("sites_failed", 0),
        analytics=d.get("analytics"), domain_result=d.get("domain"),
        threat=d.get("threat"), avatar_groups=d.get("avatar_groups"),
        radar=d.get("radar"), reuse=d.get("reuse"), mfa=d.get("mfa"),
        answered=d.get("answered"))


@app.route("/scan/<int:scan_id>/answers", methods=["POST"])
def scan_answers(scan_id):
    """One-tap answers under the score: re-score the saved scan, no new lookup."""
    check_csrf()
    with get_db() as db:
        row = db.execute("SELECT user_id, details FROM scans WHERE id=?",
                         (scan_id,)).fetchone()
    if not row or not row["details"] or not _scan_visible(row["user_id"], scan_id):
        abort(404)
    details = json.loads(row["details"])
    if details.get("status") not in ("found", "clean", "osint"):
        abort(404)
    reuse = _clean_choice(details.get("reuse"), REUSE_POINTS)
    mfa = _clean_choice(details.get("mfa"), MFA_POINTS)
    answered = [k for k in (details.get("answered") or []) if k in ("reuse", "mfa")]
    prefs = {}
    for field, mapping in (("reuse", ANSWER_REUSE), ("mfa", ANSWER_MFA)):
        raw = request.form.get(field)
        if raw not in mapping:
            continue
        prefs[field] = mapping[raw]
        if field == "reuse":
            reuse = mapping[raw]
        else:
            mfa = mapping[raw]
        if field not in answered:
            answered.append(field)
    if prefs:
        details.update(_rescore(details, reuse, mfa))
        details.update(reuse=reuse, mfa=mfa, answered=answered)
        uid = session.get("user_id")
        with get_db() as db:
            db.execute("UPDATE scans SET risk_score=?, risk_level=?, details=? WHERE id=?",
                       (details["risk_score"], details["risk_level"],
                        json.dumps(details), scan_id))
            # Signed-in users answer once: the answers apply to every later scan.
            if uid:
                for field, value in prefs.items():
                    column = "pref_reuse" if field == "reuse" else "pref_mfa"
                    db.execute(f"UPDATE users SET {column}=? WHERE id=?", (value, uid))
    return redirect(url_for("view_scan", scan_id=scan_id) + "#accuracy")


# ---------------------------------------------------- advanced tools (home) --
PW_RANGE_URL = "https://api.pwnedpasswords.com/range/{}"
PW_PREFIX_RE = re.compile(r"^[0-9A-Fa-f]{5}$")
PW_CACHE_TTL = 900
PW_CACHE_MAX = 512
_pw_cache = {}
_pw_lock = threading.Lock()
pw_limiter = Limiter(30, 60)

IP_CACHE_TTL = 600
IP_CACHE_MAX = 256
_ip_cache = {}
_ip_lock = threading.Lock()
ip_limiter = Limiter(20, 60)


def _cache_put_bounded(cache, lock, key, value, max_size, ttl=None, now=None):
    """Insert a ``(timestamp, value)`` into a dict cache, dropping expired
    entries first and then the oldest entries, so the cache stays bounded."""
    stamp = time.time() if now is None else now
    with lock:
        if len(cache) >= max_size and key not in cache:
            if ttl is not None:
                expired = [k for k, item in cache.items()
                           if isinstance(item, tuple) and stamp - item[0] >= ttl]
                for old_key in expired:
                    cache.pop(old_key, None)
            while len(cache) >= max_size:
                oldest = min(cache.items(), key=lambda item: item[1][0])[0]
                cache.pop(oldest, None)
        cache[key] = value


def _pw_range_lookup(prefix):
    """Return the Pwned Passwords range body for a 5-char prefix, or None on failure.

    Shared by the browser-facing proxy route and the server-side sign-up check,
    so both use the same bounded cache and never send more than the prefix.
    """
    prefix = prefix.upper()
    now = time.time()
    with _pw_lock:
        hit = _pw_cache.get(prefix)
        if hit and now - hit[0] < PW_CACHE_TTL:
            return hit[1]
    try:
        with requests.get(
                PW_RANGE_URL.format(prefix), timeout=10,
                headers={"User-Agent": "DigitalIdentityRiskScanner",
                         "Add-Padding": "true"}) as response:
            if response.status_code != 200:
                log.error("Pwned Passwords returned %s", response.status_code)
                return None
            body = response.text
    except requests.RequestException as exc:
        log.error("Pwned Passwords request failed: %s", exc)
        return None
    _cache_put_bounded(_pw_cache, _pw_lock, prefix, (now, body),
                       PW_CACHE_MAX, ttl=PW_CACHE_TTL, now=now)
    return body


@app.route("/api/password-range/<prefix>")
def password_range(prefix):
    """Proxy one Pwned Passwords hash prefix (k-anonymity).

    The browser hashes the password and sends only the first 5 hex chars of
    its SHA-1; this route forwards the prefix to the free Pwned Passwords
    range API. The full password never reaches this server.
    """
    if not PW_PREFIX_RE.match(prefix):
        abort(400)
    if pw_limiter.blocked(client_ip()):
        return Response("Too many requests", status=429, mimetype="text/plain")
    pw_limiter.hit(client_ip())
    body = _pw_range_lookup(prefix)
    if body is None:
        return Response("Upstream error", status=502, mimetype="text/plain")
    return Response(body, mimetype="text/plain")


def _password_breached(password):
    """True if the password appears in Pwned Passwords (k-anonymity lookup).

    Only the first 5 hex characters of the SHA-1 leave this server. If the
    service is unreachable the check is skipped (fail open) so an outage never
    blocks sign-up; the local strength rules still apply.
    """
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()  # nosec B324
    body = _pw_range_lookup(digest[:5])
    if body is None:
        return False
    suffix = digest[5:]
    for line in body.splitlines():
        name, _, count = line.strip().partition(":")
        if name.strip().upper() == suffix and count.strip().isdigit() and int(count) > 0:
            return True
    return False


_REAL_PASSWORD_BREACHED = _password_breached  # tests stub the public name


def _visitor_ip():
    try:
        return str(ipaddress.ip_address((request.remote_addr or "").strip()))
    except ValueError:
        return None


@app.route("/api/my-ip")
def my_ip():
    """Approximate location for the *visitor's* IP using the far end of ipwho.is."""
    if ip_limiter.blocked(client_ip()):
        return Response(json.dumps({"error": "rate_limited"}), status=429,
                        mimetype="application/json")
    ip_limiter.hit(client_ip())
    visitor = _visitor_ip()
    if not visitor:
        return Response(json.dumps({"error": "unavailable"}), status=503,
                        mimetype="application/json")
    now = time.time()
    with _ip_lock:
        hit = _ip_cache.get(visitor)
        if hit and now - hit[0] < IP_CACHE_TTL:
            return Response(json.dumps(hit[1]), mimetype="application/json")
    data = None
    try:
        with requests.get(
                f"https://ipwho.is/{quote(visitor, safe='')}", timeout=6,
                headers={"User-Agent": "DigitalIdentityRiskScanner"}) as response:
            if response.status_code == 200:
                info = response.json()
                if isinstance(info, dict) and info.get("success"):
                    connection = info.get("connection")
                    data = {
                        "ip": visitor,
                        "city": info.get("city") or "",
                        "region": info.get("region") or "",
                        "country": info.get("country") or "",
                        "isp": (connection.get("isp") if isinstance(connection, dict) else "") or "",
                    }
    except (requests.RequestException, ValueError) as exc:
        log.warning("IP lookup failed: %s", exc)
    if not data:
        return Response(json.dumps({"error": "unavailable"}), status=503,
                        mimetype="application/json")
    _cache_put_bounded(_ip_cache, _ip_lock, visitor, (now, data),
                       IP_CACHE_MAX, ttl=IP_CACHE_TTL, now=now)
    return Response(json.dumps(data), mimetype="application/json")


# ---------------------------------------------------------------- accounts --
def _password_length_ok(password):
    return MIN_PASSWORD_LEN <= len(password) <= MAX_PASSWORD_LEN


def _account_locked(row, ip=None):
    """True if this account is locked *for this client IP*."""
    if not row:
        return False
    try:
        user_id = row["id"]
    except (IndexError, KeyError):
        return False
    with get_db() as db:
        found = db.execute(
            "SELECT 1 FROM login_attempts WHERE user_id=? AND ip=? AND locked_until>?",
            (user_id, ip or client_ip(), utcnow())).fetchone()
    return bool(found)


def _register_failed_login(user_id, ip=None):
    """Count a failed login for (account, IP); lock that pair after the limit."""
    if not user_id:
        return
    ip = ip or client_ip()
    now = utcnow()
    with get_db() as db:
        row = db.execute("SELECT fails, updated_at FROM login_attempts"
                         " WHERE user_id=? AND ip=?", (user_id, ip)).fetchone()
        stale = row and row["updated_at"] < _utc_after(-LOCKOUT_MINUTES * 60)
        fails = 1 if (not row or stale) else int(row["fails"] or 0) + 1
        locked = _utc_after(LOCKOUT_MINUTES * 60) if fails >= MAX_FAILED_LOGINS else None
        db.execute(
            "INSERT INTO login_attempts (user_id, ip, fails, locked_until, updated_at)"
            " VALUES (?,?,?,?,?) ON CONFLICT(user_id, ip) DO UPDATE SET"
            " fails=excluded.fails, locked_until=excluded.locked_until,"
            " updated_at=excluded.updated_at", (user_id, ip, fails, locked, now))


def _reset_failed_logins(user_id, ip=None):
    """Clear counters: one IP after a successful login, every IP (ip=None) on reset/unlock."""
    with get_db() as db:
        if ip:
            db.execute("DELETE FROM login_attempts WHERE user_id=? AND ip=?", (user_id, ip))
        else:
            db.execute("DELETE FROM login_attempts WHERE user_id=?", (user_id,))


@app.route("/register", methods=["GET", "POST"])
def register():
    if session.get("user_id"):
        return redirect(url_for("history"))
    error = None
    if request.method == "POST":
        check_csrf()
        username = request.form.get("username", "").strip().lower()
        email = (request.form.get("email") or "").strip().lower()
        pw, pw2 = request.form.get("password", ""), request.form.get("confirm", "")
        if not ACCOUNT_RE.match(username):
            error = "Username must be 3 to 32 letters, numbers, . _ -"
        elif email and not EMAIL_RE.match(email):
            error = "Enter a valid email address, or leave it empty."
        elif len(pw) < MIN_PASSWORD_LEN:
            error = "Password must be at least 8 characters."
        elif len(pw) > MAX_PASSWORD_LEN:
            error = "Password is too long (128 characters maximum)."
        elif _weak_password(pw, username):
            error = WEAK_PASSWORD_MESSAGE
        elif _password_breached(pw):
            error = BREACHED_PASSWORD_MESSAGE
        elif pw != pw2:
            error = "Passwords do not match."
        elif EMAIL_VERIFICATION and not email:
            error = "Email is required to create an account."
        elif EMAIL_VERIFICATION:
            error = _start_signup(username, email, pw)
            if not error:
                return redirect(url_for("register_verify"))
        else:
            try:
                with get_db() as db:
                    cur = db.execute(
                        "INSERT INTO users (username, password_hash, created_at, email)"
                        " VALUES (?,?,?,?)",
                        (username, generate_password_hash(pw), utcnow(), email or None))
                    uid = cur.lastrowid
            except sqlite3.IntegrityError:
                error = "That username is already taken."
            else:
                last = session.get("last_scan")
                reset_session(keep=("lang",))
                session["user_id"], session["username"] = uid, username
                if last:
                    session["last_scan"] = last
                create_session(uid)
                return redirect(url_for("history"))
    return render_template("auth.html", mode="register", error=error)


# --------------------------------------------------- email verification --
EMAIL_VERIFICATION = os.environ.get(
    "REQUIRE_EMAIL_VERIFICATION", "1" if SMTP_HOST else "0") == "1"
PUBLIC_DEPLOYMENT = os.environ.get("PUBLIC_DEPLOYMENT", "0") == "1"
if PUBLIC_DEPLOYMENT:
    if not SMTP_HOST:
        raise SystemExit("PUBLIC_DEPLOYMENT=1 needs SMTP_HOST for email verification.")
    EMAIL_VERIFICATION = True
CAPTCHA_ENABLED = PUBLIC_DEPLOYMENT or os.environ.get("CAPTCHA", "1") == "1"
if not EMAIL_VERIFICATION:
    log.warning("Email verification for new accounts is OFF (set SMTP_HOST to enable it).")
SIGNUP_CODE_SECONDS = 600
signup_limiter = Limiter(5, 3600)


def _code_hash(token, code):
    return hmac.new(app.secret_key.encode(), f"{token}:{code}".encode(),
                    hashlib.sha256).hexdigest()


def _start_signup(username, email, password):
    """Store a pending account and mail its code. Return an error or None."""
    if signup_limiter.blocked(client_ip()) or signup_limiter.blocked(email):
        return "Too many requests. Please try again later."
    with get_db() as db:
        if db.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
            return "That username is already taken."
        taken = db.execute("SELECT 1 FROM users WHERE lower(email)=?", (email,)).fetchone()
    signup_limiter.hit(client_ip())
    signup_limiter.hit(email)
    token, code = secrets.token_urlsafe(24), f"{secrets.randbelow(10**6):06d}"
    # Same page either way, so nobody can learn which emails are registered.
    body = ("This email already has an account. Log in or reset your password."
            if taken else f"Your verification code is {code}. It expires in 10 minutes.")
    if not _send_alert_email(email, "Verify your email", body):
        return "Could not send the email. Please try again later."
    with get_db() as db:
        db.execute("DELETE FROM pending_signups WHERE expires_at<? OR email=?",
                   (utcnow(), email))
        if not taken:
            db.execute("INSERT INTO pending_signups VALUES (?,?,?,?,?,?,0)",
                       (token, username, email, generate_password_hash(password),
                        _code_hash(token, code), _utc_after(SIGNUP_CODE_SECONDS)))
    session["signup"] = token
    return None


@app.route("/register/verify", methods=["GET", "POST"])
def register_verify():
    token = session.get("signup")
    if not token:
        return redirect(url_for("register"))
    error = None
    if request.method == "POST":
        check_csrf()
        error = "Wrong or expired code."
        code = request.form.get("code", "").strip()
        with get_db() as db:
            # count the attempt first so parallel guesses cannot exceed the cap
            counted = db.execute(
                "UPDATE pending_signups SET attempts=attempts+1"
                " WHERE token=? AND attempts<5 AND expires_at>?", (token, utcnow())).rowcount
            row = db.execute("SELECT * FROM pending_signups WHERE token=?",
                             (token,)).fetchone()
        if counted and row and hmac.compare_digest(row["code_hash"], _code_hash(token, code)):
            try:
                with get_db() as db:
                    if db.execute("SELECT 1 FROM users WHERE lower(email)=?",
                                  (row["email"],)).fetchone():
                        raise sqlite3.IntegrityError
                    uid = db.execute(
                        "INSERT INTO users (username, password_hash, created_at, email)"
                        " VALUES (?,?,?,?)", (row["username"], row["password_hash"],
                                              utcnow(), row["email"])).lastrowid
                    db.execute("UPDATE users SET email_verified=1 WHERE id=?", (uid,))
                    db.execute("DELETE FROM pending_signups WHERE token=?", (token,))
            except sqlite3.IntegrityError:
                error = "That username is already taken."
            else:
                last = session.get("last_scan")
                reset_session(keep=("lang",))
                session["user_id"], session["username"] = uid, row["username"]
                if last:
                    session["last_scan"] = last
                create_session(uid)
                _remember_device(uid)
                return redirect(url_for("history"))
    return render_template("verify.html", error=error)


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user_id"):
        return redirect(url_for("history"))
    error = None
    if request.method == "POST":
        check_csrf()
        if login_limiter.blocked(client_ip()):
            error = "Too many failed attempts. Try again in 10 minutes."
        else:
            username = request.form.get("username", "").strip().lower()
            password = request.form.get("password", "")
            with get_db() as db:
                row = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            if row and row["disabled"] and check_password_hash(
                    row["password_hash"], password[:MAX_PASSWORD_LEN]):
                error = "This account has been disabled."
            elif row and _account_locked(row):
                login_limiter.hit(client_ip())
                error = "Too many failed attempts for this account. Try again in 15 minutes."
            else:
                ok = False
                if row and len(password) <= MAX_PASSWORD_LEN:
                    ok = check_password_hash(row["password_hash"], password)
                else:
                    # burn similar time so unknown usernames / oversized input
                    # are not obviously different
                    check_password_hash(_DUMMY_PASSWORD_HASH,
                                        password[:MAX_PASSWORD_LEN] or "x")
                if ok and row["totp_enabled"] and not _trusted_device_valid(row["id"]):
                    reset_session(keep=("lang", "last_scan"))
                    session["pre2fa"] = [row["id"], _utc_after(300)]
                    return redirect(url_for("login_2fa"))
                if ok:
                    _reset_failed_logins(row["id"], client_ip())
                    last = session.get("last_scan")
                    reset_session(keep=("lang",))
                    session["user_id"], session["username"] = row["id"], row["username"]
                    if last:
                        session["last_scan"] = last
                    create_session(row["id"])
                    return redirect(url_for("history"))
                if row:
                    _register_failed_login(row["id"])
                log.warning("Failed login: user_id=%s ip=%s",
                            row["id"] if row else "unknown", client_ip())
                login_limiter.hit(client_ip())
                error = "Wrong username or password."
    return render_template("auth.html", mode="login", error=error)


@app.route("/logout", methods=["POST"])
def logout():
    check_csrf()
    raw = session.get("sid")
    if raw:
        revoke_session_raw(raw)
    reset_session(keep=("lang",))
    return redirect(url_for("home"))


@app.route("/history")
def history():
    uid = session.get("user_id")
    if not uid:
        return redirect(url_for("login"))
    with get_db() as db:
        rows = db.execute(
            "SELECT id, risk_score, risk_level, breach_count, created_at, details"
            " FROM scans WHERE user_id=? ORDER BY id DESC LIMIT 100", (uid,)).fetchall()
    scans = []
    for r in rows:
        details = json.loads(r["details"]) if r["details"] else {}
        scans.append({
            "id": r["id"], "score": r["risk_score"], "level": r["risk_level"],
            "breaches": r["breach_count"], "date": r["created_at"],
            "identifier": details.get("identifier", ""),
            "type": details.get("scan_type", "email"),
            "profiles": len(details.get("profiles") or []),
            "cls": re.sub(r"[^a-z0-9]+", "-", r["risk_level"].lower()).strip("-"),
        })
    return render_template("history.html", scans=scans)


# --------------------------------------------------------------- watchlist --
def _row_value(row, key, default=None):
    try:
        return row[key]
    except (KeyError, IndexError, TypeError):
        return default


def _watch_identifier(value):
    value = (value or "").strip().lower()
    if EMAIL_RE.match(value):
        return value, "email"
    if HANDLE_RE.match(value):
        return value, "username"
    return None, None


def _scan_for_watch(item):
    reuse, mfa = _with_prefs(_row_value(item, "user_id"), _row_value(item, "reuse"),
                             _row_value(item, "mfa"))
    if item["kind"] == "email":
        return perform_email_scan(item["identifier"], reuse=reuse, mfa=mfa,
                                  consent=bool(item["consent"]))
    return perform_username_scan(item["identifier"], reuse=reuse, mfa=mfa,
                                 consent=bool(item["consent"]))


def check_watch_item(item, user_id, save=True):
    """Re-scan one watchlist entry, notify about new findings, update baseline.

    A failed lookup (network error, rate limit, rejected key, ...) never
    overwrites the baseline and never produces false "new breach" alerts.
    """
    result = _scan_for_watch(item)
    status = result.get("status")
    if status not in ("found", "clean", "osint"):
        result["scan_id"] = None
        result["new_breaches"] = []
        result["new_profiles"] = []
        result["check_failed"] = True
        return result

    names = sorted({b.get("Name", "") for b in result["breaches"] if b.get("Name")})
    sites = sorted({p.get("site", "") for p in result["profiles"] if p.get("site")})
    previous_names = set(_unpack_names(_row_value(item, "last_breach_names", "")))
    previous_sites = set(_unpack_names(_row_value(item, "last_profiles", "")))
    first = _row_value(item, "last_checked") is None
    new_names = [n for n in names if n not in previous_names]
    new_sites = [s for s in sites if s not in previous_sites]

    messages = []
    if first and (names or sites):
        messages.append((f"Monitoring started for {item['identifier']}",
                         f"Baseline: {len(names)} breach(es) and {len(sites)} public profile(s)."))
    if not first:
        if new_names:
            messages.append((f"New breach found for {item['identifier']}",
                             "New since the last check: " + ", ".join(new_names[:10])))
        if new_sites:
            messages.append((f"New public profile for {item['identifier']}",
                             "New since the last check: " + ", ".join(new_sites[:10])))

    for title, body in messages:
        notify(user_id, title, body, item["id"])
    if messages:
        with get_db() as db:
            row = db.execute("SELECT email FROM users WHERE id=?", (user_id,)).fetchone()
        email = row["email"] if row else None
        if email:
            for title, body in messages:
                _send_alert_email(email, "[Digital Identity Scanner] " + title, body)

    scan_id = None
    if save:
        scan_id = save_scan(
            item["identifier"], result["status"], result["score"], result["level"],
            result["breaches"], result["factors"], result["footprint"], user_id,
            profiles=result["profiles"], source=result["source"],
            scan_type=result["scan_type"], sites_checked=result["sites_checked"],
            sites_failed=result["sites_failed"], analytics=result["analytics"],
            domain_result=result["domain"], threat=result["threat"],
            avatar_groups=result["avatar_groups"], radar=result["radar"],
            reuse=result.get("reuse"), mfa=result.get("mfa"),
            gravatar=result.get("gravatar"), exposure=result.get("exposure"))

    with get_db() as db:
        db.execute(
            "UPDATE watchlist SET last_checked=?, last_score=?, last_status=?,"
            " last_breach_names=?, last_profiles=?, last_checked_ts=? WHERE id=?",
            (utcnow(), result["score"], result["status"], _pack_names(names),
             _pack_names(sites), int(time.time()), item["id"]))
    result["scan_id"] = scan_id
    result["new_breaches"] = new_names
    result["new_profiles"] = new_sites
    result["check_failed"] = False
    return result


def check_all_watchlists(user_id=None, timeout=None):
    """Monitor every (or one user's) watchlist entry within a hard deadline."""
    with get_db() as db:
        if user_id is None:
            rows = db.execute("SELECT * FROM watchlist WHERE user_id IN"
                              " (SELECT id FROM users WHERE disabled=0) ORDER BY id").fetchall()
        else:
            rows = db.execute("SELECT * FROM watchlist WHERE user_id=? ORDER BY id",
                              (user_id,)).fetchall()
    if not rows:
        return
    timeout = WATCHLIST_BATCH_TIMEOUT if timeout is None else timeout
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=4,
                                                 thread_name_prefix="watch-check")
    futures = [pool.submit(check_watch_item, row, row["user_id"]) for row in rows]
    try:
        done, pending = concurrent.futures.wait(futures, timeout=timeout)
        for future in done:
            try:
                future.result()
            except Exception as exc:
                log.warning("Watchlist check failed: %s", exc)
        if pending:
            log.warning("Watchlist batch timed out; %d check(s) still running", len(pending))
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def _monitor_loop():
    while True:
        try:
            purge_expired()
            check_all_watchlists()
        except Exception as exc:
            log.warning("Monitor loop error: %s", exc)
        time.sleep(max(5, MONITOR_INTERVAL_MINUTES) * 60)


def _watch_items(uid):
    with get_db() as db:
        rows = db.execute(
            "SELECT * FROM watchlist WHERE user_id=? ORDER BY id DESC", (uid,)).fetchall()
    items = []
    for row in rows:
        item = dict(row)
        item["level_class"] = ""
        if row["last_score"] is not None:
            item["level_class"] = "high" if row["last_score"] >= 60 else (
                "moderate" if row["last_score"] >= 30 else "low")
        items.append(item)
    return items


@app.route("/watchlist")
def watchlist():
    uid = session.get("user_id")
    if not uid:
        return redirect(url_for("login"))
    return render_template("watchlist.html", items=_watch_items(uid))


@app.route("/watchlist/add", methods=["POST"])
def watchlist_add():
    uid = session.get("user_id")
    if not uid:
        return redirect(url_for("login"))
    check_csrf()
    identifier, kind = _watch_identifier(request.form.get("identifier"))
    if not identifier:
        return render_template("watchlist.html", items=_watch_items(uid), error=
                               "Enter a valid email, or a username of 3 to 64 letters, numbers, . _ -")
    consent = 1 if request.form.get("threat_check") == "1" else 0
    with get_db() as db:
        exists = db.execute(
            "SELECT id FROM watchlist WHERE user_id=? AND identifier=?",
            (uid, identifier)).fetchone()
        count = db.execute("SELECT COUNT(*) FROM watchlist WHERE user_id=?",
                           (uid,)).fetchone()[0]
        if not exists and count >= MAX_WATCHLIST:
            message = translate(
                "Your watchlist is full (maximum {max} identifiers).",
                getattr(g, "lang", "en")).format(max=MAX_WATCHLIST)
            return render_template("watchlist.html", items=_watch_items(uid),
                                   error=message)
        if not exists:
            db.execute(
                "INSERT INTO watchlist (user_id, identifier, kind, created_at, consent)"
                " VALUES (?,?,?,?,?)", (uid, identifier, kind, utcnow(), consent))
    return redirect(url_for("watchlist"))


@app.route("/watchlist/<int:item_id>/remove", methods=["POST"])
def watchlist_remove(item_id):
    uid = session.get("user_id")
    if not uid:
        return redirect(url_for("login"))
    check_csrf()
    with get_db() as db:
        db.execute("DELETE FROM watchlist WHERE id=? AND user_id=?", (item_id, uid))
    return redirect(url_for("watchlist"))


@app.route("/watchlist/<int:item_id>/check", methods=["POST"])
def watchlist_check(item_id):
    uid = session.get("user_id")
    if not uid:
        return redirect(url_for("login"))
    check_csrf()
    if watch_limiter.blocked(client_ip()):
        return redirect(url_for("watchlist"))
    watch_limiter.hit(client_ip())
    with get_db() as db:
        item = db.execute("SELECT * FROM watchlist WHERE id=? AND user_id=?",
                          (item_id, uid)).fetchone()
    if not item:
        abort(404)
    try:
        result = check_watch_item(item, uid)
    except Exception as exc:
        log.warning("Watchlist check failed for %s: %s", item["identifier"], exc)
        return redirect(url_for("watchlist"))
    if result.get("scan_id"):
        session["last_scan"] = result["scan_id"]
        return redirect(url_for("view_scan", scan_id=result["scan_id"]))
    return redirect(url_for("watchlist"))


@app.route("/watchlist/check-all", methods=["POST"])
def watchlist_check_all():
    uid = session.get("user_id")
    if not uid:
        return redirect(url_for("login"))
    check_csrf()
    if watch_limiter.blocked(client_ip()):
        return redirect(url_for("watchlist"))
    watch_limiter.hit(client_ip())
    check_all_watchlists(user_id=uid)
    return redirect(url_for("watchlist"))


# ----------------------------------------------------------- notifications --
@app.route("/notifications")
def notifications():
    uid = session.get("user_id")
    if not uid:
        return redirect(url_for("login"))
    with get_db() as db:
        rows = db.execute(
            "SELECT * FROM notifications WHERE user_id=? ORDER BY id DESC LIMIT 100",
            (uid,)).fetchall()
    return render_template("notifications.html", items=rows)


@app.route("/notifications/read", methods=["POST"])
def notifications_read():
    uid = session.get("user_id")
    if not uid:
        return redirect(url_for("login"))
    check_csrf()
    with get_db() as db:
        db.execute("UPDATE notifications SET read_at=? WHERE user_id=? AND read_at IS NULL",
                   (utcnow(), uid))
    return redirect(url_for("notifications"))


# ------------------------------------------------------------ privacy centre --
def _public_base_url():
    """Canonical external URL for links (falls back to the current request)."""
    return PUBLIC_BASE_URL or request.url_root.rstrip("/")


def _revoke_other_sessions(uid):
    current = _token_hash(session.get("sid", ""))
    with get_db() as db:
        db.execute("UPDATE user_sessions SET revoked=1 WHERE user_id=? AND token_hash!=?",
                   (uid, current))


def _confirm_credentials(row, password):
    """Re-check the account password (rate-limited per user and IP)."""
    if not row or not isinstance(password, str) or len(password) > MAX_PASSWORD_LEN:
        return False
    key = f"{row['id']}:{client_ip()}"
    if cred_limiter.blocked(key):
        return False
    if not check_password_hash(row["password_hash"], password):
        cred_limiter.hit(key)
        return False
    if row["totp_enabled"] and not _trusted_device_valid(row["id"]) and not _second_factor(
            row, request.form.get("code", "")):
        cred_limiter.hit(key)
        return False
    return True


@app.route("/account")
def account():
    uid = session.get("user_id")
    if not uid:
        return redirect(url_for("login"))
    with get_db() as db:
        user = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        sessions = db.execute(
            "SELECT id, created_at, last_seen, ip, user_agent, token_hash FROM user_sessions"
            " WHERE user_id=? AND revoked=0 ORDER BY last_seen DESC LIMIT 20", (uid,)).fetchall()
        keys = db.execute(
            "SELECT id, name, prefix, created_at, last_used FROM api_keys"
            " WHERE user_id=? AND revoked=0 ORDER BY id DESC", (uid,)).fetchall()
    if not user:
        reset_session(keep=("lang",))
        return redirect(url_for("login"))
    current = _token_hash(session.get("sid", ""))
    session_rows = [dict(row, current=(row["token_hash"] == current)) for row in sessions]
    new_key = _pop_one_time(uid, "api_key")
    saved_reuse, saved_mfa = _user_prefs(uid)
    profile_choices = {
        "reuse": {"some": "yes", "same": "yes", "unique": "no"}.get(saved_reuse, "unsure"),
        "mfa": {"app": "yes", "sms": "yes", "none": "no"}.get(saved_mfa, "unsure"),
    }
    return render_template(
        "account.html", user=user, sessions=session_rows, keys=keys,
        new_key=new_key, profile_choices=profile_choices,
        smtp_ready=bool(SMTP_HOST))


@app.route("/account/security-profile", methods=["POST"])
def account_security_profile():
    """Remembered answers used by every later scan of this account."""
    uid = session.get("user_id")
    if not uid:
        return redirect(url_for("login"))
    check_csrf()
    reuse = ANSWER_REUSE.get(request.form.get("reuse"))
    mfa = ANSWER_MFA.get(request.form.get("mfa"))
    with get_db() as db:
        db.execute("UPDATE users SET pref_reuse=?, pref_mfa=? WHERE id=?", (reuse, mfa, uid))
    return redirect(url_for("account"))


@app.route("/account/profile", methods=["POST"])
def account_profile():
    uid = session.get("user_id")
    if not uid:
        return redirect(url_for("login"))
    check_csrf()
    email = (request.form.get("email") or "").strip().lower()
    if email and not EMAIL_RE.match(email):
        return redirect(url_for("account"))
    with get_db() as db:
        if not EMAIL_VERIFICATION:
            db.execute("UPDATE users SET email=?, email_verified=0 WHERE id=?",
                       (email or None, uid))
        else:
            session["account_notice"] = ("Email verification is on: use the"
                                         " Verify my email button instead.")
    return redirect(url_for("account"))


@app.route("/account/password", methods=["POST"])
def account_password():
    uid = session.get("user_id")
    if not uid:
        return redirect(url_for("login"))
    check_csrf()
    current = request.form.get("current_password", "")
    new = request.form.get("new_password", "")
    confirm = request.form.get("confirm_password", "")
    with get_db() as db:
        user = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    key = f"{uid}:{client_ip()}"
    if not user or len(current) > MAX_PASSWORD_LEN or cred_limiter.blocked(key):
        return redirect(url_for("account"))
    if not check_password_hash(user["password_hash"], current):
        cred_limiter.hit(key)
        return redirect(url_for("account"))
    if not _password_length_ok(new) or _weak_password(new) or new != confirm:
        return redirect(url_for("account"))
    if _password_breached(new):
        session["account_notice"] = BREACHED_PASSWORD_MESSAGE
        return redirect(url_for("account"))
    with get_db() as db:
        db.execute("UPDATE users SET password_hash=? WHERE id=?",
                   (generate_password_hash(new), uid))
        db.execute("UPDATE password_resets SET used=1 WHERE user_id=? AND used=0", (uid,))
    _revoke_other_sessions(uid)
    _revoke_trusted_devices(uid, keep_current=True)
    return redirect(url_for("account"))


@app.route("/forgot", methods=["GET", "POST"])
def forgot_password():
    if session.get("user_id"):
        return redirect(url_for("history"))
    message = None
    error = None
    if request.method == "POST":
        check_csrf()
        if reset_limiter.blocked(client_ip()):
            error = "Too many requests. Please wait a few minutes and try again."
        else:
            reset_limiter.hit(client_ip())
            email = (request.form.get("email") or "").strip().lower()
            if not EMAIL_RE.match(email):
                error = "Enter a valid email address."
            else:
                with get_db() as db:
                    user = db.execute(
                        "SELECT id, email FROM users WHERE lower(email)=?",
                        (email,)).fetchone()
                if user and user["email"]:
                    token = secrets.token_urlsafe(32)
                    with get_db() as db:
                        db.execute(
                            "INSERT INTO password_resets (user_id, token_hash, expires_at)"
                            " VALUES (?,?,?)",
                            (user["id"], _token_hash(token), _utc_after(RESET_TOKEN_TTL)))
                    link = f"{_public_base_url()}/reset/{token}"
                    sent = _send_alert_email(
                        user["email"], "[Digital Identity Scanner] Password reset",
                        "Use this link within 30 minutes to choose a new password:\n\n"
                        f"{link}\n\nIf you did not ask for this, ignore this email.")
                    if not sent:
                        log.warning("Password reset requested but SMTP is not configured")
                message = ("If an account with that email exists, a password reset link "
                           "has been sent.")
    return render_template("reset_request.html", message=message, error=error)


def _valid_reset(token):
    if not token or len(token) > 200:
        return None
    with get_db() as db:
        return db.execute(
            "SELECT * FROM password_resets WHERE token_hash=? AND used=0 AND expires_at>?",
            (_token_hash(token), utcnow())).fetchone()


@app.route("/reset/<token>", methods=["GET", "POST"])
def reset_password(token):
    row = _valid_reset(token)
    if not row:
        return render_template(
            "reset_password.html", token="", valid=False, error=None,
            bad_link="This reset link is invalid or has expired.")
    error = None
    if request.method == "POST":
        check_csrf()
        new = request.form.get("password", "")
        confirm = request.form.get("confirm", "")
        if not _password_length_ok(new) or _weak_password(new):
            error = "Password must be 8 to 128 characters."
        elif new != confirm:
            error = "Passwords do not match."
        elif _password_breached(new):
            error = BREACHED_PASSWORD_MESSAGE
        else:
            with get_db() as db:
                db.execute(
                    "UPDATE users SET password_hash=? WHERE id=?",
                    (generate_password_hash(new), row["user_id"]))
                db.execute("DELETE FROM login_attempts WHERE user_id=?", (row["user_id"],))
                db.execute("UPDATE password_resets SET used=1 WHERE user_id=? AND used=0",
                           (row["user_id"],))
                db.execute("UPDATE user_sessions SET revoked=1 WHERE user_id=?",
                           (row["user_id"],))
                _revoke_trusted_devices(row["user_id"], db=db)
            reset_session(keep=("lang",))
            g.clear_trust_cookie = True
            return redirect(url_for("login"))
    return render_template("reset_password.html", token=token, valid=True,
                           error=error, bad_link=None)


@app.route("/account/sessions/<int:session_id>/revoke", methods=["POST"])
def account_revoke_session(session_id):
    uid = session.get("user_id")
    if not uid:
        return redirect(url_for("login"))
    check_csrf()
    with get_db() as db:
        row = db.execute("SELECT token_hash FROM user_sessions WHERE id=? AND user_id=?",
                         (session_id, uid)).fetchone()
        db.execute("UPDATE user_sessions SET revoked=1 WHERE id=? AND user_id=?",
                   (session_id, uid))
    if row and row["token_hash"] == _token_hash(session.get("sid", "")):
        reset_session(keep=("lang",))
        return redirect(url_for("login"))
    return redirect(url_for("account"))


@app.route("/account/sessions/revoke-others", methods=["POST"])
def account_revoke_others():
    uid = session.get("user_id")
    if not uid:
        return redirect(url_for("login"))
    check_csrf()
    current = _token_hash(session.get("sid", ""))
    with get_db() as db:
        db.execute("UPDATE user_sessions SET revoked=1 WHERE user_id=? AND token_hash!=?",
                   (uid, current))
    _revoke_trusted_devices(uid, keep_current=True)
    return redirect(url_for("account"))


@app.route("/account/trusted-device/forget", methods=["POST"])
def account_forget_trust():
    """Forget trusted browsers; this one will confirm a code once again."""
    uid = session.get("user_id")
    if not uid:
        return redirect(url_for("login"))
    check_csrf()
    _revoke_trusted_devices(uid)
    return redirect(url_for("account"))


@app.route("/account/api-keys/create", methods=["POST"])
def account_api_key_create():
    uid = session.get("user_id")
    if not uid:
        return redirect(url_for("login"))
    check_csrf()
    name = (request.form.get("name") or "API key").strip()[:40] or "API key"
    with get_db() as db:
        count = db.execute(
            "SELECT COUNT(*) FROM api_keys WHERE user_id=? AND revoked=0",
            (uid,)).fetchone()[0]
        if count >= MAX_API_KEYS:
            return redirect(url_for("account"))
        raw = "ds_" + secrets.token_urlsafe(24)
        db.execute(
            "INSERT INTO api_keys (user_id, name, key_hash, prefix, created_at)"
            " VALUES (?,?,?,?,?)",
            (uid, name, _token_hash(raw), raw[:12], utcnow()))
    _store_one_time(uid, "api_key", raw)
    return redirect(url_for("account"))


@app.route("/account/api-keys/<int:key_id>/revoke", methods=["POST"])
def account_api_key_revoke(key_id):
    uid = session.get("user_id")
    if not uid:
        return redirect(url_for("login"))
    check_csrf()
    with get_db() as db:
        db.execute("UPDATE api_keys SET revoked=1 WHERE id=? AND user_id=?", (key_id, uid))
    return redirect(url_for("account"))


@app.route("/account/export", methods=["POST"])
def account_export():
    uid = session.get("user_id")
    if not uid:
        return redirect(url_for("login"))
    check_csrf()
    with get_db() as db:
        user = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        if not _confirm_credentials(user, request.form.get("password", "")):
            return redirect(url_for("account"))
        profile = db.execute(
            "SELECT id, username, email, created_at, pref_reuse, pref_mfa FROM users WHERE id=?",
            (uid,)).fetchone()
        scans = db.execute("SELECT id, created_at, details FROM scans WHERE user_id=?"
                           " ORDER BY id", (uid,)).fetchall()
        watch = db.execute("SELECT * FROM watchlist WHERE user_id=? ORDER BY id",
                           (uid,)).fetchall()
        notes = db.execute("SELECT * FROM notifications WHERE user_id=? ORDER BY id",
                           (uid,)).fetchall()
        keys = db.execute("SELECT name, prefix, created_at, last_used FROM api_keys"
                          " WHERE user_id=? AND revoked=0", (uid,)).fetchall()
        trust = db.execute(
            "SELECT user_agent, created_at, last_used, expires_at FROM trusted_devices"
            " WHERE user_id=? AND revoked=0 AND expires_at>? ORDER BY id",
            (uid, utcnow())).fetchall()
    payload = {
        "exported_at": utcnow(),
        "profile": dict(profile) if profile else {},
        "scans": [{"id": row["id"], "created_at": row["created_at"],
                   "details": json.loads(row["details"] or "{}")} for row in scans],
        "watchlist": [dict(row) for row in watch],
        "notifications": [dict(row) for row in notes],
        "api_keys": [dict(row) for row in keys],
        "trusted_browsers": [dict(row) for row in trust],
    }
    return Response(
        json.dumps(payload, indent=2, ensure_ascii=False), mimetype="application/json",
        headers={"Content-Disposition": "attachment; filename=my-data-export.json"})


USER_DATA_TABLES = ("scans", "watchlist", "notifications", "user_sessions",
                    "api_keys", "password_resets", "one_time_secrets", "login_attempts",
                    "trusted_devices")


def _delete_user_data(db, user_id):
    """Delete user-owned rows and email-keyed codes/sign-ups for that user."""
    row = db.execute("SELECT email FROM users WHERE id=?", (user_id,)).fetchone()
    email = str((row["email"] if row and row["email"] else "") or "").strip().lower()
    for table in USER_DATA_TABLES:
        db.execute(f"DELETE FROM {table} WHERE user_id=?", (user_id,))
    if email:
        for table in ("email_codes", "pending_signups"):
            db.execute(f"DELETE FROM {table} WHERE lower(email)=?", (email,))


@app.route("/account/delete", methods=["POST"])
def account_delete():
    uid = session.get("user_id")
    if not uid:
        return redirect(url_for("login"))
    check_csrf()
    with get_db() as db:
        user = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not _confirm_credentials(user, request.form.get("password", "")):
        return redirect(url_for("account"))
    with get_db() as db:
        _delete_user_data(db, uid)
        db.execute("DELETE FROM users WHERE id=?", (uid,))
    reset_session(keep=("lang",))
    g.clear_trust_cookie = True
    return redirect(url_for("home"))


# ----------------------------------------------------------------- REST API --
api_limiter = Limiter(60, 60)
cred_limiter = Limiter(10, 600)   # password re-checks on account actions


def _api_user():
    """Authenticate an API key from the X-API-Key header only.

    Query-string keys are refused because URLs end up in access logs and
    browser history.  Returns the key row (or None).
    """
    key = (request.headers.get("X-API-Key") or "").strip()
    if not key.startswith("ds_") or len(key) > 200:
        return None
    with get_db() as db:
        row = db.execute("SELECT * FROM api_keys WHERE key_hash=? AND revoked=0"
            " AND user_id IN (SELECT id FROM users WHERE disabled=0)",
                         (_token_hash(key),)).fetchone()
        if not row:
            return None
        db.execute("UPDATE api_keys SET last_used=? WHERE id=?", (utcnow(), row["id"]))
    return row


def _api_payload(identifier, result, scan_id, base_url=None):
    reuse = _clean_choice(result.get("reuse"), REUSE_POINTS)
    mfa = _clean_choice(result.get("mfa"), MFA_POINTS)
    base = (base_url or PUBLIC_BASE_URL or request.url_root).rstrip("/")
    return {
        "scan_id": scan_id,
        "identifier": identifier,
        "status": result["status"],
        "risk_score": result["score"],
        "risk_level": result["level"],
        "risk_factors": result["factors"],
        "footprint": result["footprint"],
        "recommendations": [text for _, text in build_recommendations(
            result["status"], result["breaches"], result["factors"],
            result["footprint"], result["profiles"], threat=result["threat"],
            domain_result=result["domain"], reuse=reuse, mfa=mfa)],
        "source": result["source"],
        "scan_type": result["scan_type"],
        "breaches": result["breaches"],
        "profiles": result["profiles"],
        "sites_checked": result["sites_checked"],
        "sites_failed": result["sites_failed"],
        "analytics": result["analytics"],
        "domain": result["domain"],
        "threat": result["threat"],
        "avatar_groups": result["avatar_groups"],
        "radar": result["radar"],
        "reuse": reuse,
        "mfa": mfa,
        # PDF download requires the same X-API-Key header (see /api/v1/scans/<id>/pdf)
        "pdf_url": f"{base}/api/v1/scans/{scan_id}/pdf" if scan_id else None,
    }


@app.route("/api/v1/scan", methods=["POST"])
def api_scan():
    key_row = _api_user()
    if not key_row:
        return jsonify({"error": "missing_or_invalid_api_key",
                        "hint": "Create a key in Account -> API keys and send it as X-API-Key."}), 401
    uid = key_row["user_id"]
    limiter_key = key_row["key_hash"]
    if api_limiter.blocked(limiter_key):
        return jsonify({"error": "rate_limited"}), 429
    api_limiter.hit(limiter_key)
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"error": "invalid_body"}), 400
    identifier = str(data.get("identifier") or "").strip().lower()
    if not identifier:
        return jsonify({"error": "identifier_required"}), 400
    is_email = bool(EMAIL_RE.match(identifier))
    if not is_email and not HANDLE_RE.match(identifier):
        return jsonify({"error": "invalid_identifier"}), 400

    exposure = _clean_exposure(data.get("exposure") or [])[:10]
    # Consent must be a real JSON boolean, not a truthy string like "false".
    consent = data.get("threat_check") is True
    reuse, mfa = _with_prefs(uid, data.get("reuse"), data.get("mfa"))
    try:
        if is_email:
            result = perform_email_scan(identifier, reuse, mfa, exposure, consent)
        else:
            result = perform_username_scan(identifier, reuse, mfa, exposure, consent)
    except Exception as exc:
        log.error("API scan failed: %s", exc)
        return jsonify({"error": "scan_failed"}), 502
    if result.get("status") not in ("found", "clean", "osint"):
        # Do not store failed/rate-limited lookups as if they were clean scans.
        return jsonify({"error": "scan_failed", "status": result.get("status")}), 502
    scan_id = save_scan(
        identifier, result["status"], result["score"], result["level"],
        result["breaches"], result["factors"], result["footprint"], uid,
        profiles=result["profiles"], source=result["source"],
        scan_type=result["scan_type"], sites_checked=result["sites_checked"],
        sites_failed=result["sites_failed"], analytics=result["analytics"],
        domain_result=result["domain"], threat=result["threat"],
        avatar_groups=result["avatar_groups"], radar=result["radar"],
        reuse=result.get("reuse"), mfa=result.get("mfa"),
        gravatar=result.get("gravatar"), exposure=result.get("exposure"))
    return jsonify(_api_payload(identifier, result, scan_id))


@app.route("/api/v1/scans/<int:scan_id>")
def api_get_scan(scan_id):
    key_row = _api_user()
    if not key_row:
        return jsonify({"error": "missing_or_invalid_api_key"}), 401
    uid = key_row["user_id"]
    if api_limiter.blocked(key_row["key_hash"]):
        return jsonify({"error": "rate_limited"}), 429
    api_limiter.hit(key_row["key_hash"])
    with get_db() as db:
        row = db.execute("SELECT * FROM scans WHERE id=? AND user_id=?",
                         (scan_id, uid)).fetchone()
    if not row or not row["details"]:
        return jsonify({"error": "not_found"}), 404
    details = json.loads(row["details"] or "{}")
    ident = details.get("identifier", "")
    result = {
        "status": details.get("status", row["status"]),
        "score": row["risk_score"], "level": row["risk_level"],
        "factors": details.get("risk_factors", []),
        "footprint": details.get("footprint", []),
        "breaches": details.get("breaches", []),
        "profiles": details.get("profiles", []),
        "source": details.get("source", ""),
        "scan_type": details.get("scan_type", "email"),
        "sites_checked": details.get("sites_checked", 0),
        "sites_failed": details.get("sites_failed", 0),
        "analytics": details.get("analytics"), "domain": details.get("domain"),
        "threat": details.get("threat"),
        "avatar_groups": details.get("avatar_groups", []),
        "radar": details.get("radar", []),
        "reuse": details.get("reuse"), "mfa": details.get("mfa"),
    }
    return jsonify(_api_payload(ident, result, scan_id))


OPENAPI_SPEC = {
    "openapi": "3.0.3",
    "info": {
        "title": "Digital Identity Risk Scanner API",
        "version": "1.0.0",
        "description": "Run breach/OSINT scans programmatically. Create an API key in "
                       "Account -> API keys, then send it in the X-API-Key header.",
    },
    "servers": [{"url": PUBLIC_BASE_URL}],
    "security": [{"ApiKeyAuth": []}],
    "components": {
        "securitySchemes": {
            "ApiKeyAuth": {"type": "apiKey", "in": "header", "name": "X-API-Key"}
        }
    },
    "paths": {
        "/api/v1/scan": {
            "post": {
                "summary": "Start a scan",
                "description": "Email addresses use breach data (XposedOrNot/HIBP) plus "
                               "DNS posture; usernames use the public OSINT search.",
                "requestBody": {
                    "required": True,
                    "content": {"application/json": {"schema": {
                        "type": "object",
                        "required": ["identifier"],
                        "properties": {
                            "identifier": {"type": "string",
                                           "example": "test@example.com"},
                            "reuse": {"type": "string", "enum": ["unique", "some", "same"]},
                            "mfa": {"type": "string", "enum": ["app", "sms", "none"]},
                            "exposure": {"type": "array", "items": {"type": "string"}},
                            "threat_check": {"type": "boolean", "default": False},
                        },
                    }}},
                },
                "responses": {
                    "200": {"description": "Scan result"},
                    "400": {"description": "Invalid identifier"},
                    "401": {"description": "Missing or invalid API key"},
                    "429": {"description": "Rate limit"},
                },
            }
        },
        "/api/v1/scans/{scan_id}": {
            "get": {
                "summary": "Read one of your saved scans",
                "parameters": [{"name": "scan_id", "in": "path", "required": True,
                                "schema": {"type": "integer"}}],
                "responses": {"200": {"description": "Saved scan"},
                              "404": {"description": "Not found"}},
            }
        },
        "/api/v1/scans/{scan_id}/pdf": {
            "get": {
                "summary": "Download the PDF report for one of your saved scans",
                "parameters": [{"name": "scan_id", "in": "path", "required": True,
                                "schema": {"type": "integer"}}],
                "responses": {"200": {"description": "PDF report"},
                              "401": {"description": "Missing or invalid API key"},
                              "404": {"description": "Not found"}},
            }
        },
    },
}


@app.route("/api/openapi.json")
def openapi_spec():
    spec = dict(OPENAPI_SPEC)
    spec["servers"] = [{"url": (PUBLIC_BASE_URL or request.url_root).rstrip("/")}]
    return jsonify(spec)


@app.route("/api/docs")
def api_docs():
    return render_template("api_docs.html",
                           base_url=(PUBLIC_BASE_URL or request.url_root).rstrip("/"))


@app.route("/report/<int:scan_id>.pdf")
def report_pdf(scan_id):
    """PDF for the browser session that owns the scan (guest = last scan only)."""
    d = load_scan(scan_id)
    if not d:
        abort(404)
    if not HAS_PDF:
        return Response("PDF support is not installed. Run: pip install reportlab", 503)
    return Response(build_pdf(d, scan_id), mimetype="application/pdf", headers={
        "Content-Disposition": f"attachment; filename=risk-report-{scan_id}.pdf"})


@app.route("/api/v1/scans/<int:scan_id>/pdf")
def api_scan_pdf(scan_id):
    """PDF download for API clients; requires X-API-Key and scan ownership."""
    key_row = _api_user()
    if not key_row:
        return jsonify({"error": "missing_or_invalid_api_key"}), 401
    if api_limiter.blocked(key_row["key_hash"]):
        return jsonify({"error": "rate_limited"}), 429
    api_limiter.hit(key_row["key_hash"])
    with get_db() as db:
        row = db.execute("SELECT details FROM scans WHERE id=? AND user_id=?",
                         (scan_id, key_row["user_id"])).fetchone()
    if not row or not row["details"]:
        abort(404)
    if not HAS_PDF:
        return Response("PDF support is not installed.", 503, mimetype="text/plain")
    return Response(build_pdf(json.loads(row["details"]), scan_id),
                    mimetype="application/pdf", headers={
                        "Content-Disposition": f"attachment; filename=risk-report-{scan_id}.pdf"})


# ------------------------------------------------------------ admin routes --
def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not _admin_active():
            session.pop("admin", None)
            return redirect(url_for("admin_login"))
        return view(*args, **kwargs)
    return wrapper


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if _admin_active():
        return redirect(url_for("admin_dashboard"))
    error = None
    if request.method == "POST":
        check_csrf()
        if admin_limiter.blocked(client_ip()):
            error = "Too many failed attempts. Try again in 10 minutes."
        elif hmac.compare_digest(request.form.get("password", "").encode("utf-8"),
                                 ADMIN_PASSWORD.encode("utf-8")) and _admin_code_ok(
                                     request.form.get("code", "")):
            reset_session(keep=("lang",))
            session["admin"] = secrets.token_urlsafe(32)
            _set_meta("admin_session", f"{_token_hash(session['admin'])}|"
                                       f"{_utc_after(ADMIN_SESSION_SECONDS)}")
            _audit("login")
            return redirect(url_for("admin_dashboard"))
        else:
            admin_limiter.hit(client_ip())
            _audit("failed login")
            error = "Wrong password or code."
    return render_template("admin_login.html", error=error,
                           admin_2fa=bool(_get_meta("admin_totp")))


@app.route("/admin/logout", methods=["POST"])
def admin_logout():
    check_csrf()
    if _admin_active():
        _set_meta("admin_session", "")
        _audit("logout")
    reset_session(keep=("lang",))
    return redirect(url_for("admin_login"))


@app.route("/admin")
@admin_required
def admin_dashboard():
    with get_db() as db:
        total = db.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        avg = db.execute("SELECT AVG(risk_score) FROM scans").fetchone()[0] or 0
        breached = db.execute("SELECT COUNT(*) FROM scans WHERE breach_count > 0").fetchone()[0]
        unique = db.execute("SELECT COUNT(DISTINCT email_hash) FROM scans").fetchone()[0]
        users = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        level_rows = db.execute(
            "SELECT risk_level, COUNT(*) AS n FROM scans GROUP BY risk_level").fetchall()
        day_rows = db.execute(
            "SELECT date(created_at) AS d, COUNT(*) AS n FROM scans"
            " WHERE created_at >= date('now','-6 days') GROUP BY d").fetchall()
        name_rows = db.execute(
            "SELECT breach_names FROM scans WHERE breach_names != ''"
            " ORDER BY id DESC LIMIT 1000").fetchall()
        recent = db.execute(
            "SELECT id, email_hash, email_domain, risk_score, risk_level, breach_count,"
            " created_at FROM scans ORDER BY id DESC LIMIT 15").fetchall()

    levels = {r["risk_level"]: r["n"] for r in level_rows}
    level_stats = [
        {"name": n, "count": levels.get(n, 0),
         "pct": round(levels.get(n, 0) * 100 / total) if total else 0,
         "cls": re.sub(r"[^a-z0-9]+", "-", n.lower()).strip("-")}
        for n in ["Low", "Moderate", "High", "Incomplete Assessment"]]

    per_day = {r["d"]: r["n"] for r in day_rows}
    today = datetime.now(timezone.utc).date()
    days = []
    for i in range(6, -1, -1):
        d = today - timedelta(days=i)
        days.append({"label": d.strftime("%a"), "count": per_day.get(d.isoformat(), 0)})
    max_day = max((d["count"] for d in days), default=0) or 1
    for d in days:
        d["pct"] = round(d["count"] * 100 / max_day)

    counter = Counter()
    for r in name_rows:
        counter.update(n for n in _unpack_names(r["breach_names"]) if n)

    recent_rows = []
    for r in recent:
        row = dict(r)
        domain = row.get("email_domain") or ""
        if domain and domain != "(username)":
            parts = domain.split(".")
            row["email_domain"] = "***." + parts[-1] if len(parts) > 1 else "***"
        recent_rows.append(row)

    return render_template(
        "admin.html", total=total, unique=unique, users=users, avg=round(avg),
        breached=breached, breached_pct=round(breached * 100 / total) if total else 0,
        level_stats=level_stats, days=days, top_breaches=counter.most_common(5),
        recent=recent_rows, **_admin_lists())


# ----------------------------------------------------------- admin control --
ADMIN_SESSION_SECONDS = 30 * 60


def init_admin_schema():
    with get_db() as db:
        have = {r["name"] for r in db.execute("PRAGMA table_info(users)")}
        for column, kind in (("totp_secret", "TEXT"), ("backup_codes", "TEXT"),
                             ("totp_enabled", "INTEGER NOT NULL DEFAULT 0"),
                             ("totp_last_step", "INTEGER NOT NULL DEFAULT 0")):
            if column not in have:
                db.execute(f"ALTER TABLE users ADD COLUMN {column} {kind}")
        db.execute("CREATE TABLE IF NOT EXISTS captchas (token TEXT PRIMARY KEY,"
                   " answer TEXT, expires_at TEXT)")
        if os.environ.get("ADMIN_RESET_2FA") == "1":
            db.execute("DELETE FROM meta WHERE key IN ('admin_totp','admin_totp_step')")
        if "email_verified" not in [r["name"] for r in db.execute("PRAGMA table_info(users)")]:
            db.execute("ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0")
        db.execute("CREATE TABLE IF NOT EXISTS email_codes (token TEXT PRIMARY KEY, email TEXT,"
                   " code_hash TEXT, expires_at TEXT, attempts INTEGER, payload TEXT)")
        db.execute("CREATE TABLE IF NOT EXISTS pending_signups (token TEXT PRIMARY KEY,"
                   " username TEXT, email TEXT, password_hash TEXT, code_hash TEXT,"
                   " expires_at TEXT, attempts INTEGER)")
        if "disabled" not in [r["name"] for r in db.execute("PRAGMA table_info(users)")]:
            db.execute("ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0")
        db.execute("CREATE TABLE IF NOT EXISTS admin_log (id INTEGER PRIMARY KEY,"
                   " at TEXT, action TEXT, target TEXT, ip TEXT)")


def _set_meta(key, value):
    with get_db() as db:
        db.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (key, value))


def _admin_active():
    """The cookie token must match the unexpired server-side admin session."""
    token = session.get("admin")
    if not isinstance(token, str):
        return False
    with get_db() as db:
        row = db.execute("SELECT value FROM meta WHERE key='admin_session'").fetchone()
    digest, _, expires = (row["value"] if row else "").partition("|")
    return hmac.compare_digest(digest, _token_hash(token)) and expires > utcnow()


def _audit(action, target=""):
    with get_db() as db:
        db.execute("INSERT INTO admin_log (at, action, target, ip) VALUES (?,?,?,?)",
                   (utcnow(), action, target, client_ip()))


def _admin_lists():
    with get_db() as db:
        users = db.execute(
            "SELECT u.id, u.username, u.created_at, u.disabled,"
            " (SELECT MAX(a.locked_until) FROM login_attempts a WHERE a.user_id=u.id)"
            " AS locked_until,"
            " (SELECT COUNT(*) FROM user_sessions s WHERE s.user_id=u.id AND s.revoked=0) AS sessions,"
            " (SELECT COUNT(*) FROM api_keys k WHERE k.user_id=u.id AND k.revoked=0) AS api_keys"
            " FROM users u ORDER BY u.id").fetchall()
        logs = db.execute("SELECT * FROM admin_log ORDER BY id DESC LIMIT 30").fetchall()
    return {"admin_2fa": bool(_get_meta("admin_totp")), "accounts": users, "logs": logs, "now": utcnow(),
            "notice": session.pop("admin_notice", None)}


def _admin_password_ok():
    """Destructive actions need the admin password again."""
    if admin_limiter.blocked(client_ip()):
        return False
    ok = hmac.compare_digest(request.form.get("password", "").encode("utf-8"),
                             ADMIN_PASSWORD.encode("utf-8"))
    if not ok:
        admin_limiter.hit(client_ip())
    return ok


@app.route("/admin/users/<int:user_id>/<action>", methods=["POST"])
@admin_required
def admin_user_action(user_id, action):
    check_csrf()
    statements = {
        "disable": ("UPDATE users SET disabled=1 WHERE id=?",
                    "UPDATE user_sessions SET revoked=1 WHERE user_id=?"),
        "enable": ("UPDATE users SET disabled=0 WHERE id=?",),
        "unlock": ("DELETE FROM login_attempts WHERE user_id=?",),
        "signout": ("UPDATE user_sessions SET revoked=1 WHERE user_id=?",),
        "reset-2fa": ("UPDATE users SET totp_enabled=0, totp_secret=NULL,"
                      " backup_codes=NULL WHERE id=?",),
        "revoke-keys": ("UPDATE api_keys SET revoked=1 WHERE user_id=?",),
    }
    if action not in statements and action != "delete":
        abort(404)
    if action == "delete" and not _admin_password_ok():
        session["admin_notice"] = "Wrong password. Nothing was deleted."
        return redirect(url_for("admin_dashboard"))
    with get_db() as db:
        if not db.execute("SELECT 1 FROM users WHERE id=?", (user_id,)).fetchone():
            abort(404)
        if action == "delete":
            _delete_user_data(db, user_id)
            db.execute("DELETE FROM users WHERE id=?", (user_id,))
        else:
            for sql in statements[action]:
                db.execute(sql, (user_id,))
    _audit(action, f"user #{user_id}")
    session["admin_notice"] = f"Done: {action} (user #{user_id})."
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/purge", methods=["POST"])
@admin_required
def admin_purge():
    check_csrf()
    if _admin_password_ok():
        purge_expired()
        _audit("purge expired data")
        session["admin_notice"] = "Expired data was removed."
    else:
        session["admin_notice"] = "Wrong password. Nothing was removed."
    return redirect(url_for("admin_dashboard"))


# ----------------------------------------------------- password and ownership --
COMMON_PASSWORDS = {"password1", "password123", "qwerty123", "abc12345", "admin123",
                    "welcome1", "iloveyou1", "123456789a", "passw0rd"}
WEAK_PASSWORD_MESSAGE = ("Use letters and numbers, and avoid common passwords"
                         " and your username.")
BREACHED_PASSWORD_MESSAGE = ("This password appears in known data breaches."
                             " Choose a different one.")


def _weak_password(password, username=""):
    low = password.lower()
    username = (username or session.get("username") or "").lower()
    return (not any(c.isalpha() for c in password) or not any(c.isdigit() for c in password)
            or low in COMMON_PASSWORDS or bool(username and username in low))


def _email_proven(email, user_id=None):
    email = email.strip().lower()
    if _identifier_hash(email) in session.get("proven", []):
        return True
    with get_db() as db:
        return bool(db.execute(
            "SELECT 1 FROM users WHERE id=? AND email_verified=1 AND lower(email)=?",
            (user_id or session.get("user_id"), email)).fetchone())


def _account_email(uid):
    user = _user(uid) if uid else None
    return (user["email"] or "").strip().lower() if user else ""


def _own_identifiers(uid):
    """The account's own username and registered email, lower-cased."""
    user = _user(uid) if uid else None
    if not user:
        return set()
    return {value for value in ((user["username"] or "").strip().lower(),
                                (user["email"] or "").strip().lower()) if value}


def _account_otp_needed(uid, ident, trusted=None):
    """Signed-in scans of another email/username ask for one code per browser.

    Once a code is confirmed once on this browser, it is trusted and the scan
    code is never requested again for that account there.
    """
    ident = (ident or "").strip().lower()
    if not uid or not ident or not SMTP_HOST:
        return False
    if ident in _own_identifiers(uid):
        return False
    if trusted is None:
        trusted = _trusted_device_valid(uid)
    return not trusted


def _is_verified(uid):
    with get_db() as db:
        return bool(db.execute("SELECT 1 FROM users WHERE id=? AND email_verified=1",
                               (uid,)).fetchone())


def _send_code(email, payload, hint=None):
    """Mail a 6-digit code and remember what to do once it is entered."""
    if signup_limiter.blocked(client_ip()) or signup_limiter.blocked(email):
        return "Too many requests. Please try again later."
    signup_limiter.hit(client_ip())
    signup_limiter.hit(email)
    token, code = secrets.token_urlsafe(24), f"{secrets.randbelow(10**6):06d}"
    if not _send_alert_email(email, "Your verification code",
                             f"Your verification code is {code}. It expires in 10 minutes."):
        return "Could not send the email. Please try again later."
    with get_db() as db:
        db.execute("DELETE FROM email_codes WHERE expires_at<?", (utcnow(),))
        db.execute("INSERT INTO email_codes VALUES (?,?,?,?,0,?)",
                   (token, email, _code_hash(token, code),
                    _utc_after(SIGNUP_CODE_SECONDS), json.dumps(payload)))
    session["code_token"] = token
    if hint:
        session["code_hint"] = hint
    else:
        session.pop("code_hint", None)
    return None


@app.route("/verify-code", methods=["GET", "POST"])
def verify_code():
    token = session.get("code_token")
    if not token:
        session.pop("code_hint", None)
        return redirect(url_for("home"))
    error = None
    if request.method == "POST":
        check_csrf()
        error = "Wrong or expired code."
        code = request.form.get("code", "").strip()
        with get_db() as db:
            counted = db.execute(
                "UPDATE email_codes SET attempts=attempts+1"
                " WHERE token=? AND attempts<5 AND expires_at>?", (token, utcnow())).rowcount
            row = db.execute("SELECT * FROM email_codes WHERE token=?", (token,)).fetchone()
        if counted and row and hmac.compare_digest(row["code_hash"], _code_hash(token, code)):
            with get_db() as db:
                used = db.execute("DELETE FROM email_codes WHERE token=?", (token,)).rowcount
            if not used:
                return redirect(url_for("home"))
            session.pop("code_token", None)
            session.pop("code_hint", None)
            session["proven"] = (session.get("proven", []) + [_identifier_hash(row["email"])])[-5:]
            payload = json.loads(row["payload"])
            if payload["kind"] == "scan":
                authorize = payload.get("authorize")
                uid = session.get("user_id")
                if authorize:
                    # The code proves the signed-in account owner; it must
                    # still be that same account when the code comes back.
                    if uid != authorize.get("uid"):
                        return redirect(url_for("home"))
                    _remember_device(authorize["uid"])
                elif uid:
                    _remember_device(uid)
                return _run_scan(*payload["args"])
            uid = session.get("user_id")
            if uid and uid == payload["uid"]:
                with get_db() as db:
                    db.execute("UPDATE users SET email=?, email_verified=1 WHERE id=?",
                               (row["email"], uid))
                _remember_device(uid)
            return redirect(url_for("account"))
    return render_template("verify.html", error=error, action=url_for("verify_code"),
                           hint=session.get("code_hint"))


resend_cooldown = Limiter(1, 60)


@app.route("/resend-code", methods=["POST"])
def resend_code():
    check_csrf()
    signup = request.form.get("kind") == "signup"
    token = session.get("signup" if signup else "code_token")
    if not token:
        return redirect(url_for("home"))
    table = "pending_signups" if signup else "email_codes"
    error = notice = None
    if resend_cooldown.blocked(token):
        error = "Please wait a minute before asking for a new code."
    elif signup_limiter.blocked(client_ip()):
        error = "Too many requests. Please try again later."
    else:
        resend_cooldown.hit(token)
        signup_limiter.hit(client_ip())
        with get_db() as db:
            row = db.execute(f"SELECT email FROM {table} WHERE token=?", (token,)).fetchone()
        notice = "A new code was sent if the email can be used."
        if row and signup_limiter.blocked(row["email"]):
            error, notice = "Too many requests. Please try again later.", None
        elif row:
            signup_limiter.hit(row["email"])
            code = f"{secrets.randbelow(10**6):06d}"
            if _send_alert_email(row["email"], "Your verification code",
                                 f"Your verification code is {code}. It expires in 10 minutes."):
                with get_db() as db:
                    db.execute(f"UPDATE {table} SET code_hash=?, expires_at=?, attempts=0"
                               " WHERE token=?", (_code_hash(token, code),
                                                  _utc_after(SIGNUP_CODE_SECONDS), token))
            else:
                error, notice = "Could not send the email. Please try again later.", None
    return render_template("verify.html", error=error, notice=notice,
                           action=None if signup else url_for("verify_code"),
                           hint=None if signup else session.get("code_hint"))


@app.route("/account/verify-email", methods=["POST"])
def account_verify_email():
    uid = session.get("user_id")
    if not uid:
        return redirect(url_for("login"))
    check_csrf()
    email = request.form.get("email", "").strip().lower()
    with get_db() as db:
        taken = db.execute("SELECT 1 FROM users WHERE lower(email)=? AND id<>?",
                           (email, uid)).fetchone()
        verified = db.execute("SELECT 1 FROM users WHERE id=? AND email_verified=1",
                              (uid,)).fetchone()
    if verified:
        problem = "Your email is already verified."
    elif taken or not EMAIL_RE.match(email):
        problem = "This email cannot be used."
    elif not EMAIL_VERIFICATION:
        problem = "Email verification is not enabled."
    else:
        problem = _send_code(email, {"kind": "account", "uid": uid})
    if problem:
        session["account_notice"] = problem
        return redirect(url_for("account"))
    return redirect(url_for("verify_code"))


@app.before_request
def guard_email_ownership():
    """The API and watchlist must not bypass the ownership code."""
    if not EMAIL_VERIFICATION or request.method != "POST":
        return None
    if request.path == "/api/v1/scan":
        data = request.get_json(silent=True)
        ident = str(data.get("identifier", "")) if isinstance(data, dict) else ""
        key = _api_user() if "@" in ident else None
        if key and not _email_proven(ident, key["user_id"]):
            return jsonify(error="Only your own verified email can be scanned."), 403
    elif request.path == "/watchlist/add" and session.get("user_id"):
        ident = request.form.get("identifier", "")
        if "@" in ident and not _email_proven(ident):
            check_csrf()
            return render_template(
                "watchlist.html", items=_watch_items(session["user_id"]),
                error="Verify this email first: scan it once and enter the code.")
    return None


# ------------------------------------------------------- captcha and 2FA --
CAPTCHA_TTL_SECONDS = 300
CAPTCHA_MAX_TOKENS = 8   # live images per session (several tabs may be open)
_CAPTCHA_DIGITS = str.maketrans(
    "٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹０１２３４５６７８９",
    "0123456789" * 3)


def _get_meta(key):
    with get_db() as db:
        row = db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return row["value"] if row else ""


def _normalise_captcha(value):
    """ASCII digits without spaces (accepts Arabic-Indic/Persian/fullwidth digits)."""
    text = str(value or "").translate(_CAPTCHA_DIGITS)
    return "".join(ch for ch in text if not ch.isspace())


@app.route("/captcha.png")
def captcha_image():
    answer, token = captcha.new_answer(), secrets.token_urlsafe(18)
    # Keep a few live images per browser session so having several tabs open
    # (or reloading one of them) does not invalidate a number still on screen.
    prior = session.get("captchas")
    legacy = session.pop("captcha", "")
    items = list(prior) if isinstance(prior, list) else []
    if isinstance(legacy, str) and legacy:
        items.append(legacy)
    tokens = []
    for item in items:
        if isinstance(item, str) and item and item not in tokens:
            tokens.append(item)
    tokens.append(token)
    keep, dropped = tokens[-CAPTCHA_MAX_TOKENS:], tokens[:-CAPTCHA_MAX_TOKENS]
    with get_db() as db:
        db.execute("DELETE FROM captchas WHERE expires_at<?", (utcnow(),))
        if dropped:
            db.execute("DELETE FROM captchas WHERE token IN (%s)"
                       % ",".join("?" * len(dropped)), tuple(dropped))
        db.execute("INSERT INTO captchas VALUES (?,?,?)",
                   (token, answer, _utc_after(CAPTCHA_TTL_SECONDS)))
    session["captchas"] = keep
    return Response(captcha.render(answer), mimetype="image/png",
                    headers={"Cache-Control": "no-store"})


def _captcha_ok(value):
    """One attempt per session: every open image answer is spent on a check."""
    prior = session.pop("captchas", [])
    legacy = session.pop("captcha", "")
    tokens = list(prior) if isinstance(prior, list) else []
    if isinstance(legacy, str) and legacy:
        tokens.append(legacy)
    tokens = list(dict.fromkeys(t for t in tokens if isinstance(t, str) and t))
    if not tokens:
        return False
    marks = ",".join("?" * len(tokens))
    with get_db() as db:
        rows = db.execute("SELECT answer, expires_at FROM captchas WHERE token IN (%s)" % marks,
                          tuple(tokens)).fetchall()
        db.execute("DELETE FROM captchas WHERE token IN (%s)" % marks, tuple(tokens))
    supplied = _normalise_captcha(value).encode("utf-8")
    now = utcnow()
    return any(row["expires_at"] > now and
               hmac.compare_digest(str(row["answer"]).encode("utf-8"), supplied)
               for row in rows)


def _second_factor(row, code):
    """Accept a fresh authenticator code or an unused backup code."""
    code = code.strip().replace(" ", "")[:20]
    secret = twofa.unseal(row["totp_secret"], app.secret_key)
    if code.isdigit() and len(code) == 6:
        step = secret and twofa.match_step(secret, code, row["totp_last_step"])
        if step:
            with get_db() as db:
                return db.execute("UPDATE users SET totp_last_step=? WHERE id=?"
                                  " AND totp_last_step<?", (step, row["id"], step)).rowcount == 1
    elif code:
        stored = json.loads(row["backup_codes"] or "[]")
        for item in stored:
            if check_password_hash(item, code.lower()):
                left = json.dumps([x for x in stored if x != item])
                with get_db() as db:
                    return db.execute("UPDATE users SET backup_codes=? WHERE id=? AND backup_codes=?",
                                      (left, row["id"], row["backup_codes"])).rowcount == 1
    log.warning("Failed 2FA code: user_id=%s ip=%s", row["id"], client_ip())
    return False


def _qr(uri):
    try:
        import qrcode
        buf = io.BytesIO()
        qrcode.make(uri).save(buf)
        return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()
    except ImportError:
        return None


def _user(uid):
    with get_db() as db:
        return db.execute("SELECT * FROM users WHERE id=? AND disabled=0", (uid,)).fetchone()


@app.route("/login/2fa", methods=["GET", "POST"])
def login_2fa():
    uid, expires = session.get("pre2fa") or (None, "")
    row = _user(uid) if uid and expires > utcnow() else None
    if not row:
        return redirect(url_for("login"))
    error = None
    if request.method == "POST":
        check_csrf()
        if login_limiter.blocked(client_ip()) or _account_locked(row):
            error = "Too many failed attempts. Try again in 10 minutes."
        elif _second_factor(row, request.form.get("code", "")):
            _reset_failed_logins(row["id"], client_ip())
            last = session.get("last_scan")
            reset_session(keep=("lang",))
            session["user_id"], session["username"] = row["id"], row["username"]
            if last:
                session["last_scan"] = last
            create_session(row["id"])
            _remember_device(row["id"])
            return redirect(url_for("history"))
        else:
            _register_failed_login(row["id"])
            login_limiter.hit(client_ip())
            error = "Wrong or expired code."
    return render_template("twofa.html", error=error, action=url_for("login_2fa"),
                           back=url_for("login"))


@app.route("/account/2fa", methods=["POST"])
def account_2fa():
    """Three steps: start (password), confirm (code), disable (password + code)."""
    row = _user(session.get("user_id"))
    if not row:
        return redirect(url_for("login"))
    check_csrf()
    step = request.form.get("step")
    back, action = url_for("account"), url_for("account_2fa")
    if step == "disable":
        if _confirm_credentials(row, request.form.get("password", "")):
            with get_db() as db:
                db.execute("UPDATE users SET totp_enabled=0, totp_secret=NULL,"
                           " backup_codes=NULL WHERE id=?", (row["id"],))
        return redirect(back)
    if row["totp_enabled"]:
        return redirect(back)
    error = None
    if step == "start":
        if not _confirm_credentials(row, request.form.get("password", "")):
            return redirect(back)
        secret = twofa.new_secret()
        with get_db() as db:
            db.execute("UPDATE users SET totp_secret=? WHERE id=?",
                       (twofa.seal(secret, app.secret_key), row["id"]))
    else:
        secret = twofa.unseal(row["totp_secret"], app.secret_key)
        if not secret:
            return redirect(back)
        matched = twofa.match_step(secret, request.form.get("code", "").strip())
        if matched and not cred_limiter.blocked(f"2fa:{row['id']}"):
            codes = [secrets.token_hex(8) for _ in range(8)]
            with get_db() as db:
                db.execute("UPDATE users SET totp_enabled=1, totp_last_step=?, backup_codes=?"
                           " WHERE id=?", (matched, json.dumps(
                               [generate_password_hash(c) for c in codes]), row["id"]))
                db.execute("UPDATE user_sessions SET revoked=1 WHERE user_id=?", (row["id"],))
            _remember_device(row["id"])
            create_session(row["id"])
            return render_template("twofa.html", codes=codes, back=back)
        cred_limiter.hit(f"2fa:{row['id']}")
        error = "Wrong or expired code."
    return render_template("twofa.html", error=error, secret=secret, action=action,
                           qr=_qr(twofa.uri(secret, row["username"])), back=back)


def _admin_code_ok(code):
    sealed = _get_meta("admin_totp")
    if not sealed:
        return True
    secret = twofa.unseal(sealed, app.secret_key)
    step = secret and twofa.match_step(secret, code.strip(),
                                       int(_get_meta("admin_totp_step") or 0))
    if step:
        _set_meta("admin_totp_step", str(step))
    return bool(step)


@app.route("/admin/2fa", methods=["POST"])
@admin_required
def admin_2fa():
    check_csrf()
    step = request.args.get("step") or request.form.get("step")
    back = url_for("admin_dashboard")
    if step in ("start", "disable"):
        if not _admin_password_ok():
            session["admin_notice"] = "Wrong password."
            return redirect(back)
        if step == "disable":
            _set_meta("admin_totp", "")
            _audit("2FA disabled")
            return redirect(back)
        session["admin_new_totp"] = twofa.seal(twofa.new_secret(), app.secret_key)
    secret = twofa.unseal(session.get("admin_new_totp"), app.secret_key)
    if not secret or _get_meta("admin_totp"):
        return redirect(back)
    error = None
    if step == "confirm":
        matched = twofa.match_step(secret, request.form.get("code", "").strip())
        if matched:
            _set_meta("admin_totp", session.pop("admin_new_totp"))
            _set_meta("admin_totp_step", str(matched))
            _audit("2FA enabled")
            session["admin_notice"] = "Two-factor authentication is on."
            return redirect(back)
        error = "Wrong or expired code."
    return render_template("twofa.html", error=error, secret=secret, back=back,
                           action=url_for("admin_2fa") + "?step=confirm",
                           qr=_qr(twofa.uri(secret, "admin")))


app.add_template_filter(translate_dynamic, "td")
init_db()
init_admin_schema()
purge_expired()


_monitor_started = False
_monitor_lock = threading.Lock()


def start_monitor():
    """Start the watchlist scheduler once per process (web server or waitress)."""
    global _monitor_started
    if not ENABLE_MONITOR:
        return
    if app.debug and os.environ.get("WERKZEUG_RUN_MAIN") != "true":
        return
    with _monitor_lock:
        if _monitor_started:
            return
        _monitor_started = True
    threading.Thread(target=_monitor_loop, daemon=True, name="watchlist-monitor").start()


start_monitor()

if __name__ == "__main__":
    log.warning("Starting Flask's built-in development server. It is NOT meant for "
                "production: use `waitress-serve app:app` or the Docker image instead.")
    app.run(host=os.environ.get("HOST", "127.0.0.1"),
            port=int(os.environ.get("PORT", "5000") or 5000),
            debug=os.environ.get("FLASK_DEBUG") == "1")