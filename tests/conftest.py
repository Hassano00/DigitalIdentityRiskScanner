import os
import shutil
import socket
import sys
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

_TMP_DIR = tempfile.mkdtemp(prefix="scanner_pytest_")
TEST_DB = os.path.join(_TMP_DIR, "scanner_test.db")

os.environ["SCANNER_DB"] = TEST_DB
os.environ["SECRET_KEY"] = "pytest-0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a"
os.environ["ADMIN_PASSWORD"] = "pytest-admin-pass-123"
os.environ["ENABLE_MONITOR"] = "0"
# never pick up the developer's mail settings; feature tests switch these on
os.environ["SMTP_HOST"] = ""
os.environ["CAPTCHA"] = "0"
os.environ["PUBLIC_DEPLOYMENT"] = "0"
os.environ["REQUIRE_EMAIL_VERIFICATION"] = "0"
os.environ["SESSION_COOKIE_SECURE"] = "0"
os.environ.setdefault("PUBLIC_BASE_URL", "")

import app as app_module  # noqa: E402

TABLES = ("scans", "users", "user_sessions", "api_keys", "watchlist",
          "notifications", "password_resets",
          "one_time_secrets", "email_codes", "pending_signups", "admin_log",
          "login_attempts", "captchas", "trusted_devices")


@pytest.fixture(scope="session", autouse=True)
def cleanup_temp_dir():
    yield
    shutil.rmtree(_TMP_DIR, ignore_errors=True)


@pytest.fixture(autouse=True)
def block_network(monkeypatch):
    """Fail loudly instead of touching the real internet from unit tests."""

    def _blocked(*args, **kwargs):
        raise AssertionError("Network access is disabled during tests")

    import requests

    monkeypatch.setattr(requests.Session, "request", _blocked)
    monkeypatch.setattr(socket.socket, "connect", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)


@pytest.fixture(autouse=True)
def no_breached_passwords(monkeypatch):
    """The sign-up breach lookup needs the network; tests that cover it opt in."""
    monkeypatch.setattr(app_module, "_password_breached", lambda password: False)


@pytest.fixture(autouse=True)
def reset_state(block_network):
    """Start each test with empty tables and fresh in-memory limiters."""
    with app_module.get_db() as connection:
        for table in TABLES:
            connection.execute(f"DELETE FROM {table}")
        connection.execute("DELETE FROM sqlite_sequence")
    for limiter in (app_module.scan_limiter, app_module.login_limiter,
                    app_module.admin_limiter, app_module.watch_limiter,
                    app_module.reset_limiter, app_module.pw_limiter,
                    app_module.ip_limiter, app_module.api_limiter,
                    app_module.cred_limiter, app_module.signup_limiter, app_module.resend_cooldown):
        limiter.hits.clear()
    app_module._pw_cache.clear()
    app_module._ip_cache.clear()
    yield


@pytest.fixture()
def client():
    app_module.app.config.update(TESTING=True)
    with app_module.app.test_client() as test_client:
        yield test_client


@pytest.fixture()
def db():
    """Autocommit test connection so writes are visible to app requests at once."""
    import sqlite3

    connection = sqlite3.connect(app_module.DB_PATH, timeout=15, isolation_level=None)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA busy_timeout=15000")
    connection.execute("PRAGMA foreign_keys=ON")
    try:
        yield connection
    finally:
        connection.close()


def get_csrf(html):
    marker = 'name="csrf" value="'
    start = html.find(marker)
    if start == -1:
        return None
    start += len(marker)
    end = html.find('"', start)
    return html[start:end]


def token_for(client, path="/"):
    return get_csrf(client.get(path).get_data(as_text=True))


def register(client, username, password="Str0ngpass123", email=""):
    page = client.get("/register")
    token = get_csrf(page.get_data(as_text=True))
    return client.post("/register", data={
        "csrf": token, "username": username, "email": email,
        "password": password, "confirm": password,
    }, follow_redirects=False)


def login(client, username, password="Str0ngpass123"):
    token = token_for(client, "/login")
    return client.post("/login", data={
        "csrf": token, "username": username, "password": password,
    }, follow_redirects=False)


def fake_email_result(status="found", breaches=None, reuse=None, mfa=None):
    if breaches is None:
        breaches = [{"Name": "Adobe", "Domain": "adobe.com",
                     "BreachDate": "2013-10-04",
                     "DataClasses": ["Email addresses", "Passwords"]}]
    if status != "found":
        breaches = []
    return {
        "status": status,
        "breaches": breaches,
        "source": "XposedOrNot",
        "analytics": {
            "timeline": [{"year": 2013, "count": 4}, {"year": 2019, "count": 2}],
            "exposed_data": [{"name": "Email addresses", "value": 4},
                             {"name": "Passwords", "value": 2}],
            "industries": [{"name": "Retail", "value": 3}],
            "password_strength": {"EasyToCrack": 2, "StrongHash": 5},
            "pastes": {"count": 1, "domains": "pastebin.com", "dates": "2019"},
        },
        "domain": {
            "domain": "example.com", "score": 72, "grade": "C",
            "spf": {"present": True, "qualifier": "-all", "record": "v=spf1 -all"},
            "dmarc": {"present": True, "policy": "reject", "record": "v=DMARC1; p=reject"},
            "dkim": ["google"], "mx": ["0 ."], "null_mx": True, "dnssec": "signed",
            "recommendations": ["Enable DNSSEC at the registrar."],
        },
        "threat": {
            "infostealer": {"status": "found", "count": 2,
                            "dates": ["2024-08-24"], "families": ["Lumma"]},
            "pastes": {"count": 1, "domains": "pastebin.com", "dates": "2019"},
        },
        "score": 85 if status == "found" else 10,
        "level": "High" if status == "found" else "Low",
        "factors": ["Exposed Passwords: +40"] if status == "found" else [],
        "footprint": ["Public GitHub profile"],
        "radar": [{"label": "Breach history", "value": 70}],
        "profiles": [], "avatar_groups": [],
        "sites_checked": 0, "sites_failed": 0, "scan_type": "email",
        "reuse": reuse, "mfa": mfa,
    }


def fake_username_result():
    return {
        "status": "osint", "breaches": [], "source": "OSINT (public profiles)",
        "analytics": None, "domain": None, "threat": None,
        "score": 12, "level": "Low",
        "factors": ["Public profiles found on 2 platforms: +4"],
        "footprint": [],
        "radar": [{"label": "Public exposure", "value": 8}],
        "profiles": [
            {"site": "GitHub", "category": "Code hosting", "url": "https://github.com/x",
             "avatar": "", "avatar_group": 0},
            {"site": "Keybase", "category": "Identity", "url": "https://keybase.io/x",
             "avatar": "", "avatar_group": 0},
        ],
        "avatar_groups": [{"sites": ["GitHub", "Keybase"], "hash": "abc"}],
        "sites_checked": 13, "sites_failed": 0, "scan_type": "username",
        "checked": 13, "failed": 0,
        "reuse": None, "mfa": None,
    }
