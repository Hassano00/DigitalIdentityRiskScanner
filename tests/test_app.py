import json
import os
import re
import subprocess
import sys

import pytest
import requests

import app as app_module
import domain_check
import osint
from conftest import (fake_email_result, fake_username_result, get_csrf,
                      login, register, token_for)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class FakeResponse:
    def __init__(self, status_code=200, json_data=None, text="", headers=None):
        self.status_code = status_code
        self._json = json_data
        self.text = text if text else (
            json.dumps(json_data) if json_data is not None else "")
        self.headers = headers or {}

    def json(self):
        if isinstance(self._json, Exception):
            raise self._json
        return self._json

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def _scan(client, identifier, extra=None):
    token = token_for(client, "/")
    data = {"csrf": token, "identifier": identifier}
    data.update(extra or {})
    return client.post("/scan", data=data)


def _csrf(client, path="/account"):
    return token_for(client, path)


# ------------------------------------------------------------------ basics --

def test_home_cards_and_security_headers(client):
    response = client.get("/")
    html = response.get_data(as_text=True)
    assert response.status_code == 200
    for text in ("Email Exposure", "Digital Footprint", "Security Insights",
                 "Password Check", "Browser Fingerprint", "Fingerprint ID",
                 "Your password never leaves the browser. Only 5 characters of its SHA-1 hash are sent."):
        assert text in html
    headers = response.headers
    assert "default-src 'self'" in headers["Content-Security-Policy"]
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "DENY"
    assert "Referrer-Policy" in headers
    assert headers["Cache-Control"] == "no-store"
    assert headers["Permissions-Policy"]
    # zxcvbn is lazy-loaded from local vendor assets
    asset = client.get("/static/vendor/zxcvbn.js")
    assert asset.status_code == 200
    assert asset.headers.get("Cache-Control") != "no-store"
    spec = client.get("/api/openapi.json")
    assert spec.headers["Cache-Control"] == "no-store"


def test_language_switch_rtl_and_open_redirect_is_blocked(client):
    for bad in ("//evil.example", "https://evil.example/x", "/\\evil.example",
                "javascript:alert(1)", "http:/evil.example"):
        token = token_for(client, "/")
        response = client.post("/language/ar", data={"csrf": token, "next": bad})
        assert response.status_code == 302
        location = response.headers["Location"]
        assert "evil" not in location and location in ("/", "http://localhost/")
    html = client.get("/").get_data(as_text=True)
    assert 'dir="rtl"' in html and "احمِ" in html

    token = token_for(client, "/")
    target = "/history?x=1"
    response = client.post("/language/en", data={"csrf": token, "next": target})
    assert response.status_code == 302
    assert response.headers["Location"].endswith(target)

    # external referrer must not become the redirect target either
    response = client.post("/language/ar", data={"csrf": token},
                           headers={"Referer": "https://evil.example/phish"})
    assert "evil.example" not in response.headers["Location"]
    # language switch requires CSRF
    assert client.post("/language/ar", data={"next": "/"}).status_code == 400


def test_csrf_rejections(client, monkeypatch):
    monkeypatch.setattr(app_module, "perform_email_scan",
                        lambda *a, **k: fake_email_result())
    assert client.post("/scan", data={"identifier": "a@b.co"}).status_code == 400
    token = token_for(client, "/")
    assert client.post("/scan", data={"csrf": "", "identifier": "a@b.co"}).status_code == 400
    assert client.post("/scan", data={"csrf": "0" * 32, "identifier": "a@b.co"}).status_code == 400
    # nothing was scanned or saved
    with app_module.get_db() as db:
        assert db.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0


def test_csrf_empty_token_never_matches_an_empty_session(client):
    """A brand-new session stores no CSRF token. An empty or missing form token
    must not "match" it (the classic ``"" == ""`` bypass) on any POST route."""
    for path in ("/scan", "/language/ar", "/logout", "/login", "/register"):
        for data in ({"csrf": ""}, {}):
            response = client.post(path, data=data)
            assert response.status_code == 400, (path, data)
    with client.session_transaction() as sess:
        assert not sess.get("user_id")          # nothing was logged in or created
    with app_module.get_db() as db:
        assert db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0


@pytest.mark.parametrize("target", [
    "//evil.example", "///evil.example", "//evil.example/%2e%2e", " //evil.example",
    "/\\evil.example", "/\t/evil.example", "/\r\nLocation: https://evil.example",
    "https://evil.example", "http:/evil.example", "javascript:alert(1)",
    "evil.example", "", "   ", None, 42, ["/ok"],
])
def test_safe_next_rejects_offsite_and_malformed_targets(target):
    assert app_module._safe_next(target) is None


@pytest.mark.parametrize("target", ["/", "/history", "/history?x=1", "/a//b", "/results/3#top"])
def test_safe_next_keeps_same_site_paths(target):
    assert app_module._safe_next(target) == target


def test_scan_rejects_invalid_identifiers(client, monkeypatch):
    called = []
    monkeypatch.setattr(app_module, "perform_email_scan",
                        lambda *a, **k: called.append(a))
    token = token_for(client, "/")
    for ident in ("", "not a valid identifier!", "a@b", "x" * 100):
        response = client.post("/scan", data={"csrf": token, "identifier": ident})
        assert response.status_code == 200
        assert "error-message" in response.get_data(as_text=True)
    assert not called


def test_scan_rate_limit(client, monkeypatch):
    monkeypatch.setattr(app_module, "scan_limiter", app_module.Limiter(2, 600))
    monkeypatch.setattr(app_module, "perform_email_scan",
                        lambda *a, **k: fake_email_result(status="clean"))
    token = token_for(client, "/")
    for _ in range(2):
        response = client.post("/scan", data={"csrf": token, "identifier": "a@example.com"})
        assert response.status_code == 200
        assert "error-message" not in response.get_data(as_text=True)
    blocked = client.post("/scan", data={"csrf": token, "identifier": "a@example.com"})
    assert "Too many scans" in blocked.get_data(as_text=True)


def test_email_scan_renders_analytics_domain_and_pdf(client, monkeypatch):
    monkeypatch.setattr(app_module, "perform_email_scan",
                        lambda *a, **k: fake_email_result())
    response = _scan(client, "test@example.com")
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    for marker in ("chart-timeline", "chart-exposed", "chart-industries",
                   "chart-strength", "chart-radar", "Email Domain Security",
                   "Infostealer logs", "Public pastes", "Grade"):
        assert marker in html

    match = re.search(r"/report/(\d+)\.pdf", html)
    assert match
    pdf = client.get(f"/report/{match.group(1)}.pdf")
    assert pdf.status_code == 200
    assert pdf.data.startswith(b"%PDF")
    with app_module.get_db() as db:
        row = db.execute("SELECT user_id, details FROM scans WHERE id=?",
                         (int(match.group(1)),)).fetchone()
    details = json.loads(row["details"])
    assert row["user_id"] is None
    assert details["reuse"] is None and details["mfa"] is None

    # another browser (guest) cannot open someone else's guest scan/PDF
    with app_module.app.test_client() as other:
        assert other.get(f"/report/{match.group(1)}.pdf").status_code == 404
        assert other.get(f"/scan/{match.group(1)}").status_code == 404
    # the scanning browser can reopen it
    assert client.get(f"/scan/{match.group(1)}").status_code == 200


def test_scan_passes_choices_and_stores_reuse_mfa(client, monkeypatch):
    captured = {}

    def fake_scan(identifier, reuse=None, mfa=None, exposure=None, consent=False):
        captured.update(identifier=identifier, reuse=reuse, mfa=mfa,
                        exposure=exposure, consent=consent)
        return fake_email_result(reuse=reuse, mfa=mfa)

    monkeypatch.setattr(app_module, "perform_email_scan", fake_scan)
    response = _scan(client, "test@example.com", {
        "reuse": "same", "mfa": "none", "exposure": ["public_email", "bogus"],
        "threat_check": "1"})
    assert response.status_code == 200
    assert captured == {"identifier": "test@example.com", "reuse": "same",
                        "mfa": "none", "exposure": ["public_email", "bogus"],
                        "consent": True}
    with app_module.get_db() as db:
        row = db.execute("SELECT id, details FROM scans").fetchone()
        scan_id, details = row["id"], json.loads(row["details"])
    assert details["reuse"] == "same" and details["mfa"] == "none"
    # reopened scan keeps the same recommendations/score
    again = client.get(f"/scan/{scan_id}")
    assert again.status_code == 200


def test_username_scan_renders_identity_graph(client, monkeypatch):
    monkeypatch.setattr(app_module, "perform_username_scan",
                        lambda *a, **k: fake_username_result())
    response = _scan(client, "someuser")
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert "identity-graph" in html
    assert "GitHub" in html and "Keybase" in html
    assert "Same avatar reused" in html


# ----------------------------------------------------------- live tools ----

def test_password_prefix_proxy_caches_and_handles_upstream(client, monkeypatch):
    calls = []

    def fake_get(url, **kwargs):
        calls.append((url, kwargs))
        if url.endswith("/ABCDE"):
            return FakeResponse(200, text="00112233445566778899AABBCCDDEEFF0011:3\r\n")
        if url.endswith("/FEDCB"):
            return FakeResponse(503, text="down")
        raise requests.ConnectionError("offline")

    monkeypatch.setattr(requests, "get", fake_get)
    assert client.get("/api/password-range/ABC").status_code == 400
    assert client.get("/api/password-range/ZZZZZ").status_code == 400
    assert client.get("/api/password-range/../../x").status_code in (400, 404)
    first = client.get("/api/password-range/abcde")
    assert first.status_code == 200 and "00112233" in first.get_data(as_text=True)
    assert calls[0][0].endswith("/range/ABCDE")
    assert calls[0][1]["headers"]["Add-Padding"] == "true"
    assert client.get("/api/password-range/ABCDE").status_code == 200
    assert len(calls) == 1  # served from the bounded cache
    assert client.get("/api/password-range/FEDCB").status_code == 502
    assert client.get("/api/password-range/12345").status_code == 502


def test_my_ip_uses_visitor_ip_and_per_ip_cache(client, monkeypatch):
    calls = []

    def fake_get(url, **kwargs):
        calls.append(url)
        ip = url.rsplit("/", 1)[-1]
        return FakeResponse(200, json_data={
            "success": True, "ip": ip, "city": "Cairo", "region": "Cairo",
            "country": "Egypt", "connection": {"isp": "Example ISP"}})

    monkeypatch.setattr(requests, "get", fake_get)
    first = client.get("/api/my-ip", environ_base={"REMOTE_ADDR": "203.0.113.7"})
    assert first.status_code == 200
    data = first.get_json()
    assert data["ip"] == "203.0.113.7" and data["city"] == "Cairo"
    assert data["isp"] == "Example ISP"
    assert calls == ["https://ipwho.is/203.0.113.7"]
    assert client.get("/api/my-ip", environ_base={"REMOTE_ADDR": "203.0.113.7"}).status_code == 200
    assert len(calls) == 1
    second = client.get("/api/my-ip", environ_base={"REMOTE_ADDR": "198.51.100.9"})
    assert second.get_json()["ip"] == "198.51.100.9"
    assert calls[-1].endswith("/198.51.100.9")
    # upstream failure is a clean 503, never cached garbage
    monkeypatch.setattr(requests, "get",
                        lambda *a, **k: (_ for _ in ()).throw(requests.ConnectionError()))
    assert client.get("/api/my-ip", environ_base={"REMOTE_ADDR": "192.0.2.5"}).status_code == 503


# ---------------------------------------------------------------- accounts --

def test_register_validation_and_duplicate(client, db):
    base = {"csrf": token_for(client, "/register")}
    cases = [
        {"username": "ab", "email": "", "password": "Str0ngpass123", "confirm": "Str0ngpass123"},
        {"username": "gooduser", "email": "bad-email", "password": "Str0ngpass123", "confirm": "Str0ngpass123"},
        {"username": "gooduser", "email": "", "password": "short", "confirm": "short"},
        {"username": "gooduser", "email": "", "password": "x" * 129, "confirm": "x" * 129},
        {"username": "gooduser", "email": "", "password": "Str0ngpass123", "confirm": "Str0ngpass124"},
        {"username": "bad name!", "email": "", "password": "Str0ngpass123", "confirm": "Str0ngpass123"},
    ]
    for extra in cases:
        response = client.post("/register", data=dict(base, **extra))
        assert response.status_code == 200
        assert "error-message" in response.get_data(as_text=True)
    assert db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0

    assert register(client, "gooduser").status_code == 302
    client.post("/logout", data={"csrf": token_for(client, "/account")})
    token = token_for(client, "/register")
    dup = client.post("/register", data={
        "csrf": token, "username": "gooduser", "email": "",
        "password": "Str0ngpass123", "confirm": "Str0ngpass123"})
    assert dup.status_code == 200
    assert "already taken" in dup.get_data(as_text=True)


def test_login_logout_lockout_and_generic_errors(client, db, monkeypatch):
    assert register(client, "lock_user").status_code == 302
    with client.session_transaction() as sess:
        raw_sid = sess["sid"]
    row = db.execute("SELECT token_hash, ip FROM user_sessions").fetchone()
    assert row["token_hash"] != raw_sid and len(row["token_hash"]) == 64
    uid = db.execute("SELECT id FROM users WHERE username='lock_user'").fetchone()[0]
    # logout revokes the tracked session
    token = token_for(client, "/account")
    assert client.post("/logout", data={"csrf": token}).status_code == 302
    assert db.execute("SELECT revoked FROM user_sessions WHERE token_hash=?",
                      (row["token_hash"],)).fetchone()[0] == 1

    for _ in range(app_module.MAX_FAILED_LOGINS):
        response = login(client, "lock_user", "wrong-password")
        assert response.status_code == 200
        assert "Wrong username or password." in response.get_data(as_text=True)
    attempt = db.execute("SELECT fails, locked_until FROM login_attempts WHERE user_id=?",
                         (uid,)).fetchone()
    assert attempt["fails"] == app_module.MAX_FAILED_LOGINS
    assert attempt["locked_until"] is not None
    # correct password is refused while locked
    response = login(client, "lock_user", "Str0ngpass123")
    assert response.status_code == 200
    assert "Too many failed attempts for this account" in response.get_data(as_text=True)
    assert client.get("/history").status_code == 302

    # unknown usernames get the same generic message and create nothing
    with app_module.app.test_client() as other:
        response = login(other, "no_such_user", "whatever123")
        assert response.status_code == 200
        assert "Wrong username or password." in response.get_data(as_text=True)
    # after lockout expiry/clearing, login succeeds and resets counters
    db.execute("DELETE FROM login_attempts WHERE user_id=?", (uid,))
    assert login(client, "lock_user", "Str0ngpass123").status_code == 302
    assert client.get("/history").status_code == 200
    assert db.execute("SELECT COUNT(*) FROM login_attempts WHERE user_id=?",
                      (uid,)).fetchone()[0] == 0


def test_sessions_are_tracked_and_revocable(client, db):
    assert register(client, "sess_user").status_code == 302
    second = app_module.app.test_client()
    assert login(second, "sess_user").status_code == 302
    assert second.get("/account").status_code == 200
    assert db.execute("SELECT COUNT(*) FROM user_sessions WHERE revoked=0").fetchone()[0] == 2
    token = token_for(client, "/account")
    # revoking another user's session id must not work
    other_uid = 999
    db.execute("INSERT INTO users (id, username, password_hash, created_at)"
               " VALUES (?,?,?,?)", (other_uid, "other", "x", app_module.utcnow()))
    db.execute("INSERT INTO user_sessions (user_id, token_hash, created_at, last_seen)"
               " VALUES (?,?,?,?)", (other_uid, "f" * 64, app_module.utcnow(),
                                     app_module.utcnow()))
    foreign_id = db.execute("SELECT id FROM user_sessions WHERE user_id=?",
                            (other_uid,)).fetchone()[0]
    client.post(f"/account/sessions/{foreign_id}/revoke", data={"csrf": token})
    assert db.execute("SELECT revoked FROM user_sessions WHERE id=?",
                      (foreign_id,)).fetchone()[0] == 0

    assert client.post("/account/sessions/revoke-others",
                       data={"csrf": token}).status_code == 302
    assert second.get("/account").status_code == 302
    assert second.get("/account").headers["Location"].endswith("/login")
    assert client.get("/account").status_code == 200

    # revoking the current session logs this browser out
    current_id = db.execute(
        "SELECT id FROM user_sessions WHERE user_id=(SELECT id FROM users WHERE username='sess_user')"
        " AND revoked=0").fetchone()[0]
    client.post(f"/account/sessions/{current_id}/revoke", data={"csrf": token})
    assert client.get("/account").status_code == 302

    # an expired tracked session is rejected even if the cookie survives
    assert login(client, "sess_user").status_code == 302
    db.execute("UPDATE user_sessions SET created_at=? WHERE revoked=0",
               (app_module._utc_after(-app_module.SESSION_DAYS * 86400 - 60),))
    assert client.get("/account").status_code == 302


def test_forged_or_cross_user_tracked_session_is_rejected(client, db):
    assert register(client, "forge_one").status_code == 302
    uid_one = db.execute("SELECT id FROM users WHERE username='forge_one'").fetchone()[0]
    with client.session_transaction() as sess:
        raw_sid = sess["sid"]
    # 1) user_id present but no sid (e.g. hand-forged cookie) is logged out
    with client.session_transaction() as sess:
        sess["user_id"] = uid_one
        sess.pop("sid", None)
    assert client.get("/account").status_code == 302
    with client.session_transaction() as sess:
        assert "user_id" not in sess and "sid" not in sess

    # 2) a real session id paired with a different user id is rejected
    with client.session_transaction() as sess:
        sess["user_id"], sess["sid"] = uid_one, raw_sid
    assert client.get("/account").status_code == 200
    # create second user directly and try attaching their id to the first sid
    from werkzeug.security import generate_password_hash
    db.execute("INSERT INTO users (username, password_hash, created_at) VALUES (?,?,?)",
               ("forge_two", generate_password_hash("Str0ngpass123"), app_module.utcnow()))
    uid_two = db.execute("SELECT id FROM users WHERE username='forge_two'").fetchone()[0]
    with client.session_transaction() as sess:
        sess["user_id"], sess["sid"] = uid_two, raw_sid
    assert client.get("/account").status_code == 302
    with client.session_transaction() as sess:
        assert "user_id" not in sess


def test_account_profile_email_validation(client, db):
    assert register(client, "prof_user").status_code == 302
    token = token_for(client, "/account")
    client.post("/account/profile", data={"csrf": token, "email": "bad"})
    assert db.execute("SELECT email FROM users WHERE username='prof_user'").fetchone()[0] is None
    client.post("/account/profile", data={"csrf": token, "email": "Prof@Example.com"})
    assert db.execute("SELECT email FROM users WHERE username='prof_user'").fetchone()[0] == "prof@example.com"
    assert client.post("/account/profile", data={"email": "x@y.zz"}).status_code == 400


def test_password_change_revokes_other_sessions(client, db):
    assert register(client, "pw_user", password="Str0ngpass123").status_code == 302
    second = app_module.app.test_client()
    assert login(second, "pw_user").status_code == 302
    token = token_for(client, "/account")
    # wrong current password is refused
    client.post("/account/password", data={
        "csrf": token, "current_password": "wrong", "new_password": "newpassword1",
        "confirm_password": "newpassword1"})
    assert second.get("/account").status_code == 200
    # short / mismatched new password is refused
    client.post("/account/password", data={
        "csrf": token, "current_password": "Str0ngpass123", "new_password": "short",
        "confirm_password": "short"})
    client.post("/account/password", data={
        "csrf": token, "current_password": "Str0ngpass123", "new_password": "newpassword1",
        "confirm_password": "newpassword2"})
    assert second.get("/account").status_code == 200
    # missing confirmation field is rejected without changing the password
    assert client.post("/account/password", data={
        "csrf": token, "current_password": "Str0ngpass123",
        "new_password": "newpassword1"}).status_code == 302
    assert second.get("/account").status_code == 200
    response = client.post("/account/password", data={
        "csrf": token, "current_password": "Str0ngpass123", "new_password": "newpassword1",
        "confirm_password": "newpassword1"})
    assert response.status_code == 302
    assert second.get("/account").status_code == 302
    assert client.get("/account").status_code == 200
    client.post("/logout", data={"csrf": token})
    assert login(client, "pw_user", "Str0ngpass123").status_code == 200
    assert login(client, "pw_user", "newpassword1").status_code == 302


def test_forgot_and_reset_password(client, db, monkeypatch):
    assert register(client, "reset_user", email="reset@example.com").status_code == 302
    client.post("/logout", data={"csrf": token_for(client, "/account")})
    sent = []

    def fake_send(to, subject, body):
        sent.append((to, subject, body))
        return True

    monkeypatch.setattr(app_module, "_send_alert_email", fake_send)
    with app_module.app.test_client() as anon:
        token = token_for(anon, "/forgot")
        bad = anon.post("/forgot", data={"csrf": token, "email": "not-an-email"})
        assert bad.status_code == 200 and "error-message" in bad.get_data(as_text=True)
        unknown = anon.post("/forgot", data={"csrf": token, "email": "nobody@example.com"})
        assert unknown.status_code == 200
        assert "If an account with that email exists" in unknown.get_data(as_text=True)
        assert not sent
        assert db.execute("SELECT COUNT(*) FROM password_resets").fetchone()[0] == 0

        response = anon.post("/forgot", data={"csrf": token, "email": "RESET@example.com"})
        assert response.status_code == 200
        assert "has been sent" in response.get_data(as_text=True)
        assert len(sent) == 1 and sent[0][0] == "reset@example.com"
        row = db.execute("SELECT * FROM password_resets").fetchone()
        link = re.search(r"/reset/([A-Za-z0-9_\-]+)", sent[0][2]).group(0)
        reset_token = link.rsplit("/", 1)[-1]
        assert row["token_hash"] == app_module._token_hash(reset_token)
        assert reset_token not in row["token_hash"]

        page = anon.get(link)
        assert page.status_code == 200 and 'name="password"' in page.get_data(as_text=True)
        token = get_csrf(page.get_data(as_text=True))
        short = anon.post(link, data={"csrf": token, "password": "short", "confirm": "short"})
        assert short.status_code == 200 and "8 to 128" in short.get_data(as_text=True)
        mismatch = anon.post(link, data={"csrf": token, "password": "resetpass1",
                                         "confirm": "resetpass2"})
        assert mismatch.status_code == 200 and "do not match" in mismatch.get_data(as_text=True)
        ok = anon.post(link, data={"csrf": token, "password": "resetpass1",
                                   "confirm": "resetpass1"})
        assert ok.status_code == 302 and ok.headers["Location"].endswith("/login")
        # token is single-use, and every login session was revoked
        assert anon.get(link).status_code == 200
        assert "invalid or has expired" in anon.get(link).get_data(as_text=True)
        assert db.execute("SELECT COUNT(*) FROM user_sessions WHERE revoked=0").fetchone()[0] == 0

        assert login(anon, "reset_user", "Str0ngpass123").status_code == 200
        assert login(anon, "reset_user", "resetpass1").status_code == 302

        # expired link inserted directly is rejected
        uid = db.execute("SELECT id FROM users WHERE username='reset_user'").fetchone()[0]
        db.execute("INSERT INTO password_resets (user_id, token_hash, expires_at, used)"
                   " VALUES (?,?,?,0)", (uid, app_module._token_hash("expiredtoken"),
                                         app_module._utc_after(-60)))
    with app_module.app.test_client() as anon2:
        expired = anon2.get("/reset/expiredtoken")
        assert expired.status_code == 200
        assert "invalid or has expired" in expired.get_data(as_text=True)
    assert len(sent) == 1  # no new mail for invalid / unknown requests


def _codes_from_account(html):
    block = re.search(r'class="codes">(.*?)</div>', html, re.S)
    assert block, "backup codes block missing"
    return re.findall(r"<code>([0-9a-f]{8})</code>", block.group(1))


def secrets_are_hashed(codes):
    return (isinstance(codes, list) and len(codes) == 10
            and all(isinstance(c, str) and re.fullmatch(r"[0-9a-f]{64}", c) for c in codes))






# ----------------------------------------------------------------- REST API --

def _create_key(client, name="pytest-key"):
    token = token_for(client, "/account")
    response = client.post("/account/api-keys/create",
                           data={"csrf": token, "name": name})
    assert response.status_code == 302
    html = client.get("/account").get_data(as_text=True)
    match = re.search(r"ds_[A-Za-z0-9_\-]{20,}", html)
    assert match, "new API key was not shown once on the account page"
    return match.group(0)


def test_api_key_shown_once_and_header_only(client, db, monkeypatch):
    assert register(client, "api_user", email="api@example.com").status_code == 302
    with app_module.app.test_client() as anon:
        token = token_for(anon, "/register")
        unauth = anon.post("/account/api-keys/create",
                           data={"csrf": token, "name": "nope"})
        assert unauth.status_code == 302  # redirected to login, nothing created
        assert db.execute("SELECT COUNT(*) FROM api_keys").fetchone()[0] == 0

    assert client.post("/account/api-keys/create", data={"name": "no-csrf"}).status_code == 400
    key = _create_key(client)
    assert key.startswith("ds_")
    row = db.execute("SELECT * FROM api_keys").fetchone()
    assert row["key_hash"] == app_module._token_hash(key) and key != row["key_hash"]
    assert row["prefix"] == key[:12]
    # one-time secret was consumed by the /account render and stored server-side only
    with client.session_transaction() as sess:
        assert "new_api_key" not in sess
    assert db.execute("SELECT used FROM one_time_secrets WHERE kind='api_key'").fetchone()[0] == 1
    assert key not in client.get("/account").get_data(as_text=True)
    # raw key is never stored in the database
    dump = " ".join(str(tuple(r)) for r in db.execute("SELECT * FROM api_keys"))
    assert key not in dump

    monkeypatch.setattr(app_module, "perform_email_scan",
                        lambda *a, **k: fake_email_result())
    ok = client.post("/api/v1/scan", json={"identifier": "api@example.com"},
                     headers={"X-API-Key": key})
    assert ok.status_code == 200
    payload = ok.get_json()
    assert payload["status"] == "found" and payload["risk_score"] == 85
    assert payload["analytics"]["timeline"] and payload["pdf_url"].endswith("/pdf")
    assert payload["reuse"] is None and payload["mfa"] is None
    scan_id = payload["scan_id"]
    assert db.execute("SELECT user_id FROM scans WHERE id=?", (scan_id,)).fetchone()[0] == 1
    assert db.execute("SELECT last_used FROM api_keys").fetchone()[0] is not None

    # key must come from the header, never from the query string
    assert client.post("/api/v1/scan", json={"identifier": "api@example.com"}).status_code == 401
    query = client.post(f"/api/v1/scan?api_key={key}",
                        json={"identifier": "api@example.com"})
    assert query.status_code == 401
    assert client.get(f"/api/v1/scans/{scan_id}?api_key={key}").status_code == 401
    assert client.get(f"/api/v1/scans/{scan_id}/pdf?api_key={key}").status_code == 401
    assert client.post("/api/v1/scan", json={"identifier": "api@example.com"},
                       headers={"X-API-Key": "ds_not-a-real-key"}).status_code == 401
    assert client.post("/api/v1/scan", json={"identifier": "a@example.com"},
                       headers={"X-API-Key": "nope"}).status_code == 401

    # input / failure handling
    for body in ({}, {"identifier": "not valid!"}, {"identifier": "x" * 200}):
        bad = client.post("/api/v1/scan", json=body, headers={"X-API-Key": key})
        assert bad.status_code == 400
    raw = client.post("/api/v1/scan", data="not-json", content_type="application/json",
                      headers={"X-API-Key": key})
    assert raw.status_code == 400
    before = db.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
    monkeypatch.setattr(app_module, "perform_email_scan",
                        lambda *a, **k: {"status": "rate_limited"})
    failed = client.post("/api/v1/scan", json={"identifier": "a@example.com"},
                         headers={"X-API-Key": key})
    assert failed.status_code == 502
    assert db.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == before

    # read + PDF with the same key
    read = client.get(f"/api/v1/scans/{scan_id}", headers={"X-API-Key": key})
    assert read.status_code == 200 and read.get_json()["scan_id"] == scan_id
    assert client.get(f"/api/v1/scans/{scan_id}", headers={"X-API-Key": key}).status_code == 200
    pdf = client.get(payload["pdf_url"], headers={"X-API-Key": key})
    assert pdf.status_code == 200 and pdf.data.startswith(b"%PDF")
    assert client.get(payload["pdf_url"]).status_code == 401
    assert client.get("/api/v1/scans/99999", headers={"X-API-Key": key}).status_code == 404

    # API cleans scoring choices instead of trusting the client
    monkeypatch.setattr(app_module, "perform_email_scan",
                        lambda *a, **k: fake_email_result())
    cleaned = client.post("/api/v1/scan", json={
        "identifier": "api@example.com", "reuse": "bogus", "mfa": "bogus",
        "exposure": "public_email", "threat_check": False},
        headers={"X-API-Key": key})
    assert cleaned.status_code == 200
    body = cleaned.get_json()
    assert body["reuse"] is None and body["mfa"] is None

    # API consent only honours a real JSON boolean, never truthy strings
    consents = []

    def scan_with_consent(identifier, reuse=None, mfa=None, exposure=None, consent=False):
        consents.append(consent)
        return fake_email_result()

    monkeypatch.setattr(app_module, "perform_email_scan", scan_with_consent)
    for value in ("false", "true", 1):
        response = client.post("/api/v1/scan", json={
            "identifier": "api@example.com", "threat_check": value},
            headers={"X-API-Key": key})
        assert response.status_code == 200
    assert consents == [False, False, False]
    response = client.post("/api/v1/scan", json={
        "identifier": "api@example.com", "threat_check": True},
        headers={"X-API-Key": key})
    assert response.status_code == 200 and consents[-1] is True

    # a second user's key cannot read or download the first user's scan/PDF
    with app_module.app.test_client() as other:
        assert register(other, "api_other").status_code == 302
        other_key = _create_key(other, "other-key")
    assert client.get(f"/api/v1/scans/{scan_id}", headers={"X-API-Key": other_key}).status_code == 404
    assert client.get(f"/api/v1/scans/{scan_id}/pdf", headers={"X-API-Key": other_key}).status_code == 404
    # ...and cannot open the web report either
    with app_module.app.test_client() as other:
        login(other, "api_other")
        assert other.get(f"/report/{scan_id}.pdf").status_code == 404
        assert other.get(f"/scan/{scan_id}").status_code == 404


def test_api_rate_limit_and_key_quota(client, db, monkeypatch):
    assert register(client, "quota_user").status_code == 302
    monkeypatch.setattr(app_module, "MAX_API_KEYS", 1)
    key = _create_key(client, "first")
    token = token_for(client, "/account")
    client.post("/account/api-keys/create", data={"csrf": token, "name": "second"})
    client.get("/account")  # consume the one-time slot if one was wrongly created
    rows = db.execute("SELECT name FROM api_keys WHERE revoked=0").fetchall()
    assert [r["name"] for r in rows] == ["first"]

    monkeypatch.setattr(app_module, "api_limiter", app_module.Limiter(2, 60))
    monkeypatch.setattr(app_module, "perform_email_scan",
                        lambda *a, **k: fake_email_result())
    for _ in range(2):
        response = client.post("/api/v1/scan", json={"identifier": "a@example.com"},
                               headers={"X-API-Key": key})
        assert response.status_code == 200
    limited = client.post("/api/v1/scan", json={"identifier": "a@example.com"},
                          headers={"X-API-Key": key})
    assert limited.status_code == 429
    assert client.get("/api/v1/scans/1", headers={"X-API-Key": key}).status_code == 429

    # revoked key stops working immediately
    monkeypatch.setattr(app_module, "api_limiter", app_module.Limiter(60, 60))
    key_id = db.execute("SELECT id FROM api_keys").fetchone()[0]
    token = token_for(client, "/account")
    client.post(f"/account/api-keys/{key_id}/revoke", data={"csrf": token})
    assert client.post("/api/v1/scan", json={"identifier": "a@example.com"},
                       headers={"X-API-Key": key}).status_code == 401


def test_swagger_spec_is_served(client):
    spec = client.get("/api/openapi.json").get_json()
    assert spec["openapi"].startswith("3.")
    assert "/api/v1/scan" in spec["paths"]
    assert "/api/v1/scans/{scan_id}/pdf" in spec["paths"]
    assert spec["components"]["securitySchemes"]["ApiKeyAuth"]["in"] == "header"
    docs = client.get("/api/docs")
    assert docs.status_code == 200
    html = docs.get_data(as_text=True)
    assert "swagger-ui" in html.lower()
    assert "X-API-Key" in html


# ---------------------------------------------------------------- watchlist --

def test_watchlist_baseline_monitoring_failure_and_ownership(client, db, monkeypatch):
    assert register(client, "watch_user", email="watch@example.com").status_code == 302
    uid = db.execute("SELECT id FROM users WHERE username='watch_user'").fetchone()[0]
    token = token_for(client, "/account")
    bad = client.post("/watchlist/add", data={"csrf": token, "identifier": "bad ident!"})
    assert bad.status_code == 200 and "error-message" in bad.get_data(as_text=True)
    assert db.execute("SELECT COUNT(*) FROM watchlist").fetchone()[0] == 0
    assert client.post("/watchlist/add", data={"csrf": token, "identifier": "bad ident!"}).status_code == 200
    assert client.post("/watchlist/add", data={"identifier": "someuser"}).status_code == 400

    emails = []
    monkeypatch.setattr(app_module, "_send_alert_email",
                        lambda to, subject, body: emails.append((to, subject, body)) or True)
    added = client.post("/watchlist/add", data={
        "csrf": token, "identifier": "SomeUser", "threat_check": "1"})
    assert added.status_code == 302
    item = dict(db.execute("SELECT * FROM watchlist").fetchone())
    assert item["identifier"] == "someuser" and item["kind"] == "username"
    assert item["consent"] == 1 and item["last_checked"] is None

    # another user cannot check, remove or see effects on this item
    with app_module.app.test_client() as other:
        assert register(other, "watcher_two").status_code == 302
        other_token = token_for(other, "/account")
        monkeypatch.setattr(app_module, "perform_username_scan",
                            lambda *a, **k: fake_username_result())
        other.post(f"/watchlist/{item['id']}/check", data={"csrf": other_token})
        other.post(f"/watchlist/{item['id']}/remove", data={"csrf": other_token})
    row = db.execute("SELECT * FROM watchlist WHERE id=?", (item["id"],)).fetchone()
    assert row is not None and row["last_checked"] is None
    assert db.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0

    # a failed lookup must not overwrite the empty baseline or create alerts/scans
    monkeypatch.setattr(app_module, "perform_username_scan",
                        lambda *a, **k: {"status": "rate_limited", "breaches": [],
                                         "profiles": [], "source": "", "analytics": None,
                                         "domain": None, "threat": None, "score": 0,
                                         "level": "Not Assessed", "factors": [],
                                         "footprint": [], "radar": [], "avatar_groups": [],
                                         "sites_checked": 0, "sites_failed": 0,
                                         "scan_type": "username"})
    failed = client.post(f"/watchlist/{item['id']}/check", data={"csrf": token})
    assert failed.status_code == 302 and failed.headers["Location"].endswith("/watchlist")
    row = db.execute("SELECT * FROM watchlist WHERE id=?", (item["id"],)).fetchone()
    assert row["last_checked"] is None and row["last_score"] is None
    assert db.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0
    assert db.execute("SELECT COUNT(*) FROM notifications").fetchone()[0] == 0
    assert not emails

    # exceptions are handled by the route without a 500 or baseline change
    def boom(*a, **k):
        raise RuntimeError("network down")

    monkeypatch.setattr(app_module, "perform_username_scan", boom)
    crashed = client.post(f"/watchlist/{item['id']}/check", data={"csrf": token})
    assert crashed.status_code == 302 and crashed.headers["Location"].endswith("/watchlist")
    assert db.execute("SELECT last_checked FROM watchlist WHERE id=?",
                      (item["id"],)).fetchone()[0] is None
    assert db.execute("SELECT COUNT(*) FROM notifications").fetchone()[0] == 0

    # first successful check = baseline notification (and one alert email)
    monkeypatch.setattr(app_module, "perform_username_scan",
                        lambda *a, **k: fake_username_result())
    ok = client.post(f"/watchlist/{item['id']}/check", data={"csrf": token})
    assert ok.status_code == 302 and "/scan/" in ok.headers["Location"]
    row = db.execute("SELECT * FROM watchlist WHERE id=?", (item["id"],)).fetchone()
    assert row["last_checked"] is not None and row["last_score"] == 12
    assert json.loads(row["last_profiles"]) == ["GitHub", "Keybase"]
    notes = db.execute("SELECT title FROM notifications ORDER BY id").fetchall()
    assert [n["title"] for n in notes] == ["Monitoring started for someuser"]
    assert len(emails) == 1 and emails[0][0] == "watch@example.com"
    scan_count = db.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
    assert scan_count == 1

    # repeat with the same result: baseline updated, no duplicate notification
    client.post(f"/watchlist/{item['id']}/check", data={"csrf": token})
    assert db.execute("SELECT COUNT(*) FROM notifications").fetchone()[0] == 1
    assert db.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 2

    # a genuinely new profile produces exactly one "new public profile" alert
    extended = fake_username_result()
    extended["profiles"].append({"site": "GitLab", "category": "Code hosting",
                                 "url": "https://gitlab.com/x", "avatar": "",
                                 "avatar_group": 0})
    extended["score"] = 14
    monkeypatch.setattr(app_module, "perform_username_scan", lambda *a, **k: extended)
    client.post(f"/watchlist/{item['id']}/check", data={"csrf": token})
    titles = [r["title"] for r in db.execute("SELECT title FROM notifications ORDER BY id")]
    assert titles == ["Monitoring started for someuser", "New public profile for someuser"]
    assert len(emails) == 2
    row = db.execute("SELECT * FROM watchlist WHERE id=?", (item["id"],)).fetchone()
    assert "GitLab" in json.loads(row["last_profiles"])

    # notifications are localized in Arabic mode
    token = token_for(client, "/account")
    client.post("/language/ar", data={"csrf": token, "next": "/notifications"})
    page = client.get("/notifications").get_data(as_text=True)
    assert "بدأت المراقبة" in page and "ملف عام جديد" in page
    client.post("/language/en", data={"csrf": token, "next": "/notifications"})

    # check-all runs through the bounded executor
    monkeypatch.setattr(app_module, "perform_username_scan",
                        lambda *a, **k: fake_username_result())
    client.post("/watchlist/check-all", data={"csrf": token})
    assert db.execute("SELECT COUNT(*) FROM scans").fetchone()[0] >= 4

    # max watchlist is enforced (message translated in Arabic)
    monkeypatch.setattr(app_module, "MAX_WATCHLIST", 1)
    full = client.post("/watchlist/add", data={"csrf": token, "identifier": "anotheruser"})
    assert full.status_code == 200 and "watchlist is full" in full.get_data(as_text=True)
    assert db.execute("SELECT COUNT(*) FROM watchlist").fetchone()[0] == 1
    # adding an existing entry is harmless (not blocked by the quota)
    dup = client.post("/watchlist/add", data={"csrf": token, "identifier": "someuser"})
    assert dup.status_code == 302
    client.post("/language/ar", data={"csrf": token, "next": "/watchlist"})
    full_ar = client.post("/watchlist/add", data={"csrf": token, "identifier": "anotheruser"})
    assert "ممتلئة" in full_ar.get_data(as_text=True)

    # remove
    token = token_for(client, "/watchlist")
    removed = client.post(f"/watchlist/{item['id']}/remove", data={"csrf": token})
    assert removed.status_code == 302
    assert db.execute("SELECT COUNT(*) FROM watchlist").fetchone()[0] == 0


def test_watchlist_pack_unpack_and_baseline_storage(db):
    names = ["Acme, Inc.", "Beta", "Beta", "", "Gamma, LLC"]
    packed = app_module._pack_names(names)
    assert app_module._unpack_names(packed) == ["Acme, Inc.", "Beta", "Gamma, LLC"]
    assert app_module._unpack_names("Alpha,Beta") == ["Alpha", "Beta"]
    assert app_module._unpack_names("") == []
    assert app_module._unpack_names("[not json") == ["[not json"]
    # a comma inside a stored name must not split into a false "new" finding
    uid = 7
    db.execute("INSERT INTO watchlist (user_id, identifier, kind, created_at,"
               " last_breach_names, last_profiles) VALUES (?,?,?,?,?,?)",
               (uid, "a@example.com", "email", app_module.utcnow(), packed,
                app_module._pack_names(["GitHub"])))
    row = db.execute("SELECT * FROM watchlist WHERE user_id=?", (uid,)).fetchone()
    previous = set(app_module._unpack_names(row["last_breach_names"]))
    assert set(names) - {""} == previous




# ----------------------------------------------------------- scoring logic --

def test_compute_risk_scoring_unknown_data_and_caps():
    breaches = [{"Name": "X", "DataClasses": ["Email addresses", "Passwords"]}]
    score, level, factors, footprint = app_module.compute_risk(
        "found", breaches, "same", "none", ["public_email", "bogus"], True,
        threat={"infostealer": {"count": 1}, "pastes": {"count": 1}},
        domain_result={"spf": {"present": True}, "dmarc": {"present": False}})
    assert score == 100 and level == "High"
    joined = " | ".join(factors)
    for text in ("Exposed Passwords: +40", "Same password used almost everywhere",
                 "Two-factor login is not enabled",
                 "Infostealer malware logs found: +25", "Identifier found in public pastes: +5",
                 "Email domain lacks SPF/DMARC protection: +5"):
        assert text in joined
    assert "public_email" not in joined and "bogus" not in joined
    assert "Email address visible on public profiles" in footprint
    assert "A public Gravatar image is linked to this email" in footprint

    # clean result with invalid / missing answers stays low and makes sense
    score, level, factors, footprint = app_module.compute_risk(
        "clean", [], "bogus", "bogus", [], False)
    assert (score, level, factors, footprint) == (0, "Low", [], [])
    recs = app_module.build_recommendations("clean", [], [], [])
    assert any("Keep using strong" in text for _, text in recs)

    # unknown DataClasses are flagged instead of silently scored as safe
    incomplete = [{"Name": "Mystery", "DataClasses": None}]
    score, level, factors, footprint = app_module.compute_risk(
        "found", incomplete, None, None, [], False)
    assert level == "Incomplete Assessment"
    assert score == 10 and "Known breach presence (1 breach): +10" in factors[0]
    recs = app_module.build_recommendations("found", incomplete, factors, footprint,
                                             reuse=None, mfa=None)
    assert any("Enable two-factor" in text for _, text in recs)

    # osint scoring
    profiles = [{"site": "GitHub"}, {"site": "Keybase"}]
    score, level, factors, footprint = app_module.compute_risk(
        "osint", [], None, None, [], False, profiles=profiles)
    assert score == 4 and level == "Low"
    assert footprint == ["Public GitHub profile", "Public Keybase profile"]
    # unknown status is never scored
    assert app_module.compute_risk("error", [], None, None, [], False)[1] == "Not Assessed"


def test_radar_and_recommendation_consistency():
    breaches = [{"Name": "X", "DataClasses": ["Email addresses", "Passwords"]}]
    domain = {"domain": "example.com", "score": 72,
              "recommendations": ["Enable DNSSEC at the registrar."]}
    axes = {a["label"]: a["value"] for a in app_module.build_radar(
        "found", breaches, "same", "none", ["public_email"], True, threat={
            "infostealer": {"count": 1}, "pastes": {"count": 1}},
        domain_result=domain)}
    assert axes["Breach history"] == 84       # 30 + 4 + 20 (passwords) + 30 (stealer)
    assert axes["Data sensitivity"] == 50     # 10 + 40
    assert axes["Password hygiene"] == 100    # 80 (reuse=same) + 20, capped
    assert axes["MFA gap"] == 85              # mfa=none
    assert axes["Public exposure"] == 60      # 25 gravatar + 25 exposure + 10 paste
    assert axes["Domain security"] == 28      # 100 - 72

    recs = app_module.build_recommendations(
        "found", breaches, [], [], profiles=[{"site": "GitHub"}], threat={
            "infostealer": {"count": 1}, "pastes": {"count": 1}},
        domain_result=domain, reuse="same", mfa="none")
    texts = [text for _, text in recs]
    assert any("Review the public profiles" in t for t in texts)
    assert "Never reuse the same password across websites." in texts
    assert any("Enable two-factor authentication" in t for t in texts)
    assert any("Malware logs show" in t for t in texts)
    assert any("appears in public pastes" in t for t in texts)
    assert any(t.startswith("Email domain (example.com):") for t in texts)
    # stored legacy scans without reuse/mfa answers fall back to factor text
    legacy = app_module.build_recommendations(
        "found", breaches, ["Same password used almost everywhere: +15"], [], reuse=None, mfa=None)
    assert any("Never reuse" in t for _, t in legacy)
    # clean osint with no profiles and specific mfa=sms gets upgrade advice only
    sms = app_module.build_recommendations("osint", [], [], [], profiles=[], mfa="sms")
    assert any("Upgrade from SMS" in t for _, t in sms)

    ok, level, factors, footprint = app_module.compute_risk("found", breaches, None, None, [], False)
    assert level == "High" and "Exposed Passwords: +40" in factors


def test_perform_email_and_username_scans_clean_inputs(monkeypatch):
    monkeypatch.setattr(app_module, "fetch_breaches", lambda ident: (
        "found", [{"Name": "X", "DataClasses": ["Email addresses"]}], "Fake", None))
    monkeypatch.setattr(app_module, "check_gravatar", lambda ident: False)
    monkeypatch.setattr(app_module, "check_domain", lambda domain: None)
    result = app_module.perform_email_scan(
        "a@example.com", reuse="bogus", mfa="bogus",
        exposure=["public_email", "bogus", "public_email", 5], consent=False)
    assert result["reuse"] is None and result["mfa"] is None
    assert result["score"] == 23  # Email addresses +10, one breach +10, public_email +3
    assert result["scan_type"] == "email"
    recs = app_module.build_recommendations(
        result["status"], result["breaches"], result["factors"], result["footprint"],
        profiles=result["profiles"], threat=result["threat"], domain_result=result["domain"],
        reuse=result["reuse"], mfa=result["mfa"])
    assert any("Be careful of phishing" in t for _, t in recs)
    assert len(result["radar"]) == 6

    # username variant
    monkeypatch.setattr(app_module, "scan_username", lambda ident: fake_username_result())
    result = app_module.perform_username_scan("someuser", reuse=None, mfa=None,
                                              exposure="public_phone", consent=False)
    assert result["status"] == "osint" and result["sites_checked"] == 13
    assert result["reuse"] is None and result["mfa"] is None
    assert result["score"] == 7  # 4 profile points + public_phone 3


# ---------------------------------------------------------- DNS posture ----

def test_spf_dmarc_dkim_parsers():
    assert domain_check._analyse_spf(None)["present"] is False
    strict = domain_check._analyse_spf(
        "v=spf1 include:a.example include:b.example ip4:192.0.2.1 mx -all")
    assert strict["present"] and strict["qualifier"] == "-all" and strict["strict"] is True
    assert strict["lookups"] == 3  # 2 includes + mx; ip4 is free
    soft = domain_check._analyse_spf("v=spf1 a mx ~all")
    assert soft["qualifier"] == "~all" and soft["strict"] is False and soft["lookups"] == 2
    neutral = domain_check._analyse_spf("v=spf1 ?all")
    assert neutral["qualifier"] == "?all" and neutral["strict"] is False
    redirect = domain_check._analyse_spf("v=spf1 redirect=_spf.example.com")
    assert redirect["qualifier"] == "" and redirect["lookups"] == 1
    pct = domain_check._analyse_spf("v=spf1 ip4:192.0.2.1/24 -all")
    assert pct["lookups"] == 0 and pct["qualifier"] == "-all"

    assert domain_check._analyse_dmarc(None)["present"] is False
    assert domain_check._analyse_dmarc("v=DMARC1; p=quarantine; pct=50")["policy"] == "quarantine"
    assert domain_check._analyse_dmarc("v=DMARC1; p=reject")["policy"] == "reject"
    assert domain_check._analyse_dmarc("v=DMARC1; p=none")["policy"] == "none"
    assert domain_check._analyse_dmarc("v=DMARC1; p=bogus")["policy"] == "none"
    assert domain_check._analyse_dmarc("v=DMARC1; p=reject; p=none")["policy"] == "reject"

    good_key = "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQ=="
    assert domain_check._valid_dkim_record(good_key) is True
    assert domain_check._valid_dkim_record("v=DKIM1; k=rsa; p=") is False
    assert domain_check._valid_dkim_record("v=DKIM1; p=not a key!") is False
    assert domain_check._valid_dkim_record("v=DKIM2; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQ==") is False

    assert domain_check.DOMAIN_RE.match("example.com")
    assert domain_check.DOMAIN_RE.match("sub.example.co.uk")
    for bad in ("localhost", "-bad.com", "bad-.com", "bad..com", "a" * 64 + ".com",
                "example.com/path", "exa mple.com"):
        assert not domain_check.DOMAIN_RE.match(bad), bad
    assert domain_check.check_domain("bad domain") is None
    assert domain_check.check_domain("https://example.com") is None
    assert domain_check.check_domain("") is None


def test_ad_flag_helper_uses_dnssec_query_and_handles_failures(monkeypatch):
    import dns.flags
    import dns.resolver

    captured = {}
    outcome = {"flags": dns.flags.AD | dns.flags.QR, "error": None}

    class Answer:
        response = None

    class FakeResolver:
        def __init__(self):
            captured["edns"] = None

        def use_edns(self, *args, **kwargs):
            captured["edns"] = (args, kwargs)

        def resolve(self, name, rdtype, **kwargs):
            captured.update(name=name, rdtype=rdtype, **kwargs)
            if outcome["error"]:
                raise outcome["error"]
            answer = Answer()
            answer.response = type("Response", (), {"flags": outcome["flags"]})()
            return answer

    monkeypatch.setattr(dns.resolver, "Resolver", FakeResolver)
    assert domain_check._ad_flag("Example.COM") is True
    assert captured["name"] == "Example.COM"
    assert captured["rdtype"] == "DNSKEY" and captured["lifetime"] == 6.0
    assert captured["edns"] == ((0,), {"ednsflags": dns.flags.DO})
    # unsigned / no AD bit -> False
    outcome["flags"] = dns.flags.QR
    assert domain_check._ad_flag("unsigned.example") is False
    # resolver errors never crash the scan
    outcome["error"] = dns.resolver.LifetimeTimeout()
    assert domain_check._ad_flag("slow.example") is False


def test_check_domain_grades_with_mocked_dns(monkeypatch):
    monkeypatch.setattr(domain_check, "_cache", {})
    txt_map = {
        "example.com": ["v=spf1 include:_spf.example.com -all",
                        "google-site-verification=abc"],
        "_dmarc.example.com": ["v=DMARC1; p=reject; pct=100"],
        "google._domainkey.example.com": ["v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQ=="],
    }

    def fake_txt(name, timeout=6.0):
        return list(txt_map.get(name, []))

    def fake_records(name, rtype, timeout=6.0):
        if rtype == "MX":
            return ["10 mail.example.com."]
        if rtype == "DNSKEY":
            return ["256 3 8 AwEAAcExampleKey=="]
        return []

    monkeypatch.setattr(domain_check, "_txt", fake_txt)
    monkeypatch.setattr(domain_check, "_records", fake_records)
    monkeypatch.setattr(domain_check, "_ad_flag", lambda domain, timeout=6.0: True)
    result = domain_check.check_domain("Example.COM.")
    assert result["domain"] == "example.com"
    assert result["score"] == 100 and result["grade"] == "A"
    assert result["spf"]["qualifier"] == "-all" and result["spf"]["lookups"] == 1
    assert result["dmarc"]["policy"] == "reject"
    assert result["dkim"] == ["google"]
    assert result["dnssec"] == "validated"
    assert result["mx"] == ["10 mail.example.com."] and result["null_mx"] is False

    # cache hit: parsers are not called a second time
    monkeypatch.setattr(domain_check, "_records",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("no DNS")))
    assert domain_check.check_domain("example.com")["grade"] == "A"

    # multiple SPF records + missing DMARC/DKIM/null MX penalties
    monkeypatch.setattr(domain_check, "_cache", {})
    txt_map["multiple.example"] = ["v=spf1 -all", "v=spf1 include:x.example ~all"]
    monkeypatch.setattr(domain_check, "_txt", fake_txt)

    def records_second(name, rtype, timeout=6.0):
        if rtype == "MX":
            return ["0 ."]
        if rtype == "DNSKEY":
            return []
        return []

    monkeypatch.setattr(domain_check, "_records", records_second)
    bad = domain_check.check_domain("multiple.example")
    # 100 - 20 null MX - 15 multiple SPF - 25 no DMARC - 15 no DKIM - 5 no DNSSEC
    assert bad["score"] == 20 and bad["grade"] == "F"
    assert bad["spf"]["multiple"] == 2 and bad["null_mx"] is True
    assert bad["dnssec"] == "none"
    recs = " ".join(bad["recommendations"])
    assert "Multiple SPF records" in recs and "DMARC" in recs and "DKIM" in recs
    assert "null MX" in recs


# --------------------------------------------------------------- OSINT -----

def test_osint_url_and_ssrf_guards(monkeypatch):
    assert osint._valid_http_url("javascript:alert(1)") is None
    assert osint._valid_http_url("data:text/html,x") is None
    assert osint._valid_http_url("file:///etc/passwd") is None
    assert osint._valid_http_url("http://user:pass@example.com/") is None
    assert osint._valid_http_url("https://example.com/a b") is None
    assert osint._valid_http_url("https://example.com/avatar.png")
    assert osint._valid_http_url("/rel", base="https://example.com/p/q") == "https://example.com/rel"
    assert osint._valid_http_url("http://example.com/", https_only=True) is None
    assert osint._valid_http_url("https://example.com/", https_only=True) == "https://example.com/"

    public_hosts = {"cdn.example.com"}

    def fake_public(host):
        return host in public_hosts

    monkeypatch.setattr(osint, "_host_is_public", fake_public)
    assert osint._safe_avatar_fetch_url("https://cdn.example.com/a.png") == "https://cdn.example.com/a.png"
    assert osint._safe_avatar_fetch_url("http://cdn.example.com/a.png") is None
    assert osint._safe_avatar_fetch_url("https://127.0.0.1/a.png") is None
    assert osint._safe_avatar_fetch_url("https://localhost/a.png") is None
    assert osint._safe_avatar_fetch_url("https://cdn.example.com:8443/a.png") is None
    assert osint._safe_avatar_fetch_url("https://user@cdn.example.com/a.png") is None
    assert osint._safe_avatar_fetch_url("https://cdn.example.com/img/missing.png") is None
    assert osint._safe_avatar_fetch_url("javascript:alert(1)") is None
    assert osint._safe_avatar_fetch_url("https://10.0.0.1/a.png") is None


def test_osint_host_is_public_checks_all_addresses(monkeypatch):
    public = (osint.socket.AF_INET, osint.socket.SOCK_STREAM, 6, "", ("8.8.8.8", 0))
    private = (osint.socket.AF_INET, osint.socket.SOCK_STREAM, 6, "", ("10.0.0.5", 0))
    loopback4 = (osint.socket.AF_INET, osint.socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))
    mapped = (osint.socket.AF_INET6, osint.socket.SOCK_STREAM, 6, "", ("::ffff:10.0.0.5", 0))

    def resolver(mapping):
        def fake_getaddrinfo(host, port, *args, **kwargs):
            if isinstance(mapping, Exception):
                raise mapping
            return mapping
        return fake_getaddrinfo

    monkeypatch.setattr(osint.socket, "getaddrinfo", resolver([public]))
    assert osint._host_is_public("cdn.example.com") is True
    monkeypatch.setattr(osint.socket, "getaddrinfo", resolver([private]))
    assert osint._host_is_public("internal.example.com") is False
    monkeypatch.setattr(osint.socket, "getaddrinfo", resolver([public, private]))
    assert osint._host_is_public("mixed.example.com") is False
    monkeypatch.setattr(osint.socket, "getaddrinfo", resolver([loopback4]))
    assert osint._host_is_public("localhost") is False
    monkeypatch.setattr(osint.socket, "getaddrinfo", resolver([mapped]))
    assert osint._host_is_public("mapped.example.com") is False
    monkeypatch.setattr(osint.socket, "getaddrinfo", resolver([]))
    assert osint._host_is_public("empty.example.com") is False
    monkeypatch.setattr(osint.socket, "getaddrinfo", resolver(OSError("dns down")))
    assert osint._host_is_public("down.example.com") is False


def test_osint_breach_normalisation_and_fallback(monkeypatch):
    analytics_payload = {
        "BreachMetrics": {
            "risk": [{"risk_label": "High", "risk_score": "80"}],
            "yearwise_details": [{"y2019": 3, "y2013": "2"}],
            "xposed_data": [{"children": [{"children": [
                {"name": "🙂 Passwords", "value": 5},
                {"name": "Email addresses", "value": "4"},
                {"name": "Passwords", "value": 1},
            ]}]}],
            "industry": [[["reta", 3], ["tech", 0], ["fina", "2"]]],
            "passwords_strength": [{"EasyToCrack": 2, "StrongHash": "5"}],
        },
        "PastesSummary": {"cnt": 2, "domain": "pastebin.com", "tmpstmp": "2019-01-01"},
    }
    data = osint._normalise_analytics(analytics_payload)
    assert data["risk"] == {"label": "High", "score": 80}
    assert data["timeline"] == [{"year": 2013, "count": 2}, {"year": 2019, "count": 3}]
    assert data["exposed_data"][0] == {"name": "Passwords", "value": 6}
    assert {"name": "Email addresses", "value": 4} in data["exposed_data"]
    assert data["industries"] == [{"name": "Retail", "value": 3}, {"name": "Financial", "value": 2}]
    assert data["password_strength"] == {"EasyToCrack": 2, "StrongHash": 5}
    assert data["pastes"]["count"] == 2
    assert osint._normalise_analytics("bad") is None

    # full scan with details: DataClasses mapped to canonical names
    calls = []

    def fake_get(url, **kwargs):
        calls.append(url)
        return FakeResponse(200, json_data={
            "BreachMetrics": analytics_payload["BreachMetrics"],
            "ExposedBreaches": {"breaches_details": [
                {"breach": "OldSite", "domain": "oldsite.com", "xposed_date": "2013-01-01",
                 "xposed_data": "Email addresses; Passwords",
                 "details": "Old site credential dump.",
                 "password_risk": "plaintext", "verified": "No", "xposed_records": 0,
                 "references": "javascript:alert(1) not-a-url"},
                {"breach": "NewSite", "domain": "newsite.com", "xposed_date": "2020-05-05",
                 "xposed_data": "names; None",
                 "details": "A <b>big</b> breach &amp; leak " + "x" * 800,
                 "industry": "Retail", "password_risk": "easytocrack",
                 "verified": "Yes", "xposed_records": "123456",
                 "references": "https://example.test/report javascript:alert(1) https://example.test/second"},
            ]}}) 

    monkeypatch.setattr(requests, "get", fake_get)
    status, breaches, analytics = osint.fetch_xposedornot_full("a@example.com")
    assert status == "found" and analytics["timeline"]
    assert [b["Name"] for b in breaches] == ["NewSite", "OldSite"]  # newest first
    assert breaches[0]["DataClasses"] is None
    assert "Passwords" in breaches[1]["DataClasses"]
    # extra leaked-data details are normalised, bounded and safe
    new, old = breaches[0], breaches[1]
    assert new["Description"].startswith("A big breach & leak xxx")
    assert len(new["Description"]) == 600
    assert new["Industry"] == "Retail"
    assert new["Records"] == 123456
    assert new["PasswordRisk"] == "EasyToCrack" and new["Verified"] is True
    assert new["References"] == ["https://example.test/report", "https://example.test/second"]
    assert old["Description"] == "Old site credential dump."
    assert old["PasswordRisk"] == "PlainText" and old["Verified"] is False
    assert "Records" not in old and "References" not in old and "Industry" not in old

    # names-only fallback marks DataClasses unknown (None) instead of clean
    responses = [
        FakeResponse(200, json_data={"PastesSummary": {"cnt": 1}}),
        FakeResponse(200, json_data={"breaches": ["Adobe", ["LinkedIn", "Adobe"]]}),
    ]

    def fake_get_fallback(url, **kwargs):
        return responses.pop(0)

    monkeypatch.setattr(requests, "get", fake_get_fallback)
    status, breaches, analytics = osint.fetch_xposedornot_full("a@example.com")
    assert status == "found"
    assert [b["Name"] for b in breaches] == ["Adobe", "LinkedIn"]
    assert all(b["DataClasses"] is None for b in breaches)

    # rate-limited analytics endpoint is reported as such, not clean
    monkeypatch.setattr(requests, "get", lambda *a, **k: FakeResponse(429))
    assert osint.fetch_xposedornot_full("a@example.com") == ("rate_limited", [], None)
    # network errors are reported as errors
    monkeypatch.setattr(requests, "get",
                        lambda *a, **k: (_ for _ in ()).throw(requests.ConnectionError()))
    assert osint.fetch_xposedornot_full("a@example.com") == ("error", [], None)


def test_hudsonrock_aggregates_only_and_edges(monkeypatch):
    osint._hudson_cache.clear()
    calls = []

    def fake_get(url, **kwargs):
        calls.append((url, kwargs))
        return FakeResponse(200, json_data={
            "stealers": [
                {"date_compromised": "2024-08-24T10:00:00", "stealer_family": "Lumma",
                 "computer_name": "DESKTOP-SECRET", "ip": "192.0.2.10",
                 "top_passwords": ["hunter2-SECRET"], "credentials": [{"password": "SECRET"}]},
                {"date_compromised": "2023-01-02", "stealer_family": "RedLine"},
                {"date_compromised": "2024-08-24", "stealer_family": "Lumma"},
            ],
            "total_user_services": "4", "total_corporate_services": 2,
        })

    monkeypatch.setattr(requests, "get", fake_get)
    result = osint.fetch_hudsonrock("user@example.com", "email")
    assert result["status"] == "found" and result["count"] == 3
    assert result["dates"] == ["2024-08-24", "2023-01-02"]
    assert result["families"] == ["Lumma", "RedLine"]
    assert result["total_user_services"] == 4 and result["total_corporate_services"] == 2
    assert set(result) == {"status", "count", "dates", "families",
                           "total_user_services", "total_corporate_services"}
    serialized = json.dumps(result)
    for sensitive in ("DESKTOP-SECRET", "192.0.2.10", "hunter2", "SECRET", "password"):
        assert sensitive not in serialized
    # second call served from cache (one network request only)
    assert osint.fetch_hudsonrock("user@example.com", "email") == result
    assert len(calls) == 1
    assert calls[0][0] == osint.HUDSON_EMAIL and calls[0][1]["params"] == {"email": "user@example.com"}

    osint._hudson_cache.clear()
    monkeypatch.setattr(requests, "get", lambda *a, **k: FakeResponse(400))
    unavailable = osint.fetch_hudsonrock("x@example.com", "email")
    assert unavailable["status"] == "unavailable" and unavailable["count"] == 0
    osint._hudson_cache.clear()
    monkeypatch.setattr(requests, "get", lambda *a, **k: FakeResponse(429))
    assert osint.fetch_hudsonrock("x@example.com", "email")["status"] == "rate_limited"
    osint._hudson_cache.clear()
    monkeypatch.setattr(requests, "get",
                        lambda *a, **k: (_ for _ in ()).throw(requests.ConnectionError()))
    assert osint.fetch_hudsonrock("x@example.com", "email")["status"] == "error"
    osint._hudson_cache.clear()
    monkeypatch.setattr(requests, "get", lambda *a, **k: FakeResponse(200, json_data={"stealers": []}))
    monkeypatch.setattr(requests, "get", lambda url, **k: FakeResponse(
        200, json_data={"stealers": []}, text=""))
    clean = osint.fetch_hudsonrock("clean@example.com", "email")
    assert clean["status"] == "clean" and clean["count"] == 0
    # username endpoint selection
    monkeypatch.setattr(osint, "_hudson_cache", {})
    captured = {}

    def fake_user_get(url, **kwargs):
        captured.update(url=url, params=kwargs.get("params"))
        return FakeResponse(200, json_data={"stealers": []})

    monkeypatch.setattr(requests, "get", fake_user_get)
    osint.fetch_hudsonrock("SomeUser", "username")
    assert captured["url"] == osint.HUDSON_USER
    assert captured["params"] == {"username": "SomeUser"}


def test_osint_looks_missing_markers():
    assert osint._looks_missing("<html><h1>User not found</h1></html>") is True
    assert osint._looks_missing("<html><h1>SomeUser on GitHub</h1></html>") is False
    assert osint._looks_missing(None) is False


# ------------------------------------------------------------------ admin --

def test_admin_auth_and_privacy_masking(client, db):
    assert client.get("/admin").status_code == 302
    assert client.get("/admin").headers["Location"].endswith("/admin/login")
    monkeypatch_scan = app_module.save_scan(
        "secret.person@private-domain.com", "clean", 5, "Low", [], [], [], None,
        scan_type="email")
    row = db.execute("SELECT * FROM scans WHERE id=?", (monkeypatch_scan,)).fetchone()
    assert "secret.person@private-domain.com" not in (row["details"] or "")

    response = client.post("/admin/login", data={"password": "pytest-admin-pass-123"})
    assert response.status_code == 400
    token = get_csrf(client.get("/admin/login").get_data(as_text=True))
    bad = client.post("/admin/login", data={"csrf": token, "password": "wrong"})
    assert bad.status_code == 200 and "Wrong password" in bad.get_data(as_text=True)
    # non-ASCII guesses must not crash the constant-time comparison
    uni = client.post("/admin/login", data={"csrf": token, "password": "كلمة-المرور-العربية"})
    assert uni.status_code == 200 and "Wrong password" in uni.get_data(as_text=True)
    assert client.get("/admin").status_code == 302
    good = client.post("/admin/login", data={"csrf": token,
                                             "password": "pytest-admin-pass-123"})
    assert good.status_code == 302 and good.headers["Location"].endswith("/admin")
    html = client.get("/admin").get_data(as_text=True)
    assert "Admin Dashboard" in html or "admin" in html.lower()
    assert "***.com" in html
    assert "private-domain.com" not in html and "secret.person" not in html
    assert row["email_hash"][:8] in html

    admin_token = get_csrf(html)
    out = client.post("/admin/logout", data={"csrf": admin_token})
    assert out.status_code == 302
    assert client.get("/admin").status_code == 302


def test_admin_login_rate_limit(client):
    client.application  # noqa: B018
    import app as module
    module.admin_limiter.hits.clear()
    token = get_csrf(client.get("/admin/login").get_data(as_text=True))
    limit = module.admin_limiter.limit
    for _ in range(limit):
        r = client.post("/admin/login", data={"csrf": token, "password": "nope"})
        assert r.status_code == 200
    blocked = client.post("/admin/login", data={"csrf": token,
                                                "password": "pytest-admin-pass-123"})
    assert blocked.status_code == 200
    assert "Too many failed attempts" in blocked.get_data(as_text=True)
    assert client.get("/admin").status_code == 302


def test_localize_notification_titles():
    assert app_module.localize_notification("Monitoring started for bob", "en") == \
        "Monitoring started for bob"
    ar = app_module.localize_notification("New breach found for bob", "ar")
    assert ar.startswith("اختراق جديد") and ar.endswith("bob")
    ar2 = app_module.localize_notification("New public profile for bob", "ar")
    assert ar2.startswith("ملف عام جديد") and ar2.endswith("bob")
    assert app_module.localize_notification("Something else", "ar") == "Something else"


# -------------------------------------------------------- config hardening --

def test_app_refuses_weak_or_missing_secrets(tmp_path):
    base = os.environ.copy()
    base["SCANNER_DB"] = str(tmp_path / "sub.db")
    base["ENABLE_MONITOR"] = "0"

    def run(env_updates):
        env = dict(base)
        env.update(env_updates)
        return subprocess.run([sys.executable, "-c", "import app"],
                              cwd=ROOT, env=env, capture_output=True, text=True,
                              timeout=60, errors="replace")

    weak = run({"SECRET_KEY": "", "ADMIN_PASSWORD": "a-strong-admin-pass"})
    assert weak.returncode != 0 and "SECRET_KEY" in weak.stderr
    short = run({"SECRET_KEY": "x" * 31, "ADMIN_PASSWORD": "a-strong-admin-pass"})
    assert short.returncode != 0 and "SECRET_KEY" in short.stderr
    known = run({"SECRET_KEY": "dev-only-change-me" + "x" * 20,
                 "ADMIN_PASSWORD": "a-strong-admin-pass"})
    assert known.returncode != 0 and "SECRET_KEY" in known.stderr
    weak_admin = run({"SECRET_KEY": "s" * 40, "ADMIN_PASSWORD": "admin12345"})
    assert weak_admin.returncode != 0 and "ADMIN_PASSWORD" in weak_admin.stderr
    short_admin = run({"SECRET_KEY": "s" * 40, "ADMIN_PASSWORD": "short"})
    assert short_admin.returncode != 0 and "ADMIN_PASSWORD" in short_admin.stderr
    # strong values start cleanly (uses the temp DB only)
    healthy = run({"SECRET_KEY": "s" * 40, "ADMIN_PASSWORD": "a-strong-admin-pass"})
    assert healthy.returncode == 0, healthy.stderr
    assert (tmp_path / "sub.db").exists()


def test_account_delete_requires_password_and_cascades(client, db):
    assert register(client, "del_user").status_code == 302
    uid = db.execute("SELECT id FROM users WHERE username='del_user'").fetchone()[0]
    db.execute("INSERT INTO watchlist (user_id, identifier, kind, created_at)"
               " VALUES (?,?,?,?)", (uid, "someone", "username", app_module.utcnow()))
    db.execute("INSERT INTO notifications (user_id, title, message, created_at)"
               " VALUES (?,?,?,?)", (uid, "t", "m", app_module.utcnow()))
    db.execute("INSERT INTO api_keys (user_id, name, key_hash, prefix, created_at)"
               " VALUES (?,?,?,?,?)", (uid, "k", "h" * 64, "ds_x", app_module.utcnow()))
    token = token_for(client, "/account")
    bad = client.post("/account/delete", data={"csrf": token, "password": "wrong"})
    assert bad.status_code == 302 and bad.headers["Location"].endswith("/account")
    assert db.execute("SELECT COUNT(*) FROM users WHERE id=?", (uid,)).fetchone()[0] == 1
    assert client.post("/account/delete", data={"password": "Str0ngpass123"}).status_code == 400
    ok = client.post("/account/delete", data={"csrf": token, "password": "Str0ngpass123"})
    assert ok.status_code == 302 and ok.headers["Location"].endswith("/")
    assert db.execute("SELECT COUNT(*) FROM users WHERE id=?", (uid,)).fetchone()[0] == 0
    for table in ("watchlist", "notifications", "api_keys", "user_sessions",
                  "one_time_secrets", "password_resets"):
        assert db.execute(f"SELECT COUNT(*) FROM {table} WHERE user_id=?",
                          (uid,)).fetchone()[0] == 0
    assert client.get("/account").status_code == 302




def test_purge_expired_retention_and_one_time_cleanup(db):
    uid = 5
    old = app_module._utc_after(-40 * 86400)
    stale = app_module._utc_after(-(max(app_module.SESSION_DAYS * 2, 30) + 5) * 86400)
    fresh = app_module.utcnow()
    db.execute("INSERT INTO users (id, username, password_hash, created_at)"
               " VALUES (?,?,?,?)", (uid, "purge_user", "x", fresh))
    db.execute("INSERT INTO scans (email_hash, email_domain, status, risk_score,"
               " risk_level, breach_count, breach_names, created_at, user_id)"
               " VALUES (?,?,?,?,?,?,?,?,?)", ("h1", "old.example.com", "clean", 0,
                                              "Low", 0, "", old, uid))
    db.execute("INSERT INTO scans (email_hash, email_domain, status, risk_score,"
               " risk_level, breach_count, breach_names, created_at, user_id)"
               " VALUES (?,?,?,?,?,?,?,?,?)", ("h2", "new.example.com", "clean", 0,
                                              "Low", 0, "", fresh, uid))
    db.execute("INSERT INTO one_time_secrets (user_id, kind, value, expires_at, used)"
               " VALUES (?,?,?,?,0)", (uid, "api_key", "ds_x", app_module._utc_after(-1)))
    db.execute("INSERT INTO one_time_secrets (user_id, kind, value, expires_at, used)"
               " VALUES (?,?,?,?,1)", (uid, "api_key", "ds_y", app_module._utc_after(600)))
    db.execute("INSERT INTO one_time_secrets (user_id, kind, value, expires_at, used)"
               " VALUES (?,?,?,?,0)", (uid, "api_key", "ds_live", app_module._utc_after(600)))
    db.execute("INSERT INTO password_resets (user_id, token_hash, expires_at, used)"
               " VALUES (?,?,?,0)", (uid, "oldhash", app_module._utc_after(-1)))
    db.execute("INSERT INTO user_sessions (user_id, token_hash, created_at, last_seen, revoked)"
               " VALUES (?,?,?,?,1)", (uid, "revokedhash", fresh, fresh))
    db.execute("INSERT INTO user_sessions (user_id, token_hash, created_at, last_seen, revoked)"
               " VALUES (?,?,?,?,0)", (uid, "livehash", fresh, fresh))
    db.execute("INSERT INTO user_sessions (user_id, token_hash, created_at, last_seen, revoked)"
               " VALUES (?,?,?,?,0)", (uid, "stalehash", fresh, stale))
    # sqlite autocommit fixture: rows are already visible to routes
    app_module.purge_expired()
    scans = db.execute("SELECT email_domain FROM scans").fetchall()
    assert [r[0] for r in scans] == ["new.example.com"]
    oneshots = [r["value"] for r in db.execute("SELECT value FROM one_time_secrets").fetchall()]
    assert oneshots == ["ds_live"]
    assert db.execute("SELECT COUNT(*) FROM password_resets").fetchone()[0] == 0
    hashes = [r["token_hash"] for r in db.execute("SELECT token_hash FROM user_sessions").fetchall()]
    assert hashes == ["livehash"]
    # newer-than-retention scan survives; a scan at 29 days survives too
    db.execute("INSERT INTO scans (email_hash, email_domain, status, risk_score,"
               " risk_level, breach_count, breach_names, created_at, user_id)"
               " VALUES (?,?,?,?,?,?,?,?,?)", ("h3", "recent.example.com", "clean", 0,
                                              "Low", 0, "", app_module._utc_after(-20 * 86400), uid))
    app_module.purge_expired()
    assert db.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 2


def test_breach_details_render_expandable_and_survive_save(client, monkeypatch, db):
    breach = {
        "Name": "MegaBreach", "Domain": "mega.example", "BreachDate": "2024-01-02",
        "DataClasses": ["Email addresses", "Passwords"],
        "Description": "A huge leak <script>alert('x')</script> in 2024 &amp; more",
        "Industry": "Retail", "Records": 123456, "PasswordRisk": "EasyToCrack",
        "Verified": True,
        "References": ["https://example.test/report", "javascript:alert(1)",
                       "http://example.test/second"],
    }
    monkeypatch.setattr(app_module, "fetch_breaches",
                        lambda ident: ("found", [breach], "XposedOrNot", None))
    monkeypatch.setattr(app_module, "check_gravatar", lambda email: False)
    monkeypatch.setattr(app_module, "check_domain", lambda domain: None)
    response = _scan(client, "detail@example.com")
    html = response.get_data(as_text=True)
    for text in ("MegaBreach", "Leaked data details", "breach-details",
                 "breach-facts", "Email addresses", "Passwords", "Retail",
                 "123456", "EasyToCrack", "What happened",
                 "A huge leak alert(&#39;x&#39;) in 2024 &amp; more",
                 "https://example.test/report", "http://example.test/second",
                 "Verified breach"):
        assert text in html
    assert "javascript:alert(1)" not in html
    assert "<script>alert" not in html

    row = db.execute("SELECT details FROM scans ORDER BY id DESC LIMIT 1").fetchone()
    saved = json.loads(row["details"])["breaches"][0]
    assert saved["Description"] == "A huge leak alert('x') in 2024 & more"
    assert saved["Industry"] == "Retail" and saved["Records"] == 123456
    assert saved["PasswordRisk"] == "EasyToCrack" and saved["Verified"] is True
    assert saved["References"] == ["https://example.test/report", "http://example.test/second"]


def test_saved_scan_without_extra_breach_fields_still_renders(client, monkeypatch):
    legacy = {"Name": "OldBreach", "Domain": "old.example", "BreachDate": "2012-01-01",
              "DataClasses": ["Email addresses"]}
    monkeypatch.setattr(app_module, "fetch_breaches",
                        lambda ident: ("found", [legacy], "XposedOrNot", None))
    monkeypatch.setattr(app_module, "check_gravatar", lambda email: False)
    monkeypatch.setattr(app_module, "check_domain", lambda domain: None)
    html = _scan(client, "legacy@example.com").get_data(as_text=True)
    assert "OldBreach" in html and "Leaked data details" in html
    assert "Email addresses" in html and "What happened" not in html
    # no detail fields at all -> graceful fallback message
    monkeypatch.setattr(app_module, "fetch_breaches",
                        lambda ident: ("found", [{"Name": "Bare"}], "XposedOrNot", None))
    bare = _scan(client, "bare@example.com").get_data(as_text=True)
    assert "Bare" in bare
    assert "Additional breach details are unavailable." in bare


def test_hibp_breach_details_are_normalised_and_sanitised(monkeypatch):
    monkeypatch.setattr(app_module, "_hibp_throttle", lambda: None)
    payload = [
        {"Name": "Mega", "Domain": "mega.test", "BreachDate": "2024-01-02",
         "DataClasses": ["Email addresses", "Passwords"],
         "Description": "<p>Hello &amp; <b>world</b></p><script>x</script>",
         "PwnCount": 1200, "IsVerified": True},
        {"Name": "Slim", "IsVerified": "yes", "PwnCount": -5},
        "not a dict",
    ]
    monkeypatch.setattr(requests, "get",
                        lambda url, **kwargs: FakeResponse(200, json_data=payload))
    status, breaches = app_module._fetch_hibp("a@example.com")
    assert status == "found"
    assert [b["Name"] for b in breaches] == ["Mega", "Slim"]
    mega, slim = breaches
    assert mega["Description"] == "Hello & world x"
    assert mega["Records"] == 1200 and mega["Verified"] is True
    assert "Records" not in slim and "Verified" not in slim and "Description" not in slim
    # rendered HTML never contains raw markup from the description
    slimmed = app_module._slim_breach({"Name": "X", "Description": "<img src=x onerror=1> hi"})
    assert slimmed["Description"] == "hi"


def test_breach_details_arabic_labels(client, monkeypatch):
    breach = {"Name": "MegaBreach", "Domain": "mega.example", "BreachDate": "2024-01-02",
              "DataClasses": ["Passwords"], "Description": "Leak text",
              "Industry": "Retail", "Records": 10, "PasswordRisk": "PlainText",
              "Verified": True, "References": ["https://example.test/report"]}
    monkeypatch.setattr(app_module, "fetch_breaches",
                        lambda ident: ("found", [breach], "XposedOrNot", None))
    monkeypatch.setattr(app_module, "check_gravatar", lambda email: False)
    monkeypatch.setattr(app_module, "check_domain", lambda domain: None)
    client.get("/")
    token = token_for(client)
    client.post("/language/ar", data={"csrf": token, "next": "/"})
    html = _scan(client, "arabic@example.com").get_data(as_text=True)
    assert 'dir="rtl"' in html
    for text in ("تفاصيل البيانات المسرّبة", "عدد السجلات المتأثرة", "نص صريح",
                 "المصادر", "اختراق موثّق"):
        assert text in html
