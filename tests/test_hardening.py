"""CSP without inline scripts, breached-password check, per-IP account lockout."""
import re

from flask import render_template_string

import app as app_module
from conftest import (fake_email_result, fake_username_result, get_csrf, login,
                      register, token_for)

INLINE_SCRIPT = re.compile(r"<script(?![^>]*\bsrc=)(?![^>]*type=\"application/json\")[^>]*>",
                           re.I)


def _scan(client, monkeypatch, identifier, fake, fn):
    monkeypatch.setattr(app_module, fn, lambda *a, **k: fake)
    token = token_for(client, "/")
    response = client.post("/scan", data={"csrf": token, "identifier": identifier},
                           follow_redirects=True)
    assert response.status_code == 200
    return response


def test_csp_forbids_inline_scripts(client):
    csp = client.get("/").headers["Content-Security-Policy"]
    script_src = re.search(r"script-src ([^;]*)", csp).group(1)
    assert "'unsafe-inline'" not in script_src
    assert "'self'" in script_src


def test_result_pages_have_no_executable_inline_script(client, monkeypatch):
    for ident, fake, fn in (
            ("a@b.co", fake_email_result(), "perform_email_scan"),
            ("someuser", fake_username_result(), "perform_username_scan")):
        html = _scan(client, monkeypatch, ident, fake, fn).get_data(as_text=True)
        assert not INLINE_SCRIPT.search(html), ident
        assert 'id="scan-data"' in html
        assert "charts.js" in html
    assert "identity-graph.js" in html          # username scans load the graph


def test_scan_data_block_is_escaped():
    """tojson must neutralise a hostile value so it cannot close the JSON block."""
    with app_module.app.test_request_context("/"):
        out = render_template_string(
            '{{ {"i": v} | tojson }}', v="</script><script>alert(1)</script>")
    assert "<" not in out and ">" not in out


def test_password_breached_uses_k_anonymity(monkeypatch):
    seen = []
    suffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8"      # SHA-1("password") minus prefix

    def fake_lookup(prefix):
        seen.append(prefix)
        return f"0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n{suffix}:9545824\r\n"

    monkeypatch.setattr(app_module, "_pw_range_lookup", fake_lookup)
    func = app_module._REAL_PASSWORD_BREACHED
    assert func("password") is True
    assert seen == ["5BAA6"]                              # only 5 chars leave the server
    assert func("some-unique-passphrase-7731") is False


def test_password_breached_fails_open(monkeypatch):
    monkeypatch.setattr(app_module, "_pw_range_lookup", lambda prefix: None)
    assert app_module._REAL_PASSWORD_BREACHED("password") is False


def test_register_and_change_password_reject_breached(client, monkeypatch):
    monkeypatch.setattr(app_module, "_password_breached", lambda pw: pw == "Leaked12345")
    response = register(client, "breach_user", "Leaked12345")
    assert response.status_code == 200
    assert "known data breaches" in response.get_data(as_text=True)
    assert register(client, "breach_user", "Fresh-pass-8841").status_code == 302

    token = token_for(client, "/account")
    client.post("/account/password", data={
        "csrf": token, "current_password": "Fresh-pass-8841",
        "new_password": "Leaked12345", "confirm_password": "Leaked12345"})
    page = client.get("/account").get_data(as_text=True)
    assert "known data breaches" in page
    assert login(client, "breach_user", "Fresh-pass-8841").status_code in (200, 302)


def test_lockout_is_per_account_and_ip(client, db):
    assert register(client, "victim", "Str0ngpass123").status_code == 302
    client.post("/logout", data={"csrf": token_for(client, "/account")})
    uid = db.execute("SELECT id FROM users WHERE username='victim'").fetchone()[0]

    attacker = app_module.app.test_client()
    attacker.environ_base["REMOTE_ADDR"] = "203.0.113.9"
    for _ in range(app_module.MAX_FAILED_LOGINS):
        login(attacker, "victim", "wrong-password")
    refused = login(attacker, "victim", "Str0ngpass123")
    assert "Too many failed attempts for this account" in refused.get_data(as_text=True)

    owner = app_module.app.test_client()
    owner.environ_base["REMOTE_ADDR"] = "198.51.100.7"
    assert login(owner, "victim", "Str0ngpass123").status_code == 302   # not locked out
    rows = db.execute("SELECT ip FROM login_attempts WHERE user_id=?", (uid,)).fetchall()
    assert [r[0] for r in rows] == ["203.0.113.9"]
