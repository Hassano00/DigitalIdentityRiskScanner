"""Signed-in scans: one confirmed code trusts this browser for scans and login."""
import re
import time

import pytest

import app as app_module
import i18n
import twofa
from conftest import (fake_email_result, fake_username_result, login, register,
                      token_for)

ACCOUNT_HINT = "Enter the 6-digit code sent to your account email to confirm this scan."
NO_EMAIL_ERROR = ("Add and verify an email on your account before scanning "
                  "another email or username.")


@pytest.fixture()
def smtp_on(monkeypatch):
    """Configure SMTP and stub mail + scan engines, capturing what they receive."""
    state = {"sent": [], "email": [], "username": [], "calls": []}
    monkeypatch.setattr(app_module, "SMTP_HOST", "smtp.test")

    def send(to, subject, body):
        state["sent"].append({"to": to, "subject": subject, "body": body})
        return True

    def email_scan(ident, *args, **kwargs):
        state["email"].append(ident)
        state["calls"].append(("email", ident, args, kwargs))
        return fake_email_result()

    def username_scan(ident, *args, **kwargs):
        state["username"].append(ident)
        state["calls"].append(("username", ident, args, kwargs))
        return fake_username_result()

    monkeypatch.setattr(app_module, "_send_alert_email", send)
    monkeypatch.setattr(app_module, "perform_email_scan", email_scan)
    monkeypatch.setattr(app_module, "perform_username_scan", username_scan)
    return state


def signed_in(client, username="alice", email="alice@example.com"):
    assert register(client, username, email=email).status_code == 302
    with app_module.get_db() as db:
        db.execute("UPDATE users SET email_verified=1 WHERE username=?", (username,))


def code_from(mail):
    return re.search(r"\d{6}", mail["body"]).group()


def scan(client, identifier, **extra):
    data = {"csrf": token_for(client), "identifier": identifier}
    data.update(extra)
    return client.post("/scan", data=data)


def verify(client, code):
    return client.post("/verify-code", data={
        "csrf": token_for(client, "/verify-code"), "code": code})


def test_other_email_code_goes_to_account_email_and_is_asked_once(
        client, smtp_on, db, monkeypatch):
    signed_in(client)
    monkeypatch.setattr(app_module, "EMAIL_VERIFICATION", True)

    held = scan(client, "other@example.com", reuse="same", mfa="none",
                exposure=["public_email"], threat_check="1")
    assert held.status_code == 302 and held.location.endswith("/verify-code")
    assert [m["to"] for m in smtp_on["sent"]] == ["alice@example.com"]
    assert smtp_on["email"] == []
    assert db.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0
    assert ACCOUNT_HINT in client.get("/verify-code").get_data(as_text=True)

    real = code_from(smtp_on["sent"][0])
    wrong = f"{(int(real) + 1) % 1000000:06d}"
    rejected = verify(client, wrong)
    assert rejected.status_code == 200
    assert "Wrong or expired code." in rejected.get_data(as_text=True)
    assert smtp_on["email"] == []

    done = verify(client, real)
    assert done.status_code == 200
    assert smtp_on["email"] == ["other@example.com"]
    assert db.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 1
    # The scan runs with the choices that were posted before the code step.
    _, ident, args, _ = smtp_on["calls"][-1]
    assert ident == "other@example.com"
    assert args == ("same", "none", ["public_email"], True)

    # Confirmed once for this browser: no second code to any address, even for
    # a different identifier.
    again = scan(client, "other@example.com")
    assert again.status_code == 200
    assert smtp_on["email"] == ["other@example.com", "other@example.com"]
    assert len(smtp_on["sent"]) == 1
    third = scan(client, "third@example.com")
    assert third.status_code == 200
    assert smtp_on["email"][-1] == "third@example.com"
    assert len(smtp_on["sent"]) == 1
    # The account's own username and registered email never ask for a code.
    assert scan(client, "alice").status_code == 200
    assert scan(client, "alice@example.com").status_code == 200
    assert len(smtp_on["sent"]) == 1
    assert db.execute("SELECT COUNT(*) FROM trusted_devices WHERE revoked=0").fetchone()[0] == 1


def test_other_username_is_confirmed_once_and_own_identifiers_are_free(
        client, smtp_on, monkeypatch):
    signed_in(client)

    assert scan(client, "alice").status_code == 200
    assert scan(client, "alice@example.com").status_code == 200
    assert smtp_on["sent"] == []
    assert smtp_on["username"] == ["alice"] and smtp_on["email"] == ["alice@example.com"]

    held = scan(client, "bob")
    assert held.status_code == 302 and held.location.endswith("/verify-code")
    assert [m["to"] for m in smtp_on["sent"]] == ["alice@example.com"]
    assert smtp_on["username"] == ["alice"]

    ok = verify(client, code_from(smtp_on["sent"][0]))
    assert ok.status_code == 200
    assert smtp_on["username"] == ["alice", "bob"]

    # Repeating the confirmed username is free, and so is any other target:
    # one code per browser, not one per identifier.
    repeat = scan(client, "bob")
    assert repeat.status_code == 200
    assert smtp_on["username"].count("bob") == 2
    carol = scan(client, "carol")
    assert carol.status_code == 200
    assert smtp_on["username"].count("carol") == 1
    assert len(smtp_on["sent"]) == 1

    # Once SMTP is off the gate is off and scans run as before.
    monkeypatch.setattr(app_module, "SMTP_HOST", "")
    direct = scan(client, "dave")
    assert direct.status_code == 200
    assert smtp_on["username"].count("dave") == 1
    assert len(smtp_on["sent"]) == 1


def test_gate_is_off_without_smtp(client, monkeypatch):
    signed_in(client)
    monkeypatch.setattr(app_module, "SMTP_HOST", "")
    calls = []
    monkeypatch.setattr(app_module, "perform_username_scan",
                        lambda ident, *a, **k: calls.append(ident) or fake_username_result())
    response = scan(client, "bob")
    assert response.status_code == 200 and calls == ["bob"]


def test_account_without_email_is_asked_to_add_one(client, smtp_on, db):
    signed_in(client, "noemail", email="")
    held = scan(client, "bob")
    assert held.status_code == 200
    assert NO_EMAIL_ERROR in held.get_data(as_text=True)
    assert smtp_on["sent"] == [] and smtp_on["username"] == []
    assert db.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0

    # The account's own username still works without an email.
    own = scan(client, "noemail")
    assert own.status_code == 200 and smtp_on["username"] == ["noemail"]


def test_resend_replaces_the_account_code_and_keeps_the_hint(client, smtp_on):
    signed_in(client)
    assert scan(client, "other@example.com").status_code == 302
    old_code = code_from(smtp_on["sent"][0])

    resent = client.post("/resend-code", data={
        "csrf": token_for(client, "/verify-code"), "kind": "code"})
    body = resent.get_data(as_text=True)
    assert resent.status_code == 200
    assert len(smtp_on["sent"]) == 2
    assert smtp_on["sent"][1]["to"] == "alice@example.com"
    assert ACCOUNT_HINT in body

    assert verify(client, old_code).status_code == 200  # old code no longer works
    assert smtp_on["email"] == []
    new_code = code_from(smtp_on["sent"][1])
    assert verify(client, new_code).status_code == 200
    assert smtp_on["email"] == ["other@example.com"]


def test_code_cannot_be_redeemed_by_another_signed_in_account(client, smtp_on, db):
    signed_in(client)
    assert scan(client, "bob").status_code == 302
    real = code_from(smtp_on["sent"][0])
    with client.session_transaction() as sess:
        token = sess["code_token"]

    other = app_module.app.test_client()
    signed_in(other, "carol", "carol@example.com")
    with other.session_transaction() as sess:
        sess["code_token"] = token
    response = other.post("/verify-code", data={
        "csrf": token_for(other, "/"), "code": real})
    assert response.status_code == 302 and response.location.endswith("/")
    assert smtp_on["username"] == []
    assert db.execute("SELECT COUNT(*) FROM trusted_devices").fetchone()[0] == 0
    assert db.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0


def test_account_delete_clears_trusted_browsers(client, smtp_on, db):
    signed_in(client)
    assert scan(client, "bob").status_code == 302
    assert verify(client, code_from(smtp_on["sent"][0])).status_code == 200
    assert db.execute("SELECT COUNT(*) FROM trusted_devices").fetchone()[0] == 1
    assert db.execute("SELECT COUNT(*) FROM trusted_devices WHERE revoked=0").fetchone()[0] == 1

    response = client.post("/account/delete", data={
        "csrf": token_for(client, "/account"), "password": "Str0ngpass123"})
    assert response.status_code == 302
    assert db.execute("SELECT COUNT(*) FROM trusted_devices").fetchone()[0] == 0


def test_account_otp_strings_are_available_in_arabic(client, smtp_on):
    for key in (ACCOUNT_HINT, NO_EMAIL_ERROR):
        assert i18n.AR[key] != key
    signed_in(client)
    with client.session_transaction() as sess:
        sess["lang"] = "ar"
    assert scan(client, "bob").status_code == 302
    page = client.get("/verify-code").get_data(as_text=True)
    assert 'dir="rtl"' in page
    assert i18n.AR[ACCOUNT_HINT] in page
    assert ACCOUNT_HINT not in page


def enable_totp(db, username):
    secret = twofa.new_secret()
    db.execute("UPDATE users SET totp_enabled=1, totp_secret=?, totp_last_step=0,"
               " backup_codes='[]' WHERE username=?",
               (twofa.seal(secret, app_module.app.secret_key), username))
    return secret


def current_totp(secret):
    return twofa.code_at(secret, int(time.time()) // 30)


def logout(client):
    response = client.post("/logout", data={"csrf": token_for(client, "/account")})
    assert response.status_code == 302
    return response


def test_code_confirmed_at_login_trusts_browser_for_scans(
        client, smtp_on, db, monkeypatch):
    signed_in(client)
    secret = enable_totp(db, "alice")
    logout(client)
    # Untrusted browser: password alone stops at the authenticator step.
    step = login(client, "alice")
    assert step.status_code == 302 and step.location.endswith("/login/2fa")
    assert db.execute("SELECT COUNT(*) FROM trusted_devices WHERE revoked=0").fetchone()[0] == 0
    done = client.post("/login/2fa", data={
        "csrf": token_for(client, "/login/2fa"), "code": current_totp(secret)})
    assert done.status_code == 302 and done.location.endswith("/history")
    assert db.execute("SELECT COUNT(*) FROM trusted_devices WHERE revoked=0").fetchone()[0] == 1

    # The browser is now trusted: sensitive scan targets run with no email code.
    monkeypatch.setattr(app_module, "EMAIL_VERIFICATION", True)
    direct = scan(client, "other@example.com")
    assert direct.status_code == 200
    assert smtp_on["sent"] == [] and smtp_on["email"] == ["other@example.com"]

    # Logging out and back in on the same browser skips 2FA entirely.
    logout(client)
    again = login(client, "alice")
    assert again.status_code == 302 and again.location.endswith("/history")
    assert db.execute("SELECT COUNT(*) FROM trusted_devices WHERE revoked=0").fetchone()[0] == 1

    # A different browser still has to confirm the authenticator code.
    fresh = app_module.app.test_client()
    other = login(fresh, "alice")
    assert other.status_code == 302 and other.location.endswith("/login/2fa")


def test_code_confirmed_at_scan_trusts_browser_for_login(client, smtp_on, db):
    signed_in(client)
    enable_totp(db, "alice")
    held = scan(client, "bob")
    assert held.status_code == 302 and held.location.endswith("/verify-code")
    assert verify(client, code_from(smtp_on["sent"][0])).status_code == 200
    assert smtp_on["username"] == ["bob"]
    logout(client)
    # Same browser: the scan code already proved this browser, so no TOTP is asked.
    same = login(client, "alice")
    assert same.status_code == 302 and same.location.endswith("/history")
    # Password change / other-device revocation keep this browser trusted.
    assert client.post("/account/password", data={
        "csrf": token_for(client, "/account"),
        "current_password": "Str0ngpass123",
        "new_password": "NewStr0ngpass456",
        "confirm_password": "NewStr0ngpass456"}).status_code == 302
    page = client.get("/account").get_data(as_text=True)
    assert "This browser is trusted on this account." in page
    assert 'name="code"' not in page
    bypass = client.post("/account/sessions/revoke-others", data={
        "csrf": token_for(client, "/account")})
    assert bypass.status_code == 302
    assert "This browser is trusted on this account." in client.get("/account").get_data(as_text=True)


def test_forget_browser_clears_trust_and_asks_code_again(client, smtp_on, db):
    signed_in(client)
    enable_totp(db, "alice")
    assert scan(client, "bob").status_code == 302
    assert verify(client, code_from(smtp_on["sent"][0])).status_code == 200
    page = client.get("/account").get_data(as_text=True)
    assert "This browser is trusted on this account." in page
    assert "This browser is trusted on this account, so authenticator codes are skipped" in page
    assert "/account/trusted-device/forget" in page
    assert "Forget this browser" in page
    assert 'name="code"' not in page

    forgot = client.post("/account/trusted-device/forget", data={
        "csrf": token_for(client, "/account")})
    assert forgot.status_code == 302 and forgot.location.endswith("/account")
    assert db.execute("SELECT COUNT(*) FROM trusted_devices WHERE revoked=0").fetchone()[0] == 0
    page = client.get("/account").get_data(as_text=True)
    assert "This browser is not trusted yet." in page
    assert 'name="code"' in page                 # re-auth code comes back

    held = scan(client, "carol")
    assert held.status_code == 302 and held.location.endswith("/verify-code")
    assert len(smtp_on["sent"]) == 2
    assert smtp_on["username"] == ["bob"]
    assert verify(client, code_from(smtp_on["sent"][1])).status_code == 200
    assert smtp_on["username"] == ["bob", "carol"]


def test_trust_token_is_scoped_to_one_account(client, smtp_on, db):
    signed_in(client)
    assert scan(client, "bob").status_code == 302
    assert verify(client, code_from(smtp_on["sent"][0])).status_code == 200
    alice_active = ("SELECT COUNT(*) FROM trusted_devices t JOIN users u ON u.id=t.user_id"
                    " WHERE u.username='alice' AND t.revoked=0")
    assert db.execute(alice_active).fetchone()[0] == 1

    logout(client)
    assert register(client, "bob", email="bob@example.com").status_code == 302
    with app_module.get_db() as conn:
        conn.execute("UPDATE users SET email_verified=1 WHERE username='bob'")
    # Alice's trusted-browser cookie is still in this browser jar, but it must
    # never trust Bob's account.
    held = scan(client, "otherbob")
    assert held.status_code == 302 and held.location.endswith("/verify-code")
    assert smtp_on["sent"][-1]["to"] == "bob@example.com"
    assert db.execute(alice_active).fetchone()[0] == 1


def test_password_reset_revokes_all_trusted_browsers(client, smtp_on, db):
    signed_in(client)
    secret = enable_totp(db, "alice")
    assert scan(client, "bob").status_code == 302
    assert verify(client, code_from(smtp_on["sent"][0])).status_code == 200
    logout(client)
    forgot_page = client.get("/forgot")
    response = client.post("/forgot", data={
        "csrf": token_for(client, "/forgot"), "email": "alice@example.com"})
    assert response.status_code == 200
    reset_body = smtp_on["sent"][-1]["body"]
    token = re.search(r"/reset/([A-Za-z0-9_\-]+)", reset_body).group(1)
    page = client.get(f"/reset/{token}")
    new_password = "ResetPass9876"
    done = client.post(f"/reset/{token}", data={
        "csrf": token_for(client, f"/reset/{token}"),
        "password": new_password, "confirm": new_password})
    assert done.status_code == 302 and done.location.endswith("/login")
    assert db.execute("SELECT COUNT(*) FROM trusted_devices WHERE revoked=0").fetchone()[0] == 0

    # After the reset this browser is untrusted again and must confirm TOTP.
    relogin = login(client, "alice", password=new_password)
    assert relogin.status_code == 302 and relogin.location.endswith("/login/2fa")
    confirmed = client.post("/login/2fa", data={
        "csrf": token_for(client, "/login/2fa"), "code": current_totp(secret)})
    assert confirmed.status_code == 302 and confirmed.location.endswith("/history")
    assert db.execute("SELECT COUNT(*) FROM trusted_devices WHERE revoked=0").fetchone()[0] == 1
