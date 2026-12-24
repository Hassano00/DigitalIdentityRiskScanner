import re

import app as app_module
from conftest import register, token_for


def mail_on(monkeypatch):
    sent = []
    monkeypatch.setattr(app_module, "EMAIL_VERIFICATION", True)
    monkeypatch.setattr(app_module, "_send_alert_email",
                        lambda to, subject, body: sent.append(body) or True)
    return sent


def enter(client, path, code):
    return client.post(path, data={"csrf": token_for(client, path), "code": code})


def test_signup_needs_the_emailed_code(client, monkeypatch, db):
    sent = mail_on(monkeypatch)
    register(client, "newuser", email="new@example.com")
    assert db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
    code = re.search(r"\d{6}", sent[-1]).group()
    assert enter(client, "/register/verify", code).status_code == 302
    assert db.execute("SELECT email_verified FROM users").fetchone()[0] == 1


def test_email_scan_is_held_until_verified(client, monkeypatch):
    sent = mail_on(monkeypatch)
    response = client.post("/scan", data={"csrf": token_for(client),
                                          "identifier": "a@example.com"})
    assert response.location.endswith("/verify-code")
    assert len(sent) == 1
    assert enter(client, "/verify-code", "abc").status_code == 200


def test_unverified_watch_item_is_explained(client, monkeypatch, db):
    register(client, "watcher")
    mail_on(monkeypatch)
    response = client.post("/watchlist/add", data={
        "csrf": token_for(client, "/account"), "identifier": "x@example.com"})
    assert "error-message" in response.get_data(as_text=True)
    assert db.execute("SELECT COUNT(*) FROM watchlist").fetchone()[0] == 0


def test_admin_button_and_disable_user(client, db):
    register(client, "target")
    assert 'href="/admin"' not in client.get("/").get_data(as_text=True)
    admin = app_module.app.test_client()
    admin.post("/admin/login", data={"csrf": token_for(admin, "/admin/login"),
                                     "password": "pytest-admin-pass-123"})
    assert 'href="/admin"' in admin.get("/").get_data(as_text=True)
    uid = db.execute("SELECT id FROM users").fetchone()[0]
    admin.post(f"/admin/users/{uid}/disable",
               data={"csrf": token_for(admin, "/admin")})
    assert client.get("/history").status_code == 302


def test_resend_replaces_the_code_and_has_a_cooldown(client, monkeypatch):
    sent = mail_on(monkeypatch)
    register(client, "again", email="again@example.com")

    def resend():
        return client.post("/resend-code", data={
            "csrf": token_for(client, "/register/verify"), "kind": "signup"})

    resend()
    assert len(sent) == 2
    resend()
    assert len(sent) == 2
    code = re.search(r"\d{6}", sent[-1]).group()
    assert enter(client, "/register/verify", code).status_code == 302


def test_long_report_is_trimmed_and_public_domain_hidden(client):
    breaches = [{"Name": f"Site{i}", "DataClasses": ["Passwords"]} for i in range(15)]
    with app_module.app.test_request_context():
        page = app_module.results_page(
            "a***@gmail.com", "found", breaches, 100, "High", [], [], 1,
            domain_result={"domain": "gmail.com", "recommendations": ["x"]})
    assert "more-list" in page and "(+5)" in page
    assert "domain-grid" not in page
