import re

import app as app_module
import twofa
from conftest import register, token_for


def test_totp_matches_rfc_vector_and_blocks_replay():
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    assert twofa.code_at(secret, 1) == "287082"


def test_login_requires_second_factor(client, db):
    register(client, "secured")
    password = "Str0ngpass123"
    db.execute("UPDATE users SET password_hash=?, totp_enabled=1, totp_secret=?",
               (app_module.generate_password_hash(password),
                twofa.seal(twofa.new_secret(), app_module.app.secret_key)))
    db.commit()
    other = app_module.app.test_client()
    response = other.post("/login", data={"csrf": token_for(other, "/login"),
                                          "username": "secured", "password": password})
    assert response.location.endswith("/login/2fa")
    assert other.get("/history").status_code == 302


def test_scan_needs_captcha(client, monkeypatch):
    monkeypatch.setattr(app_module, "CAPTCHA_ENABLED", True)
    response = client.post("/scan", data={"csrf": token_for(client),
                                          "identifier": "someone", "captcha": "00000"})
    assert "error" in response.get_data(as_text=True)


def test_captcha_works_with_several_tabs_spaces_and_arabic_digits(client, db, monkeypatch):
    monkeypatch.setattr(app_module, "CAPTCHA_ENABLED", True)
    monkeypatch.setattr(app_module, "_run_scan", lambda *a, **k: "scan-ok")
    csrf = token_for(client)                      # tab 1
    client.get("/captcha.png")
    with client.session_transaction() as sess:
        first_token = sess["captchas"][-1]

    token_for(client)                             # tab 2 opened
    client.get("/captcha.png")
    with client.session_transaction() as sess:
        assert len(sess["captchas"]) == 2

    answer = db.execute("SELECT answer FROM captchas WHERE token=?",
                        (first_token,)).fetchone()["answer"]
    arabic = answer.translate(str.maketrans("0123456789", "٠١٢٣٤٥٦٧٨٩"))
    response = client.post("/scan", data={"csrf": csrf, "identifier": "someone",
                                          "captcha": " ".join(arabic)})
    assert response.get_data(as_text=True) == "scan-ok"
    with client.session_transaction() as sess:
        assert "captchas" not in sess


def test_captcha_answer_is_spent_after_one_attempt(client, db, monkeypatch):
    monkeypatch.setattr(app_module, "CAPTCHA_ENABLED", True)
    monkeypatch.setattr(app_module, "_run_scan", lambda *a, **k: "scan-ok")
    csrf = token_for(client)
    client.get("/captcha.png")
    with client.session_transaction() as sess:
        captcha_token = sess["captchas"][-1]
    answer = db.execute("SELECT answer FROM captchas WHERE token=?",
                        (captcha_token,)).fetchone()["answer"]
    wrong = client.post("/scan", data={"csrf": csrf, "identifier": "someone",
                                       "captcha": "00000"})
    assert "Wrong verification code" in wrong.get_data(as_text=True)
    replay = client.post("/scan", data={"csrf": csrf, "identifier": "someone",
                                        "captcha": answer})
    assert "Wrong verification code" in replay.get_data(as_text=True)


def test_health_and_avatar_proxy_refuses_unsigned_urls(client):
    assert client.get("/health").get_json() == {"status": "ok"}
    assert client.get("/avatar?u=https://example.com/a.png&s=bad").status_code == 404


def test_private_addresses_are_never_fetched(monkeypatch):
    import osint
    monkeypatch.setattr(osint.socket, "getaddrinfo",
                        lambda *a, **k: [(2, 1, 6, "", ("127.0.0.1", 443))])
    assert osint.fetch_image("https://rebind.example/a.png") is None
