"""Results guidance: password generator for leaked/weak passwords, zero-risk fun."""
import app as app_module
import i18n
from conftest import fake_email_result, token_for

PASSWORD_BREACH = [{
    "Name": "Adobe", "Domain": "adobe.com", "BreachDate": "2013-10-04",
    "DataClasses": ["Email addresses", "Passwords"],
}]
EMAIL_BREACH = [{
    "Name": "Forum", "Domain": "forum.example", "BreachDate": "2020-01-01",
    "DataClasses": ["Email addresses"],
}]
USERNAME_PROFILE = {
    "site": "GitHub", "category": "Code hosting", "url": "https://github.com/x",
    "avatar": "", "avatar_group": 0,
}


def advice(status="found", breaches=None, analytics=None, threat=None):
    return app_module._password_advice(status, breaches or [], analytics, threat)


def render(status="found", breaches=None, score=60, level="Moderate", analytics=None,
           threat=None, scan_type="email", profiles=None, identifier="a***@example.com",
           sites_checked=0, source="XposedOrNot"):
    with app_module.app.test_request_context("/"):
        return app_module.results_page(
            identifier, status, breaches or [], score, level, [], [], 1,
            profiles=profiles or [], source=source, scan_type=scan_type,
            sites_checked=sites_checked, analytics=analytics, threat=threat)


def scan_with(client, monkeypatch, result, identifier="a@example.com"):
    monkeypatch.setattr(app_module, "perform_email_scan", lambda *a, **k: result)
    return client.post("/scan", data={
        "csrf": token_for(client, "/"), "identifier": identifier,
    })


def test_password_advice_only_for_leaked_or_weak_passwords():
    assert advice(breaches=PASSWORD_BREACH) is True
    assert advice(breaches=EMAIL_BREACH) is False
    for label in ("EasyToCrack", "MediumToCrack", "PlainText"):
        weak = {"password_strength": {label: 2}}
        assert advice(breaches=EMAIL_BREACH, analytics=weak) is True
    strong = {"password_strength": {"HardToCrack": 3, "StrongHash": 4}}
    assert advice(breaches=EMAIL_BREACH, analytics=strong) is False
    assert advice(breaches=EMAIL_BREACH, threat={"infostealer": {"count": 2}}) is True
    for status in ("clean", "osint", "error"):
        assert advice(status=status, breaches=PASSWORD_BREACH) is False
    assert advice(breaches=[{"DataClasses": "Passwords"}]) is False
    assert advice(analytics="malformed", threat="malformed") is False


def test_password_generator_card_is_rendered_only_when_needed():
    leaked = render(breaches=PASSWORD_BREACH)
    assert 'id="password-generator"' in leaked
    for marker in ('id="password-gen-length"', 'id="password-gen-output"',
                   'id="password-gen-copy"', '<option value="12">',
                   '<option value="16" selected>', '<option value="20">',
                   '<option value="24">', "password-generator.js",
                   "Generated locally with the browser&#39;s secure random generator"):
        assert marker in leaked, marker

    weak = render(breaches=EMAIL_BREACH,
                  analytics={"password_strength": {"PlainText": 1}})
    assert 'id="password-generator"' in weak

    email_only = render(breaches=EMAIL_BREACH)
    assert 'id="password-generator"' not in email_only
    assert 'id="password-gen-output"' not in email_only

    clean = render(status="clean", breaches=[], score=0, level="Low")
    assert 'id="password-generator"' not in clean

    username = render(status="osint", identifier="someuser", breaches=[], score=12,
                      level="Low", analytics={"password_strength": {"EasyToCrack": 1}},
                      scan_type="username", profiles=[USERNAME_PROFILE],
                      sites_checked=13, source="OSINT (public profiles)")
    assert 'id="password-generator"' not in username


def test_zero_risk_celebration_is_shown_only_for_zero_results():
    clean = render(status="clean", breaches=[], score=0, level="Low")
    assert 'class="celebration"' in clean
    assert "Zero risk found!" in clean and "🎉" in clean
    assert "celebration-confetti" in clean

    nonzero = render(status="clean", breaches=[], score=10, level="Low")
    assert 'class="celebration"' not in nonzero

    incomplete = render(status="error", breaches=[], score=0,
                        level="Incomplete Assessment")
    assert 'class="celebration"' not in incomplete


def test_new_and_saved_scans_keep_password_generator(client, monkeypatch, db):
    result = fake_email_result()
    result.update(breaches=EMAIL_BREACH,
                  analytics={"password_strength": {"EasyToCrack": 1}},
                  threat=None)
    initial = scan_with(client, monkeypatch, result).get_data(as_text=True)
    assert 'id="password-generator"' in initial
    scan_id = db.execute("SELECT id FROM scans ORDER BY id DESC LIMIT 1").fetchone()[0]
    reopened = client.get(f"/scan/{scan_id}").get_data(as_text=True)
    assert 'id="password-generator"' in reopened
    assert "password-generator.js" in reopened


def test_saved_zero_risk_result_celebrates_in_arabic(client, monkeypatch, db):
    result = fake_email_result(status="clean", breaches=[])
    result.update(score=0, level="Low", analytics=None, threat=None, domain=None)
    initial = scan_with(client, monkeypatch, result).get_data(as_text=True)
    assert 'class="celebration"' in initial
    scan_id = db.execute("SELECT id FROM scans ORDER BY id DESC LIMIT 1").fetchone()[0]

    with client.session_transaction() as sess:
        sess["lang"] = "ar"
    arabic = client.get(f"/scan/{scan_id}").get_data(as_text=True)
    assert 'dir="rtl"' in arabic
    assert i18n.AR["Zero risk found!"] in arabic
    assert "Zero risk found!" not in arabic
    assert 'class="celebration"' in arabic
    assert 'id="password-generator"' not in arabic
