"""One-tap accuracy questions: ask after the result, ask only what fits, remember."""
import json

import app as app_module
from conftest import login, register, token_for

PASSWORD_LEAK = [{"Name": "Adobe", "Domain": "adobe.com", "BreachDate": "2013-10-04",
                  "DataClasses": ["Email addresses", "Passwords"]}]
EMAIL_ONLY_LEAK = [{"Name": "Forum", "Domain": "forum.example", "BreachDate": "2020-01-01",
                    "DataClasses": ["Email addresses"]}]


def real_scan_with(monkeypatch, status, breaches):
    """Use the real scoring code; only the network lookups are faked."""
    calls = []

    def fake_fetch(account):
        calls.append(account)
        return status, breaches, "XposedOrNot", None

    monkeypatch.setattr(app_module, "fetch_breaches", fake_fetch)
    monkeypatch.setattr(app_module, "check_gravatar", lambda email: False)
    monkeypatch.setattr(app_module, "check_domain", lambda domain: None)
    return calls


def scan(client, identifier="a@example.com", extra=None):
    data = {"csrf": token_for(client), "identifier": identifier}
    data.update(extra or {})
    return client.post("/scan", data=data)


def answer(client, scan_id, **fields):
    data = {"csrf": token_for(client)}
    data.update(fields)
    return client.post(f"/scan/{scan_id}/answers", data=data)


def saved(db, scan_id):
    row = db.execute("SELECT risk_score, risk_level, details FROM scans WHERE id=?",
                     (scan_id,)).fetchone()
    return row["risk_score"], row["risk_level"], json.loads(row["details"])


def test_home_scan_form_is_one_tap(client):
    html = client.get("/").get_data(as_text=True)
    assert 'name="identifier"' in html
    for gone in ('name="reuse"', 'name="mfa"', 'name="exposure"'):
        assert gone not in html
    assert 'name="threat_check"' in html          # consent option is still there


def test_questions_depend_on_the_result(client, monkeypatch):
    # password leaked -> both questions
    real_scan_with(monkeypatch, "found", PASSWORD_LEAK)
    html = scan(client).get_data(as_text=True)
    assert 'id="accuracy"' in html
    assert 'name="reuse"' in html and 'name="mfa"' in html

    # breach without passwords -> only the two-factor question
    real_scan_with(monkeypatch, "found", EMAIL_ONLY_LEAK)
    html = scan(client, "b@example.com").get_data(as_text=True)
    assert 'id="accuracy"' in html
    assert 'name="reuse"' not in html and 'name="mfa"' in html

    # clean scan -> no questions at all
    real_scan_with(monkeypatch, "clean", [])
    html = scan(client, "c@example.com").get_data(as_text=True)
    assert 'id="accuracy"' not in html


def test_answers_rescore_the_saved_scan_without_a_new_lookup(client, monkeypatch, db):
    calls = real_scan_with(monkeypatch, "found", PASSWORD_LEAK)
    scan(client)
    scan_id = db.execute("SELECT id FROM scans").fetchone()[0]
    score, _, details = saved(db, scan_id)
    assert score == 60                       # 40 passwords + 10 email + 10 breach
    assert details["reuse"] is None and details["mfa"] is None

    response = answer(client, scan_id, reuse="yes", mfa="no")
    assert response.status_code == 302 and response.headers["Location"].endswith("#accuracy")
    score, level, details = saved(db, scan_id)
    assert score == 60 + 8 + 15 and level == "High"
    assert details["reuse"] == "some" and details["mfa"] == "none"
    assert details["answered"] == ["reuse", "mfa"]
    assert any("Two-factor login is not enabled" in f for f in details["risk_factors"])

    answer(client, scan_id, reuse="no")      # answers can be changed
    score, _, details = saved(db, scan_id)
    assert score == 60 + 15 and details["reuse"] == "unique"
    assert not any("own password" in f for f in details["risk_factors"])  # 0 points: no line

    assert len(calls) == 1                   # never looked the breach database up again
    assert client.get(f"/scan/{scan_id}").status_code == 200


def test_not_sure_stays_unassessed_not_safe(client, monkeypatch, db):
    real_scan_with(monkeypatch, "found", PASSWORD_LEAK)
    scan(client)
    scan_id = db.execute("SELECT id FROM scans").fetchone()[0]
    answer(client, scan_id, reuse="unsure", mfa="yes")
    _, _, details = saved(db, scan_id)
    axes = {a["label"]: a for a in details["radar"]}
    assert axes["Password hygiene"]["assessed"] is False
    assert axes["MFA gap"]["assessed"] is True and axes["MFA gap"]["value"] == 0
    assert details["answered"] == ["reuse", "mfa"]
    html = client.get(f"/scan/{scan_id}").get_data(as_text=True)
    assert "Not assessed yet" in html and "Password hygiene" in html


def test_answers_need_csrf_and_the_right_browser(client, monkeypatch, db):
    real_scan_with(monkeypatch, "found", PASSWORD_LEAK)
    scan(client)
    scan_id = db.execute("SELECT id FROM scans").fetchone()[0]
    assert client.post(f"/scan/{scan_id}/answers", data={"mfa": "no"}).status_code == 400
    with app_module.app.test_client() as other:
        assert answer(other, scan_id, mfa="no").status_code == 404
    assert saved(db, scan_id)[0] == 60       # untouched
    junk = answer(client, scan_id, mfa="maybe", reuse="<script>")
    assert junk.status_code == 302 and saved(db, scan_id)[0] == 60


def test_signed_in_answers_are_remembered_for_later_scans(client, monkeypatch, db):
    register(client, "answers_user")
    real_scan_with(monkeypatch, "found", PASSWORD_LEAK)
    scan(client)
    first_id = db.execute("SELECT id FROM scans").fetchone()[0]
    answer(client, first_id, reuse="yes", mfa="no")
    row = db.execute("SELECT pref_reuse, pref_mfa FROM users").fetchone()
    assert (row["pref_reuse"], row["pref_mfa"]) == ("some", "none")

    scan(client, "other@example.com")        # nothing answered this time
    second_id = db.execute("SELECT MAX(id) FROM scans").fetchone()[0]
    score, _, details = saved(db, second_id)
    assert score == 83 and details["reuse"] == "some" and details["mfa"] == "none"
    html = client.get(f"/scan/{second_id}").get_data(as_text=True)
    assert "apply to all your future scans" in html

    answer(client, second_id, reuse="unsure")  # "not sure" forgets that answer
    assert db.execute("SELECT pref_reuse FROM users").fetchone()[0] is None


def test_guest_answers_are_not_saved_anywhere_else(client, monkeypatch, db):
    register(client, "someone_else")
    client.post("/logout", data={"csrf": token_for(client)})
    real_scan_with(monkeypatch, "found", PASSWORD_LEAK)
    scan(client)
    scan_id = db.execute("SELECT id FROM scans").fetchone()[0]
    answer(client, scan_id, reuse="yes")
    row = db.execute("SELECT pref_reuse FROM users").fetchone()
    assert row["pref_reuse"] is None
    assert "Log in" in client.get(f"/scan/{scan_id}").get_data(as_text=True)


def test_account_security_profile_form(client, db):
    register(client, "profile_user")
    page = client.get("/account").get_data(as_text=True)
    assert 'name="reuse"' in page and 'name="mfa"' in page
    token = token_for(client, "/account")
    client.post("/account/security-profile",
                data={"csrf": token, "reuse": "no", "mfa": "yes"})
    row = db.execute("SELECT pref_reuse, pref_mfa FROM users").fetchone()
    assert (row["pref_reuse"], row["pref_mfa"]) == ("unique", "app")
    assert app_module._with_prefs(1, None, None) == ("unique", "app")
    assert app_module._with_prefs(1, "same", None) == ("same", "app")   # explicit wins
    assert app_module._with_prefs(None, None, None) == (None, None)
    client.post("/account/security-profile",
                data={"csrf": token, "reuse": "unsure", "mfa": "unsure"})
    assert app_module._user_prefs(1) == (None, None)


def test_zero_point_answers_are_remembered_and_radar_marks_gaps():
    factors = app_module.compute_risk("clean", [], "unique", "app", [], False)[2]
    assert factors == []                     # good answers add no score line
    axes = {a["label"]: a for a in app_module.build_radar(
        "clean", [], "unique", "app", [], False)}
    assert axes["Password hygiene"]["assessed"] and axes["MFA gap"]["assessed"]
    assert axes["Domain security"]["assessed"] is False       # no domain checked

    axes = {a["label"]: a for a in app_module.build_radar(
        "clean", [], None, None, [], False)}
    assert axes["Password hygiene"]["assessed"] is False
    assert axes["MFA gap"]["assessed"] is False
    # a username scan has no breach lookup behind it
    axes = {a["label"]: a for a in app_module.build_radar("osint", [], None, None, [], False)}
    assert axes["Breach history"]["assessed"] is False


def test_old_saved_scans_can_still_be_rescored():
    legacy = {"status": "found", "breaches": PASSWORD_LEAK, "profiles": [],
              "footprint": ["A public Gravatar image is linked to this email",
                            "Phone number visible publicly"]}
    result = app_module._rescore(legacy, "same", "sms")
    # 40 + 10 + 10 breaches, +15 reuse, +7 sms, +3 gravatar, +3 phone
    assert result["risk_score"] == 88


def test_legacy_saved_scan_still_shows_questions_and_accepts_answers(client, monkeypatch, db):
    calls = real_scan_with(monkeypatch, "found", PASSWORD_LEAK)
    scan(client)
    scan_id = db.execute("SELECT id FROM scans").fetchone()[0]

    # Simulate a scan saved by an older version: no reuse/mfa/answered keys,
    # no analytics/domain/threat/radar fields.
    _, _, details = saved(db, scan_id)
    legacy = {key: value for key, value in details.items()
              if key not in ("reuse", "mfa", "answered", "analytics", "domain",
                             "threat", "radar")}
    assert "answered" not in legacy and "risk_score" in legacy
    db.execute("UPDATE scans SET risk_score=?, details=? WHERE id=?",
               (60, json.dumps(legacy), scan_id))

    page = client.get(f"/scan/{scan_id}")
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert 'id="accuracy"' in html
    assert 'name="reuse"' in html and 'name="mfa"' in html

    response = answer(client, scan_id, reuse="yes", mfa="no")
    assert response.status_code == 302
    score, level, details = saved(db, scan_id)
    assert score == 83 and level == "High"
    assert details["reuse"] == "some" and details["mfa"] == "none"
    assert details["answered"] == ["reuse", "mfa"]
    assert len(calls) == 1                    # still no new breach lookup

    again = client.get(f"/scan/{scan_id}").get_data(as_text=True)
    assert 'id="accuracy"' in again
    assert 'name="reuse"' in again and 'name="mfa"' in again
