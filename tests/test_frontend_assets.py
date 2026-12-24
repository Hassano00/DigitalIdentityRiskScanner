"""Offline regression checks for localization, results page guidance and PWA assets."""
import json
import re

import i18n

STATIC_JS = ("app.js", "charts.js", "identity-graph.js",
             "password-generator.js", "password.js", "ui.js")
TEMPLATE_CALL = re.compile(r"""\bt\(\s*(["'])((?:\\.|(?!\1).)+?)\1""")
JS_CALL = re.compile(r"""(?<![\w.])(?:T|tr)\(\s*(["'])((?:\\.|(?!\1).)+?)\1""")
PLACEHOLDER = re.compile(r"\{(\w+)\}")
INLINE_HANDLER = re.compile(r"<[^>]+\son[a-z]+\s*=", re.I | re.S)
INLINE_SCRIPT = re.compile(
    r"<script(?![^>]*\bsrc=)(?![^>]*type=[\"']application/json[\"'])[^>]*>", re.I)
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def test_ui_js_keys_all_have_arabic_translations():
    assert len(i18n.UI_JS_KEYS) == len(set(i18n.UI_JS_KEYS))
    missing = [key for key in i18n.UI_JS_KEYS if key not in i18n.AR]
    assert missing == []
    unchanged = sorted(key for key in i18n.UI_JS_KEYS if i18n.AR[key] == key)
    assert unchanged == ["ChromeOS", "iOS", "macOS"]      # product names only
    assert i18n.ui_strings("en")["Copy"] == "Copy"
    assert i18n.ui_strings("ar")["Copy"] == i18n.AR["Copy"]


def test_dynamic_label_sources_are_in_ui_keys_and_arabic():
    import osint
    import scoring
    labels = {"Other", "Unknown", "Chrome OS", "Chromium OS"}
    labels.update(osint.WMN_CATEGORY_LABELS.values())
    labels.update(spec["category"] for spec in osint.username_specs())
    labels.update(osint.DATA_CLASS_ALIASES.values())
    labels.update(osint.INDUSTRY_NAMES.values())
    labels.update({"EasyToCrack", "MediumToCrack", "HardToCrack", "StrongHash",
                   "PlainText"})
    labels.update(axis["label"] for axis in scoring.build_radar(
        "found", [], "some", "sms", ["public_email"], True))
    missing = sorted(label for label in labels
                     if label not in i18n.UI_JS_KEYS or label not in i18n.AR)
    assert missing == []


def test_client_script_keys_exist_in_dictionary_and_arabic():
    root = i18n.__file__.rsplit("i18n.py", 1)[0]
    keys = set()
    for name in STATIC_JS:
        with open(root + "static/" + name, encoding="utf-8") as handle:
            keys.update(match.group(2) for match in JS_CALL.finditer(handle.read()))
    assert len(keys) >= 20
    assert sorted(key for key in keys if key not in i18n.UI_JS_KEYS) == []
    assert sorted(key for key in keys if key not in i18n.AR) == []


def test_template_strings_are_translated_with_matching_placeholders():
    root = i18n.__file__.rsplit("i18n.py", 1)[0]
    import glob
    import os
    keys = set()
    for path in sorted(glob.glob(os.path.join(root, "templates", "*.html"))):
        with open(path, encoding="utf-8") as handle:
            keys.update(match.group(2) for match in TEMPLATE_CALL.finditer(handle.read()))
    assert len(keys) > 300
    assert sorted(key for key in keys if key not in i18n.AR) == []
    for key in keys:
        arabic = i18n.AR[key]
        assert set(PLACEHOLDER.findall(key)) == set(PLACEHOLDER.findall(arabic)), key
        assert arabic.strip(), key


def test_every_page_has_pwa_head_and_only_csp_safe_markup():
    import glob
    import os
    root = i18n.__file__.rsplit("i18n.py", 1)[0]
    pages = 0
    for path in sorted(glob.glob(os.path.join(root, "templates", "*.html"))):
        name = os.path.basename(path)
        if name.startswith("_"):
            continue
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        pages += 1
        assert text.count('_pwa_head.html') == 1, name
        assert text.count('_body_i18n.html') == 1, name
        assert not INLINE_HANDLER.search(text), name
        assert not INLINE_SCRIPT.search(text), name
        scripts = re.findall(r"filename='([^']+)'", text)
        for script in ("app.js", "password-generator.js", "charts.js", "identity-graph.js"):
            if script in scripts:
                assert "i18n.js" in scripts, name
                assert scripts.index("i18n.js") < scripts.index(script), name
    assert pages >= 15


def test_homepage_has_password_check_and_fingerprint_without_passphrase(client):
    html = client.get("/").get_data(as_text=True)
    assert 'id="password-input"' in html and 'id="fingerprint-scan"' in html
    assert "passphrase" not in html.lower()
    assert "passphrase.js" not in html and "passphrase-words.js" not in html
    # privacy wording for the password check is unchanged
    assert "Your password never leaves the browser" in html
    assert "Only 5 characters of its SHA-1 hash are sent" in html

    with client.session_transaction() as sess:
        sess["lang"] = "ar"
    arabic = client.get("/").get_data(as_text=True)
    assert 'dir="rtl"' in arabic
    assert i18n.AR["Password Check"] in arabic
    assert i18n.AR["Browser Fingerprint"] in arabic
    assert "Your password never leaves the browser" not in arabic
    assert "مولّد العبارات السرية" not in arabic


def test_removed_passphrase_assets_are_deleted_and_not_served(client):
    import os
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for name in ("passphrase.js", "passphrase-words.js"):
        assert not os.path.exists(os.path.join(root, "static", name)), name
        assert client.get("/static/" + name).status_code == 404, name


def test_results_password_generator_script_is_local_and_unbiased():
    import os
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "static", "password-generator.js"), encoding="utf-8") as handle:
        script = handle.read()
    for required in (
            "crypto.getRandomValues", "4294967296", "Math.floor(range / max) * max",
            "Math.log2", "navigator.clipboard.writeText",
            "pick(cryptoApi, LOWER)", "pick(cryptoApi, UPPER)",
            "pick(cryptoApi, DIGITS)", "pick(cryptoApi, SYMBOLS)",
            'shuffle(cryptoApi, chars).join("")', "Math.max(12, Math.min(24, size))"):
        assert required in script, required
    for forbidden in ("fetch(", "XMLHttpRequest", "WebSocket", "localStorage",
                      "sessionStorage", "document.cookie", "sendBeacon", "eval("):
        assert forbidden not in script, forbidden


def test_pwa_manifest_service_worker_routes_and_headers(client):
    response = client.get("/manifest.webmanifest")
    assert response.status_code == 200
    assert response.mimetype == "application/manifest+json"
    assert response.headers["Cache-Control"] == "public, max-age=3600"
    manifest = json.loads(response.get_data(as_text=True))
    assert manifest["short_name"] and manifest["start_url"] == "/" and manifest["scope"] == "/"
    assert manifest["display"] == "standalone"
    purposes = {icon["purpose"] for icon in manifest["icons"]}
    assert purposes == {"any", "maskable"}
    for icon in manifest["icons"]:
        asset = client.get(icon["src"])
        assert asset.status_code == 200, icon["src"]
        assert asset.get_data()[:8] == PNG_SIGNATURE, icon["src"]
    touch = client.get("/static/icons/apple-touch-icon.png")
    assert touch.status_code == 200 and touch.get_data()[:8] == PNG_SIGNATURE

    worker = client.get("/sw.js")
    assert worker.status_code == 200
    assert worker.mimetype == "text/javascript"
    assert worker.headers["Cache-Control"] == "no-cache"
    assert worker.headers["Service-Worker-Allowed"] == "/"
    script = worker.get_data(as_text=True)
    assets = re.findall(r'"(/static/[^"]+)"', script)
    assert "/static/offline.html" in assets
    assert "/static/password-generator.js" in assets
    assert all("passphrase" not in asset for asset in assets)
    for asset in assets:
        assert client.get(asset).status_code == 200, asset
    assert 'url.pathname.indexOf("/static/") !== 0' in script
    assert "request.method !== \"GET\"" in script


def test_pwa_head_csp_and_offline_page(client):
    html = client.get("/").get_data(as_text=True)
    assert '<link rel="manifest" href="/manifest.webmanifest">' in html
    assert 'name="theme-color"' in html and "apple-touch-icon" in html
    csp = client.get("/").headers["Content-Security-Policy"]
    assert "worker-src 'self'" in csp and "manifest-src 'self'" in csp
    script_src = re.search(r"script-src ([^;]*)", csp).group(1)
    assert script_src.strip() == "'self'"
    with open(i18n.__file__.rsplit("i18n.py", 1)[0] + "static/ui.js", encoding="utf-8") as handle:
        ui = handle.read()
    assert 'navigator.serviceWorker.register("/sw.js")' in ui
    with open(i18n.__file__.rsplit("i18n.py", 1)[0] + "static/offline.html",
              encoding="utf-8") as handle:
        offline = handle.read()
    assert "You are offline" in offline and "أنت غير متصل بالإنترنت" in offline
    assert "http://" not in offline and "https://" not in offline
