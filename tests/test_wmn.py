"""WhatsMyName dataset support: parser, dedupe, markers, deadline, cache.

Everything here is offline: HTTP is replaced with in-memory fakes, and the
autouse fixture in conftest blocks real sockets anyway.
"""
import json
import threading

import pytest

import osint

CURATED = [{"site": "GitHub", "category": "Code hosting",
            "url": "https://github.com/{u}",
            "check_url": "https://api.github.com/users/{u}",
            "mode": "status"}]


def site(**overrides):
    base = {
        "name": "Example",
        "uri_check": "https://example.test/{account}",
        "uri_pretty": "https://example.test/u/{account}",
        "cat": "social",
        "e_code": 200, "e_string": "Profile | Example",
        "m_code": 404, "m_string": "Not Found",
    }
    base.update(overrides)
    return base


def wmn_spec(name, **overrides):
    base = {
        "site": name, "category": "Social",
        "url": "https://%s.test/{u}" % name.lower(),
        "check_url": "https://%s.test/{u}" % name.lower(),
        "mode": "wmn", "e_code": 200, "e_string": "x",
        "m_code": 404, "m_string": "y", "post_body": "", "headers": {},
        "strip_bad_char": "",
    }
    base.update(overrides)
    return base


# ---------------------------------------------------------------- dataset ----
def test_build_wmn_specs_converts_dedupes_and_skips_bad_entries():
    sites = [
        site(name="Example"),
        site(name="Example"),                                   # duplicate
        site(name="github"),                                    # curated name
        site(name="GitHub Mirror", uri_check="https://github.com/{account}"),
        site(name="Gone", valid=False),
        site(name="Unsafe", uri_check="javascript:alert({account})"),
        site(name="Static", uri_check="https://example.test/static"),
        "not a dict",
        site(name="NSFW", cat="xx NSFW xx"),
        site(name="Unlabelled", uri_check="https://other.test/{account}", cat="weird"),
    ]
    specs = osint.build_wmn_specs(sites, CURATED)
    assert [s["site"] for s in specs] == ["Example", "NSFW", "Unlabelled"]
    example = specs[0]
    assert example["category"] == "Social"
    assert example["mode"] == "wmn"
    assert example["url"] == "https://example.test/u/{u}"
    assert example["check_url"] == "https://example.test/{u}"
    assert example["e_code"] == 200 and example["m_code"] == 404
    assert specs[1]["category"] == "18+ (NSFW)"
    assert specs[2]["category"] == "Other"


def test_wmn_headers_are_whitelisted_and_sanitised():
    raw = {
        "Accept": "application/json", "Accept-Language": "en",
        "Referer": "https://example.test/", "Origin": "https://example.test",
        "Cookie": "session=1", "Authorization": "Bearer secret",
        "Proxy-Authorization": "Basic abc", "Host": "evil.test",
        "X-Evil": "1", "TE": "trailers\r\nX-Injected: 1",
        "Content-Type": "x" * 401,
    }
    assert osint._safe_wmn_headers(raw) == {
        "Accept": "application/json", "Accept-Language": "en",
        "Referer": "https://example.test/", "Origin": "https://example.test",
    }
    assert osint._safe_wmn_headers(None) == {}
    assert osint._safe_wmn_headers({"Referer": "javascript:alert(1)"}) == {}
    assert osint._safe_wmn_headers({"": "x", "Accept": 5}) == {}


def test_post_body_sites_need_no_account_marker_in_the_url():
    sites = [
        site(name="PostSite", uri_check="https://api.example.test/lookup",
             uri_pretty=None, post_body='{"username":"{account}"}'),
        site(name="BrokenPost", uri_check="https://api.example.test/lookup",
             uri_pretty=None, post_body=""),
    ]
    specs = osint.build_wmn_specs(sites, curated=[])
    assert [s["site"] for s in specs] == ["PostSite"]
    assert specs[0]["post_body"] == '{"username":"{account}"}'


def test_vendored_dataset_loads_once_and_merges_with_curated():
    first = osint.load_wmn_data()
    assert first is osint.load_wmn_data()               # cached per path
    assert len(first) == 675                             # 691 raw - 16 skipped
    specs = osint.username_specs()
    assert len(specs) == len(osint.USERNAME_SITES) + len(first) == 688
    assert all(s["mode"] == "wmn" for s in specs[len(osint.USERNAME_SITES):])
    assert {s["category"] for s in first} <= set(osint.WMN_CATEGORY_LABELS.values())
    curated_hosts = {osint._url_host((spec.get(k) or spec["url"]).replace("{u}", "probe"))
                     for spec in osint.USERNAME_SITES for k in ("url", "check_url")}
    assert not [s for s in first
                if osint._url_host(s["check_url"].replace("{u}", "probe")) in curated_hosts]
    # fetch-mutating methods must never be smuggled in through the dataset
    assert all(k.lower() not in ("cookie", "authorization", "host")
               for s in first for k in s["headers"])


def test_load_wmn_data_never_raises_on_bad_files(tmp_path):
    assert osint.load_wmn_data(str(tmp_path / "missing.json")) == []
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    assert osint.load_wmn_data(str(broken)) == []
    plain_list = tmp_path / "list.json"
    plain_list.write_text(json.dumps([site(name="Only")]), encoding="utf-8")
    loaded = osint.load_wmn_data(str(plain_list))
    assert [s["site"] for s in loaded] == ["Only"]
    assert loaded is osint.load_wmn_data(str(plain_list))


# ---------------------------------------------------------------- markers ----
@pytest.mark.parametrize("code,text,expected", [
    (200, "<h1>Profile | Example</h1>", "found"),
    (200, "<h1>profile | example</h1>", "found"),       # case-insensitive
    (200, "<h1>Somebody else</h1>", "unknown"),         # e_string missing
    (404, "page Not Found", "not_found"),
    (200, "Not Found", "unknown"),                      # right text, wrong code
    (500, "Profile | Example", "unknown"),              # unexpected code
])
def test_wmn_marker_matching(code, text, expected):
    spec = {"e_code": 200, "e_string": "Profile | Example",
            "m_code": 404, "m_string": "Not Found"}
    assert osint._wmn_match_status(spec, code, text) == expected


def test_wmn_marker_matching_edge_cases():
    code_only = {"e_code": 302, "e_string": "", "m_code": 404, "m_string": ""}
    assert osint._wmn_match_status(code_only, 302, "") == "found"
    assert osint._wmn_match_status(code_only, 404, "anything") == "not_found"
    assert osint._wmn_match_status(code_only, 500, "") == "unknown"
    # both markers present in the same response: never report a false match
    ambiguous = {"e_code": 200, "e_string": "yes", "m_code": 200, "m_string": "no"}
    assert osint._wmn_match_status(ambiguous, 200, "yes and no") == "unknown"
    # a shared status with an empty negative marker still resolves cleanly
    shared = {"e_code": 200, "e_string": "welcome", "m_code": 200, "m_string": ""}
    assert osint._wmn_match_status(shared, 200, "welcome back") == "found"
    assert osint._wmn_match_status(shared, 200, "nothing here") == "not_found"
    # case-insensitive negative marker
    assert osint._wmn_match_status(
        {"e_code": 200, "e_string": "x", "m_code": 404, "m_string": "NOT FOUND"},
        404, "sorry, not found") == "not_found"


# ------------------------------------------------------------- fetch layer ----
def _install_http(monkeypatch, responses, seen):
    """Replace the single HTTP exchange with scripted (code, text, location)."""
    remaining = list(responses)

    def fake_once(method, url, headers, body, timeout, limit=osint.WMN_BODY_LIMIT):
        seen.append((method, url, dict(headers or {}), body))
        code, text, location = remaining.pop(0)
        return code, text, location or "", "text/html"

    monkeypatch.setattr(osint, "_http_once", fake_once)


def test_wmn_fetch_posts_the_body_and_never_forwards_cookies(monkeypatch):
    seen = []
    _install_http(monkeypatch, [(200, '{"id":1}', "")], seen)
    spec = {"check_url": "https://api.example.test/lookup",
            "url": "https://api.example.test/lookup",
            "post_body": '{"username":"{account}"}',
            "headers": {"Accept": "application/json"}, "e_code": 200, "m_code": 404}
    assert osint._wmn_fetch(spec, "someuser") == (
        200, '{"id":1}', "https://api.example.test/lookup")
    method, url, headers, data = seen[0]
    assert method == "POST" and url == "https://api.example.test/lookup"
    assert data == b'{"username":"someuser"}'
    assert headers["Accept"] == "application/json"
    assert headers["Connection"] == "close"      # never leave sockets half-open
    for forbidden in ("cookie", "authorization", "host"):
        assert forbidden not in {k.lower() for k in headers}


def test_wmn_fetch_keeps_marker_status_codes(monkeypatch):
    seen = []
    _install_http(monkeypatch, [(302, "moved", "https://example.test/final")], seen)
    spec = {"check_url": "https://example.test/{u}", "url": "https://example.test/{u}",
            "post_body": "", "headers": {}, "e_code": 302, "m_code": 404}
    code, text, final = osint._wmn_fetch(spec, "someuser")
    assert (code, text, final) == (302, "moved", "https://example.test/someuser")
    assert len(seen) == 1                    # a 302 marker is not followed


def test_wmn_fetch_follows_unexpected_redirects(monkeypatch):
    seen = []
    _install_http(monkeypatch, [
        (301, "", "https://example.test/someuser"),
        (200, "Profile yes", ""),
    ], seen)
    spec = {"check_url": "http://example.test/{u}", "url": "http://example.test/{u}",
            "post_body": "", "headers": {}, "e_code": 200, "m_code": 404}
    assert osint._wmn_fetch(spec, "someuser") == (
        200, "Profile yes", "https://example.test/someuser")
    assert [item[0] for item in seen] == ["GET", "GET"]
    assert seen[1][1] == "https://example.test/someuser"


def test_wmn_fetch_refuses_unsafe_redirect(monkeypatch):
    seen = []
    _install_http(monkeypatch, [(302, "", "file:///etc/passwd")], seen)
    spec = {"check_url": "https://example.test/{u}", "url": "https://example.test/{u}",
            "post_body": "", "headers": {}, "e_code": 200, "m_code": 404}
    assert osint._wmn_fetch(spec, "someuser") == (302, "", "https://example.test/someuser")
    assert len(seen) == 1


def test_check_wmn_site_handles_skip_error_and_found(monkeypatch):
    spec = wmn_spec("Blog", url="https://{u}.blog.test/",
                    check_url="https://{u}.blog.test/", strip_bad_char=".")
    called = []
    monkeypatch.setattr(osint, "_wmn_fetch",
                        lambda s, u: called.append(u) or (
                            200, '<meta property="og:image" '
                                 'content="https://cdn.example.test/a.png">',
                            "https://blog.test/someuser"))
    assert osint._check_wmn_site(spec, "a.b") is None      # skipped, not failed
    assert called == []
    found = osint._check_wmn_site(spec, "ab")
    assert called == ["ab"]
    assert found["status"] == "found"
    assert found["avatar"] == "https://cdn.example.test/a.png"

    def boom(s, u):
        raise ValueError("unsafe check URL")
    monkeypatch.setattr(osint, "_wmn_fetch", boom)
    failed = osint._check_wmn_site(spec, "ab")
    assert failed["status"] == "unknown" and failed["site"] == "Blog"


def test_curated_check_site_uses_the_check_url(monkeypatch):
    seen = []
    _install_http(monkeypatch, [(200, "<html>public profile</html>", "")], seen)
    spec = {"site": "Curated", "category": "Code hosting", "mode": "status",
            "url": "https://curated.test/{u}", "check_url": "https://curated.test/{u}"}
    result = osint._check_site(spec, "someuser")
    assert [item[1] for item in seen] == ["https://curated.test/someuser"]
    assert result["status"] == "found"
    assert result["url"] == "https://curated.test/someuser"


def test_shared_ssl_context_is_built_once(monkeypatch):
    import ssl
    created = []

    def fake_context(**kwargs):
        created.append(kwargs)
        return object()

    monkeypatch.setattr(osint, "_SSL_CONTEXT", None)
    monkeypatch.setattr(ssl, "create_default_context", fake_context)
    first = osint._shared_ssl_context()
    assert osint._shared_ssl_context() is first
    assert len(created) == 1


def test_https_connection_reuses_shared_context():
    conn = osint._http_connection("https://example.test/path", 2.5)
    assert conn._context is osint._shared_ssl_context()


def test_http_body_decode_is_bounded_and_handles_compression():
    import gzip
    import zlib
    text = "hello " * 200
    gz = gzip.compress(text.encode("utf-8"))
    part = osint._decode_http_body(gz[:20], "gzip", "text/html", 50)
    assert part.startswith("hello hello") and len(part) <= 50  # truncated: no crash
    assert len(osint._decode_http_body(gz, "gzip", "text/html", 50)) == 50
    assert osint._decode_http_body(gz, "gzip", "text/html; charset=utf-8", 10_000) == text
    df = zlib.compress(text.encode("utf-8"))
    assert osint._decode_http_body(df, "deflate", "text/plain", 10_000) == text
    assert len(osint._decode_http_body(b"a" * 100, "", "text/plain", 10)) == 10
    assert osint._decode_http_body(b"\xff", "", "text/html; charset=nope", 10) == "\ufffd"


def test_header_merge_is_case_insensitive():
    merged = osint._merge_headers(
        {"Accept": "*/*", "User-Agent": "base", "Connection": "close"},
        {"accept": "application/json", "X-Test": "1"})
    assert merged["accept"] == "application/json"
    assert [k for k in merged if k.lower() == "accept"] == ["accept"]
    assert merged["User-Agent"] == "base" and merged["Connection"] == "close"
    assert merged["X-Test"] == "1"


# ------------------------------------------------------------- scan engine ----
def test_scan_username_aggregates_counts_failures_and_cache(monkeypatch):
    specs = [
        wmn_spec("FoundSite"), wmn_spec("MissingSite"), wmn_spec("UnknownSite"),
        wmn_spec("DottedSite", strip_bad_char="."),
        {"site": "Curated", "category": "Code hosting",
         "url": "https://curated.test/{u}", "check_url": "https://curated.test/{u}",
         "mode": "status"},
    ]
    monkeypatch.setattr(osint, "username_specs", lambda: specs)

    def fake_wmn(spec, username):
        if spec["site"] == "FoundSite":
            return osint._result(spec, username, "found")
        if spec["site"] == "MissingSite":
            return osint._result(spec, username, "not_found")
        if spec["site"] == "UnknownSite":
            raise RuntimeError("boom")
        raise AssertionError("dotted site must be skipped for a dotted username")

    monkeypatch.setattr(osint, "_check_wmn_site", fake_wmn)
    monkeypatch.setattr(osint, "_check_site",
                        lambda spec, username: osint._result(spec, username, "found"))
    result = osint.scan_username("wmn.basic.user")
    assert result["checked"] == 4                # DottedSite skipped entirely
    assert result["failed"] == 1                 # exception in a worker -> unknown
    assert [p["site"] for p in result["profiles"]] == ["Curated", "FoundSite"]
    assert result["avatar_groups"] == []

    calls = []
    monkeypatch.setattr(osint, "_check_wmn_site", lambda s, u: calls.append(1))
    again = osint.scan_username("WMN.BASIC.USER")   # cached, case-insensitive key
    assert again is result and calls == []


def test_scan_username_marks_pending_sites_at_deadline_as_unknown(monkeypatch):
    import time
    release = threading.Event()
    started = threading.Event()
    specs = [wmn_spec("FastSite"), wmn_spec("SlowSite")]
    monkeypatch.setattr(osint, "username_specs", lambda: specs)
    monkeypatch.setattr(osint, "WMN_DEADLINE", 0.3)

    def fake_wmn(spec, username):
        if spec["site"] == "SlowSite":
            started.set()
            release.wait(10)
            return osint._result(spec, username, "found")
        return osint._result(spec, username, "found")

    monkeypatch.setattr(osint, "_check_wmn_site", fake_wmn)
    try:
        begin = time.perf_counter()
        result = osint.scan_username("wmn.deadline.user")
        elapsed = time.perf_counter() - begin
        assert started.wait(2)
        assert elapsed < 1.5                    # daemon workers do not block return
        assert result["checked"] == 2
        assert result["failed"] == 1             # pending is unknown, never missing
        assert [p["site"] for p in result["profiles"]] == ["FastSite"]
    finally:
        release.set()


def test_pinned_connection_uses_validated_ip_and_original_sni(monkeypatch):
    calls = []

    class FakeContext:
        def wrap_socket(self, sock, server_hostname=None):
            calls.append(("wrap", server_hostname))
            return sock

    class FakeSock:
        pass

    def fake_create(address, timeout=None, source_address=None):
        calls.append(("connect", address, timeout))
        return FakeSock()

    monkeypatch.setattr(osint, "_shared_ssl_context", lambda: FakeContext())
    monkeypatch.setattr(osint.socket, "create_connection", fake_create)
    conn = osint._PinnedHTTPSConnection(
        "images.example.test", "93.184.216.34", port=443, timeout=3)
    conn.connect()
    assert calls == [("connect", ("93.184.216.34", 443), 3),
                     ("wrap", "images.example.test")]


def test_fetch_image_rejects_non_https_and_ports(monkeypatch):
    called = []
    monkeypatch.setattr(osint, "_host_is_public", lambda host: True)
    monkeypatch.setattr(osint, "_open_pinned",
                        lambda url: called.append(url) or None)
    assert osint.fetch_image("http://example.test/a.png") is None
    assert osint.fetch_image("https://example.test:8443/a.png") is None
    assert osint.fetch_image("https://example.test/a.png") is None
    assert called == ["https://example.test/a.png"]
