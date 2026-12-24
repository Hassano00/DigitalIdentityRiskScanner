# -*- coding: utf-8 -*-
"""OSINT helpers for the Digital Identity Risk Scanner.

What lives here:

* ``scan_username`` searches a username on a curated list of public profile
  pages (no login, no private data), enriched with the local WhatsMyName
  dataset (https://whatsmyname.app, CC BY-SA 4.0), adds public profile
  metadata, downloads public avatars safely and computes a perceptual hash
  (pHash) to detect the same avatar reused across platforms.
* ``fetch_xposedornot_full`` uses the free XposedOrNot service and returns
  HIBP-shaped breaches plus normalised breach analytics.
* ``fetch_hudsonrock`` checks infostealer (malware log) exposure, returning
  only counts, dates and malware families - never credentials, IPs or hosts.

Only public pages are read. The User-Agent identifies this scanner honestly,
external URLs are validated and avatar downloads are restricted to public
HTTPS hosts (SSRF protection) with a byte limit and bounded caches.
"""
from __future__ import annotations

import http.client
import html
import io
import ipaddress
import json
import os
import re
import socket
import ssl
import threading
import time
import zlib
from urllib.parse import quote, urljoin, urlsplit

import certifi
import requests

try:
    from PIL import Image
    Image.MAX_IMAGE_PIXELS = 16_000_000  # refuse decompression bombs
    import imagehash
    HAS_IMAGING = True
except Exception:  # Pillow / imagehash not installed
    HAS_IMAGING = False

USER_AGENT = os.environ.get("SCANNER_USER_AGENT") or (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 "
    "DigitalIdentityRiskScanner/1.0 (educational public-profile check)")
HEADERS = {"User-Agent": USER_AGENT, "Accept-Language": "en-US,en;q=0.9"}

SITE_TIMEOUT = 9
CACHE_TTL = 600  # seconds; one username is checked at most once per 10 min
CACHE_MAX = 256
AVATAR_LIMIT = 2_500_000  # bytes
AVATAR_TIMEOUT = 8          # seconds per avatar request
AVATAR_DISTANCE = 8  # max pHash Hamming distance to consider two avatars equal
MAX_REDIRECTS = 3
WMN_MAX_WORKERS = 80
WMN_DEADLINE = 15          # overall seconds spent on platform checks
WMN_TIMEOUT = (2.5, 3.0)   # (connect, read) seconds per request
WMN_REDIRECTS = 3
WMN_BODY_LIMIT = 300_000   # bytes of each response inspected
AVATAR_BUDGET = 8          # seconds spent hashing found avatars
PLACEHOLDER_AVATAR_MARKERS = (
    "missing.png", "default_avatar", "default-avatar", "noavatar",
    "no-avatar", "identicon_default",
)
SOFT_404_MARKERS = (
    "page not found", "user not found", "profile not found", "account not found",
    "this account doesn't exist", "this user doesn't exist", "no such user",
    "404 not found", "sorry, we couldn't find", "we can't find that page",
)

# --------------------------------------------------------------------------
# Public username discovery
# --------------------------------------------------------------------------
# mode:
#   status          -> HTTP 200 = exists, 404/410 = does not exist
#   marker_present  -> 200 + marker in the page = exists
#   marker_absent   -> 200 + marker in the page = does not exist
#   stackexchange   -> exact display_name match in the Stack Exchange API
USERNAME_SITES = [
    {"site": "GitHub", "category": "Code hosting",
     "url": "https://github.com/{u}", "mode": "status", "github": True},
    {"site": "Bitbucket", "category": "Code hosting",
     "url": "https://bitbucket.org/{u}/", "mode": "status"},
    {"site": "Docker Hub", "category": "Containers",
     "url": "https://hub.docker.com/u/{u}", "mode": "status",
     "check_url": "https://hub.docker.com/v2/users/{u}/"},
    {"site": "Hugging Face", "category": "AI / ML",
     "url": "https://huggingface.co/{u}", "mode": "status"},
    {"site": "Keybase", "category": "Identity / crypto",
     "url": "https://keybase.io/{u}", "mode": "status"},
    {"site": "SoundCloud", "category": "Music",
     "url": "https://soundcloud.com/{u}", "mode": "status"},
    {"site": "DeviantArt", "category": "Art",
     "url": "https://www.deviantart.com/{u}", "mode": "status"},
    {"site": "Pastebin", "category": "Text sharing",
     "url": "https://pastebin.com/u/{u}", "mode": "status"},
    {"site": "Mastodon", "category": "Social",
     "url": "https://mastodon.social/@{u}", "mode": "status",
     "check_url": "https://mastodon.social/api/v1/accounts/lookup?acct={u}"},
    {"site": "Hacker News", "category": "Community",
     "url": "https://news.ycombinator.com/user?id={u}", "mode": "marker_absent",
     "marker": "No such user."},
    {"site": "Steam", "category": "Gaming",
     "url": "https://steamcommunity.com/id/{u}", "mode": "marker_absent",
     "marker": "The specified profile could not be found."},
    {"site": "Telegram", "category": "Messaging",
     "url": "https://t.me/{u}", "mode": "marker_present",
     "marker": "tgme_page_title"},
    {"site": "Stack Exchange", "category": "Q&A",
     "url": "https://stackoverflow.com/users?tab=Reputation&filter=all&search={u}",
     "mode": "stackexchange",
     "check_url": "https://api.stackexchange.com/2.3/users?inname={u}&site=stackoverflow"},
]

_cache: dict[str, tuple[float, dict]] = {}
_cache_lock = threading.Lock()
_avatar_cache: dict[str, tuple[float, str | None]] = {}
_avatar_lock = threading.Lock()

OG_IMAGE_RE = re.compile(
    r'<meta[^>]+(?:property|name)=["\']og:image["\'][^>]+content=["\']([^"\']+)["\']'
    r'|<meta[^>]+content=["\']([^"\']+)["\'][^>]+(?:property|name)=["\']og:image["\']',
    re.I)
TAG_RE = re.compile(r"<[^>]+>")


def _clean(text, limit=200):
    text = TAG_RE.sub(" ", str(text or ""))
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit]


def _cache_get(key, now):
    with _cache_lock:
        hit = _cache.get(key)
        if hit and now - hit[0] < CACHE_TTL:
            return hit[1]
        if hit:
            _cache.pop(key, None)
    return None


def _cache_put(key, now, value):
    with _cache_lock:
        if len(_cache) >= CACHE_MAX and key not in _cache:
            expired = [k for k, v in _cache.items() if now - v[0] >= CACHE_TTL]
            for k in expired:
                _cache.pop(k, None)
            while len(_cache) >= CACHE_MAX:
                oldest = min(_cache.items(), key=lambda item: item[1][0])[0]
                _cache.pop(oldest, None)
        _cache[key] = (now, value)


def _valid_http_url(value, base=None, https_only=False):
    """Return a safe absolute http(s) URL or None.

    Rejects credentials, non-web schemes (javascript:, data:, file:) and
    anything that is not an absolute URL after optional relative resolution.
    """
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value:
        return None
    if base:
        try:
            value = urljoin(base, value)
        except ValueError:
            return None
    try:
        parts = urlsplit(value)
        hostname = parts.hostname
        _ = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if https_only:
        if scheme != "https":
            return None
    elif scheme not in ("http", "https"):
        return None
    if not hostname or parts.username or parts.password:
        return None
    if any(ch.isspace() for ch in value):
        return None
    return value


def _host_is_public(hostname):
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except OSError:
        return False
    if not infos:
        return False
    for info in infos:
        address = str(info[4][0]).split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return False
        if not ip.is_global:
            return False
    return True


def _safe_avatar_fetch_url(value, base=None):
    """Only public HTTPS hosts on the default port are fetched (SSRF guard)."""
    url = _valid_http_url(value, base=base, https_only=True)
    if not url:
        return None
    try:
        parts = urlsplit(url)
        if parts.port not in (None, 443):
            return None
        hostname = parts.hostname
    except ValueError:
        return None
    if not hostname or not _host_is_public(hostname):
        return None
    low = url.lower()
    if any(marker in low for marker in PLACEHOLDER_AVATAR_MARKERS):
        return None
    return url


def _fill_url(template, username):
    """Put the quoted username into a template that uses the ``{u}`` marker.

    ``str.replace`` is used instead of ``str.format`` so literal braces in a
    URL never break formatting.
    """
    return str(template).replace("{u}", quote(username, safe=""))


def _result(spec, username, status):
    return {
        "site": spec["site"],
        "category": spec["category"],
        "url": _fill_url(spec["url"], username),
        "status": status,
    }


def _og_image(html, base_url):
    match = OG_IMAGE_RE.search(html or "")
    if not match:
        return None
    url = match.group(1) or match.group(2)
    return _valid_http_url(url, base=base_url, https_only=True)


def _looks_missing(text):
    head = (text or "")[:3000].lower()
    return any(marker in head for marker in SOFT_404_MARKERS)


# --------------------------------------------------------- HTTP transport --
# One TLS context shared by every worker: creating a certifi context per
# check used to burn hundreds of milliseconds of CPU per request and stall
# the whole site under the GIL while a username scan was running.
_SSL_CONTEXT = None
_SSL_CONTEXT_LOCK = threading.Lock()
_WMN_REDIRECT_CODES = (301, 302, 303, 307, 308)


def _shared_ssl_context():
    global _SSL_CONTEXT
    if _SSL_CONTEXT is None:
        with _SSL_CONTEXT_LOCK:
            if _SSL_CONTEXT is None:
                _SSL_CONTEXT = ssl.create_default_context(cafile=certifi.where())
    return _SSL_CONTEXT


def _merge_headers(base, extra=None):
    """Case-insensitive header merge (extra headers replace base ones)."""
    merged = dict(base)
    for name, value in (extra or {}).items():
        if not isinstance(name, str) or not isinstance(value, str):
            continue
        for existing in list(merged):
            if existing.lower() == name.lower():
                merged.pop(existing)
        merged[name] = value
    return merged


def _request_target(url):
    parts = urlsplit(url)
    target = parts.path or "/"
    if parts.query:
        target += "?" + parts.query
    return quote(target, safe="/%:@!$&'()*+,;=-._~?[]")


def _decode_http_body(raw, content_encoding, content_type, limit):
    raw = raw or b""
    encoding = (content_encoding or "").lower()
    if "gzip" in encoding or "deflate" in encoding:
        try:
            if "gzip" in encoding:
                decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
            else:
                decoder = zlib.decompressobj()
            raw = decoder.decompress(raw, limit)
        except zlib.error:
            pass
    raw = raw[:limit]
    match = re.search(r"charset=([\w.-]+)", content_type or "", re.I)
    charset = match.group(1) if match else "utf-8"
    try:
        return raw.decode(charset, errors="replace")
    except LookupError:
        return raw.decode("utf-8", errors="replace")


def _http_connection(url, connect_timeout):
    parts = urlsplit(url)
    port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    if parts.scheme.lower() == "https":
        return http.client.HTTPSConnection(
            parts.hostname, port, timeout=connect_timeout,
            context=_shared_ssl_context())
    return http.client.HTTPConnection(parts.hostname, port, timeout=connect_timeout)


def _http_once(method, url, headers, body, timeout, limit=WMN_BODY_LIMIT):
    """One request without automatic redirects: (status, text, location, type)."""
    connect_timeout, read_timeout = timeout
    connection = _http_connection(url, connect_timeout)
    try:
        connection.connect()
        if getattr(connection, "sock", None) is not None:
            connection.sock.settimeout(read_timeout)
        connection.request(method, _request_target(url), body=body, headers=headers)
        response = connection.getresponse()
        status = response.status
        location = response.getheader("Location") or ""
        content_type = response.getheader("Content-Type") or ""
        encoding = response.getheader("Content-Encoding") or ""
        raw = response.read(limit + 1) or b""
        text = _decode_http_body(raw, encoding, content_type, limit)
        return status, text, location, content_type.lower()
    finally:
        connection.close()


def _http_get(url, headers, timeout, max_redirects=5, limit=WMN_BODY_LIMIT):
    """GET with manual, validated redirects. Returns (status, text, final, type)."""
    current = _valid_http_url(url)
    if not current:
        raise ValueError("unsafe URL")
    timeout = tuple(timeout) if isinstance(timeout, (tuple, list)) else (timeout, timeout)
    for hop in range(max_redirects + 1):
        status, text, location, content_type = _http_once(
            "GET", current, headers, None, timeout, limit)
        if status in _WMN_REDIRECT_CODES and location and hop < max_redirects:
            next_url = _valid_http_url(location, base=current)
            if not next_url:
                return status, text, current, content_type
            current = next_url
            continue
        return status, text, current, content_type
    return status, text, current, content_type


def _github_meta(username, result):
    """Public GitHub profile metadata + avatar (unauthenticated API)."""
    base = "https://api.github.com/users/" + quote(username, safe="")
    try:
        code, text, _final, _ctype = _http_get(
            base, _merge_headers({**HEADERS, "Accept": "application/vnd.github+json",
                                  "Connection": "close"}),
            timeout=(3, 4), max_redirects=2, limit=128_000)
        if code != 200:
            return
        data = json.loads(text)
    except (OSError, http.client.HTTPException, ValueError):
        return
    if not isinstance(data, dict):
        return
    avatar = _valid_http_url(data.get("avatar_url"), base=base, https_only=True)
    if avatar:
        result["avatar"] = avatar
    result["display_name"] = _clean(data.get("name") or data.get("login"), 80)
    result["bio"] = _clean(data.get("bio"), 160)
    result["created"] = str(data.get("created_at") or "")[:10]
    profile_url = _valid_http_url(data.get("html_url"))
    if profile_url:
        result["url"] = profile_url
    extra = ", ".join(x for x in (data.get("company"), data.get("location")) if x)
    if extra:
        result["details"] = _clean(extra, 120)


def _check_site(spec, username):
    check_url = _fill_url(spec.get("check_url") or spec["url"], username)
    try:
        code, text, final_url, content_type = _http_get(
            check_url, _merge_headers(HEADERS, {"Accept": "*/*", "Connection": "close"}),
            timeout=SITE_TIMEOUT, max_redirects=5)
        data = None
        if code == 200 and "json" in content_type:
            try:
                data = json.loads(text)
            except ValueError:
                data = None
    except (OSError, http.client.HTTPException, ValueError):
        return _result(spec, username, "unknown")

    mode = spec["mode"]

    if mode == "status":
        if code == 200:
            head = text[:2000].lower()
            if "client challenge" in head or "just a moment" in head:
                return _result(spec, username, "unknown")
            if _looks_missing(text):
                return _result(spec, username, "not_found")
            result = _result(spec, username, "found")
            if isinstance(data, dict):
                if spec["site"] == "Mastodon":
                    avatar = _valid_http_url(data.get("avatar"), base=final_url,
                                             https_only=True)
                    if avatar:
                        result["avatar"] = avatar
                    profile_url = _valid_http_url(data.get("url"), base=final_url)
                    if profile_url:
                        result["url"] = profile_url
                    result["display_name"] = _clean(data.get("display_name"), 80)
                    result["bio"] = _clean(data.get("note"), 160)
                    result["created"] = str(data.get("created_at") or "")[:10]
                elif spec["site"] == "Docker Hub":
                    avatar = _valid_http_url(data.get("gravatar_url"), base=final_url,
                                             https_only=True)
                    if avatar:
                        result["avatar"] = avatar
                    result["display_name"] = _clean(data.get("full_name"), 80)
                    extra = ", ".join(x for x in (data.get("company"), data.get("location")) if x)
                    if extra:
                        result["details"] = _clean(extra, 120)
                    result["created"] = str(data.get("date_joined") or "")[:10]
            else:
                og = _og_image(text, final_url)
                if og:
                    result["avatar"] = og
            if spec.get("github"):
                _github_meta(username, result)
            return result
        if code in (404, 410):
            return _result(spec, username, "not_found")
        return _result(spec, username, "unknown")

    if mode == "marker_present":
        if code == 200:
            found = spec["marker"].lower() in text.lower() and not _looks_missing(text)
            result = _result(spec, username, "found" if found else "not_found")
            if found:
                og = _og_image(text, final_url)
                if og:
                    result["avatar"] = og
                title = re.search(r'tgme_page_title[^>]*>\s*(.*?)\s*<', text, re.S)
                if title:
                    name = _clean(title.group(1), 80)
                    if name and not name.lower().startswith("@"):
                        result["display_name"] = name
            return result
        return _result(spec, username, "unknown" if code not in (404, 410) else "not_found")

    if mode == "marker_absent":
        if code == 200:
            missing = spec["marker"].lower() in text.lower() or _looks_missing(text)
            result = _result(spec, username, "not_found" if missing else "found")
            if not missing:
                og = _og_image(text, final_url)
                if og:
                    result["avatar"] = og
            return result
        if code in (404, 410):
            return _result(spec, username, "not_found")
        return _result(spec, username, "unknown")

    if mode == "stackexchange":
        if code != 200 or not isinstance(data, dict):
            return _result(spec, username, "unknown")
        items = data.get("items") or []
        if not isinstance(items, list):
            return _result(spec, username, "unknown")
        wanted = username.lower()
        for item in items:
            if not isinstance(item, dict):
                continue
            if (item.get("display_name") or "").lower() == wanted:
                found = _result(spec, username, "found")
                link = _valid_http_url(item.get("link"))
                if link:
                    found["url"] = link
                avatar = _valid_http_url(item.get("profile_image"), https_only=True)
                if avatar:
                    found["avatar"] = avatar
                found["display_name"] = _clean(item.get("display_name"), 80)
                if item.get("location"):
                    found["details"] = _clean(item.get("location"), 80)
                if item.get("creation_date"):
                    try:
                        found["created"] = time.strftime(
                            "%Y-%m-%d", time.gmtime(int(item["creation_date"])))
                    except (ValueError, OSError, OverflowError):
                        pass
                return found
        return _result(spec, username, "not_found")

    return _result(spec, username, "unknown")


# --------------------------------------------------------------------------
# WhatsMyName dataset (local vendored copy, CC BY-SA 4.0)
# --------------------------------------------------------------------------
# data/wmn-data.json is the WhatsMyName dataset (https://whatsmyname.app). It
# is loaded lazily from disk (never fetched at runtime) and each site's
# positive/negative response markers are turned into the same check specs used
# for the curated platforms above.
WMN_DATA_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "data", "wmn-data.json")
WMN_CATEGORY_LABELS = {
    "archived": "Archived", "art": "Art", "blog": "Blog", "business": "Business",
    "coding": "Coding", "dating": "Dating", "finance": "Finance",
    "gaming": "Gaming", "health": "Health", "hobby": "Hobby",
    "images": "Images", "misc": "Miscellaneous", "music": "Music",
    "news": "News", "political": "Politics", "shopping": "Shopping",
    "social": "Social", "tech": "Technology", "video": "Video",
    "xx nsfw xx": "18+ (NSFW)",
}
# Only harmless request headers are taken from the dataset. Cookie,
# Authorization, Proxy-Authorization and Host are never forwarded.
WMN_ALLOWED_HEADERS = frozenset({
    "accept", "accept-language", "cache-control", "content-type", "dnt",
    "origin", "referer", "te", "user-agent", "x-requested-with",
})
_wmn_lock = threading.Lock()
_wmn_specs_cache: dict[str, list[dict]] = {}


def _wmn_category(code):
    return WMN_CATEGORY_LABELS.get(str(code or "").strip().lower(), "Other")


def _url_host(value):
    if not isinstance(value, str):
        return ""
    try:
        return (urlsplit(value).hostname or "").lower()
    except ValueError:
        return ""


def _int_code(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return -1


def _safe_wmn_headers(raw):
    """Whitelist and sanitise the optional headers of a dataset entry."""
    headers = {}
    if not isinstance(raw, dict):
        return headers
    for name, value in raw.items():
        if not isinstance(name, str) or not isinstance(value, str):
            continue
        canonical = name.strip()
        lowered = canonical.lower()
        if not canonical or lowered not in WMN_ALLOWED_HEADERS:
            continue
        if len(value) > 400 or any(ch in value for ch in "\r\n\0"):
            continue
        if lowered in ("origin", "referer") and not _valid_http_url(value):
            continue
        headers[canonical] = value
    return headers


def _wmn_template_url(value, require_account=True):
    """Validate a WhatsMyName URL template; return it using ``{u}`` or None.

    POST-based checks (``post_body`` present) may legitimately put the account
    only in the request body, so their check URL has no ``{account}`` marker.
    """
    if not isinstance(value, str):
        return None
    template = value.strip()
    if not template:
        return None
    if "{account}" in template:
        probe = template.replace("{account}", "probe")
        if not _valid_http_url(probe):
            return None
        return template.replace("{account}", "{u}")
    if require_account or not _valid_http_url(template):
        return None
    return template


def build_wmn_specs(sites, curated=None):
    """Convert raw WhatsMyName site dicts into internal check specs.

    Entries that are disabled (``valid: false``), malformed, or duplicate a
    platform already covered by the curated checks are skipped.
    """
    curated = USERNAME_SITES if curated is None else curated
    curated_names = {str(spec.get("site") or "").strip().lower() for spec in curated}
    curated_hosts = set()
    for spec in curated:
        for key in ("url", "check_url"):
            host = _url_host(str(spec.get(key) or "").replace("{u}", "probe"))
            if host:
                curated_hosts.add(host)

    specs = []
    seen = set()
    for site in sites or []:
        if not isinstance(site, dict) or site.get("valid") is False:
            continue
        name = str(site.get("name") or "").strip()
        if not name or name.lower() in curated_names:
            continue
        post_body = str(site.get("post_body") or "")
        check_template = _wmn_template_url(site.get("uri_check"),
                                           require_account=not post_body)
        if not check_template:
            continue
        pretty_raw = site.get("uri_pretty")
        pretty_template = _wmn_template_url(pretty_raw) if pretty_raw else None
        hosts = {_url_host(check_template.replace("{u}", "probe"))}
        if pretty_template:
            hosts.add(_url_host(pretty_template.replace("{u}", "probe")))
        hosts.discard("")
        if hosts & curated_hosts:
            continue  # same platform as one of the curated checks
        dedupe_key = (name.lower(), check_template)
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)
        specs.append({
            "site": name,
            "category": _wmn_category(site.get("cat")),
            "url": pretty_template or check_template,
            "check_url": check_template,
            "mode": "wmn",
            "e_code": _int_code(site.get("e_code")),
            "e_string": str(site.get("e_string") or ""),
            "m_code": _int_code(site.get("m_code")),
            "m_string": str(site.get("m_string") or ""),
            "post_body": post_body,
            "headers": _safe_wmn_headers(site.get("headers")),
            "strip_bad_char": str(site.get("strip_bad_char") or ""),
        })
    return specs


def load_wmn_data(path=None):
    """Load (once) and cache the vendored WhatsMyName check specs. Never raises."""
    key = os.path.abspath(path or WMN_DATA_PATH)
    with _wmn_lock:
        cached = _wmn_specs_cache.get(key)
    if cached is not None:
        return cached
    try:
        with open(key, "r", encoding="utf-8") as handle:
            raw = json.load(handle)
    except (OSError, ValueError):
        raw = None
    sites = raw.get("sites") if isinstance(raw, dict) else raw
    specs = build_wmn_specs(sites if isinstance(sites, list) else [])
    with _wmn_lock:
        if len(_wmn_specs_cache) >= 8 and key not in _wmn_specs_cache:
            _wmn_specs_cache.clear()
        _wmn_specs_cache[key] = specs
    return specs


def username_specs():
    """Curated enriched checks plus the deduplicated WhatsMyName entries."""
    return list(USERNAME_SITES) + load_wmn_data()


def _wmn_match_status(spec, code, text):
    """Return found / not_found / unknown from a site's response markers."""
    body = (text or "")[:WMN_BODY_LIMIT].lower()
    e_string = str(spec.get("e_string") or "").lower()
    m_string = str(spec.get("m_string") or "").lower()
    e_hit = code == spec.get("e_code") and (not e_string or e_string in body)
    m_hit = code == spec.get("m_code") and (not m_string or m_string in body)
    if e_hit and not m_hit:
        return "found"
    if m_hit and not e_hit:
        return "not_found"
    if e_hit and m_hit:
        # Both matched: trust it only when the negative marker is empty
        # (code-only signal), otherwise the response is ambiguous.
        if e_string and (not m_string or e_string == m_string):
            return "found"
        return "unknown"
    return "unknown"


def _wmn_fetch(spec, username):
    """Run one WhatsMyName check. Return (status_code, text, final_url).

    Redirects are followed manually, and only when the redirect status itself
    is not one of the markers the dataset expects (some sites report a missing
    or existing account with a 301/302). This keeps the dataset's status-code
    contract intact while still tolerating canonical http->https redirects.
    """
    check_url = _fill_url(spec["check_url"], username)
    if not _valid_http_url(check_url):
        raise ValueError("unsafe check URL")
    headers = _merge_headers(
        {**HEADERS, "Accept": "*/*", "Connection": "close"},
        spec.get("headers") or {})
    body = None
    method = "GET"
    if spec.get("post_body"):
        if not re.fullmatch(r"[A-Za-z0-9_.\-]{1,64}", username):
            raise ValueError("username cannot be posted safely")
        body = spec["post_body"].replace("{account}", username).encode("utf-8")
        method = "POST"
    url = check_url
    for hop in range(WMN_REDIRECTS + 1):
        code, text, location, _content_type = _http_once(
            method, url, headers, body, WMN_TIMEOUT)
        final_url = url
        expected = code in (spec.get("e_code"), spec.get("m_code"))
        if (code not in _WMN_REDIRECT_CODES or expected
                or hop == WMN_REDIRECTS or not location):
            return code, text, final_url
        next_url = _valid_http_url(location, base=url)
        if not next_url:
            return code, text, final_url
        url = next_url
        method = "GET"
        body = None
    return code, text, final_url


def _check_wmn_site(spec, username):
    if any(ch in username for ch in spec.get("strip_bad_char") or ""):
        return None  # this site cannot host a username containing that character
    try:
        fetched = _wmn_fetch(spec, username)
    except (http.client.HTTPException, ValueError, UnicodeError, OSError):
        return _result(spec, username, "unknown")
    if fetched is None:
        return _result(spec, username, "unknown")
    code, text, final_url = fetched
    status = _wmn_match_status(spec, code, text)
    result = _result(spec, username, status)
    if status == "found":
        og = _og_image(text, final_url)
        if og:
            result["avatar"] = og
    return result


# --------------------------------------------------------------------------
# Avatars + perceptual hash (bounded, SSRF-safe)
# --------------------------------------------------------------------------
def _public_ip(hostname):
    """Resolve once; return an address only if every answer is public."""
    try:
        infos = socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
        addresses = [str(info[4][0]).split("%", 1)[0] for info in infos]
        if addresses and all(ipaddress.ip_address(a).is_global for a in addresses):
            return addresses[0]
    except (OSError, ValueError):
        pass
    return None


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """TLS to an already-validated IP, verifying SNI/cert against the hostname."""

    def __init__(self, host, address, port=443, timeout=AVATAR_TIMEOUT):
        super().__init__(host, port, timeout=timeout, context=_shared_ssl_context())
        self._address = address

    def connect(self):
        self.sock = socket.create_connection(
            (self._address, self.port), self.timeout, self.source_address)
        if self._tunnel_host:
            self._tunnel()
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self.host)


class _PinnedResponse:
    """Small response facade so fetch_image can stay transport-agnostic."""

    def __init__(self, connection, response):
        self._connection = connection
        self._response = response
        self.status = response.status
        self.headers = response.headers

    def read(self, amount):
        return self._response.read(amount)

    def close(self):
        self._connection.close()


def _open_pinned(url):
    """GET over TLS to the checked IP, so DNS cannot change in between."""
    parts = urlsplit(url)
    address = _public_ip(parts.hostname)
    if not address:
        return None
    connection = _PinnedHTTPSConnection(parts.hostname, address, port=443)
    try:
        connection.connect()
        if connection.sock is not None:
            connection.sock.settimeout(AVATAR_TIMEOUT)
        headers = _merge_headers(HEADERS, {
            "Host": parts.netloc, "Accept": "image/*,*/*;q=0.8",
            "Connection": "close"})
        connection.request("GET", _request_target(url), headers=headers)
        return _PinnedResponse(connection, connection.getresponse())
    except Exception:
        connection.close()
        raise


def fetch_image(url):
    """Download one public image (HTTPS, <= AVATAR_LIMIT). Return bytes or None."""
    current = _safe_avatar_fetch_url(url)
    for _ in range(MAX_REDIRECTS + 1):
        if not current:
            return None
        response = None
        try:
            response = _open_pinned(current)
            if response is None:
                return None
            if response.status in _WMN_REDIRECT_CODES:
                location = response.headers.get("Location")
                current = location and _safe_avatar_fetch_url(location, base=current)
                continue
            kind = (response.headers.get("content-type") or "").lower()
            if response.status != 200 or not kind.startswith("image/"):
                return None
            data = response.read(AVATAR_LIMIT + 1)
            return data if 0 < len(data) <= AVATAR_LIMIT else None
        except Exception:
            return None
        finally:
            if response is not None:
                response.close()
    return None


def _fetch_phash(url):
    """Hash one public avatar."""
    if not HAS_IMAGING:
        return None
    data = fetch_image(url)
    if not data:
        return None
    try:
        with Image.open(io.BytesIO(data)) as image:
            return str(imagehash.phash(image.convert("RGB")))
    except Exception:
        return None


def _avatar_hash(url):
    if not url or not HAS_IMAGING:
        return None
    key = url
    now = time.time()
    with _avatar_lock:
        hit = _avatar_cache.get(key)
        if hit and now - hit[0] < CACHE_TTL:
            return hit[1]
        if hit:
            _avatar_cache.pop(key, None)
    value = _fetch_phash(url)
    with _avatar_lock:
        if len(_avatar_cache) >= CACHE_MAX and key not in _avatar_cache:
            while len(_avatar_cache) >= CACHE_MAX:
                oldest = min(_avatar_cache.items(), key=lambda item: item[1][0])[0]
                _avatar_cache.pop(oldest, None)
        _avatar_cache[key] = (now, value)
    return value


def _cluster_avatars(profiles):
    """Group profiles that use the same/near-identical avatar."""
    groups = []
    tagged = [(i, p) for i, p in enumerate(profiles) if p.get("avatar_hash")]
    used = set()
    hashes = {}
    for i, p in tagged:
        try:
            hashes[i] = imagehash.hex_to_hash(p["avatar_hash"])
        except Exception:
            continue
    for pos, (i, _) in enumerate(tagged):
        if i in used or i not in hashes:
            continue
        members = [i]
        for j, _ in tagged[pos + 1:]:
            if j in used or j not in hashes:
                continue
            if hashes[i] - hashes[j] <= AVATAR_DISTANCE:
                members.append(j)
                used.add(j)
        if len(members) >= 2:
            used.add(i)
            gid = len(groups)
            groups.append({
                "sites": [profiles[m]["site"] for m in members],
                "hash": profiles[members[0]]["avatar_hash"],
            })
            for m in members:
                profiles[m]["avatar_group"] = gid
    return groups


def _bounded_parallel(items, func, timeout, max_workers):
    """Run ``func`` over items in daemon threads for at most ``timeout`` seconds.

    Results stay aligned with ``items``; ``None`` marks a failed or unfinished
    item. Daemon threads never delay process exit or wait for a hung socket
    after the deadline: the caller gets control back immediately.
    """
    items = list(items)
    results = [None] * len(items)
    if not items or max_workers <= 0:
        return results
    deadline = time.perf_counter() + max(0.0, float(timeout))
    lock = threading.Lock()
    state = {"next": 0, "remaining": len(items)}
    done = threading.Event()

    def worker():
        while True:
            if time.perf_counter() >= deadline:
                return
            with lock:
                index = state["next"]
                if index >= len(items):
                    return
                state["next"] = index + 1
            try:
                value = func(items[index])
            except Exception:
                value = None
            with lock:
                if time.perf_counter() <= deadline:
                    results[index] = value
                    state["remaining"] -= 1
                    if state["remaining"] <= 0:
                        done.set()

    for number in range(min(int(max_workers), len(items))):
        threading.Thread(target=worker, name=f"dirs-http-{number}",
                         daemon=True).start()
    done.wait(max(0.0, deadline - time.perf_counter()))
    with lock:
        return list(results)


def scan_username(username):
    """Check a username on the curated platforms and the WhatsMyName dataset.

    Returns ``{"profiles": [...], "checked": N, "failed": M,
    "avatar_groups": [...]}``.  ``failed`` counts platforms that blocked the
    request, timed out or answered ambiguously, so the UI can say the result
    is partial instead of pretending those accounts do not exist.
    """
    key = username.lower()
    now = time.time()
    hit = _cache_get(key, now)
    if hit is not None:
        return hit

    specs = username_specs()
    # Sites whose rules exclude a character in this username (for example a
    # dot for subdomain-based blogs) are skipped, not counted as missing.
    applicable = [spec for spec in specs
                  if not any(ch in username for ch in spec.get("strip_bad_char") or "")]

    def run_one(spec):
        checker = _check_wmn_site if spec.get("mode") == "wmn" else _check_site
        return checker(spec, username)

    checked = _bounded_parallel(applicable, run_one, WMN_DEADLINE, WMN_MAX_WORKERS)
    # Anything unfinished at the deadline is "not checked", never "not found":
    # count it as a failed platform so the result is partial.
    results = [value if value is not None else _result(spec, username, "unknown")
               for spec, value in zip(applicable, checked)]

    failed = sum(1 for r in results if r["status"] == "unknown")
    profiles = []
    for r in results:
        if r["status"] != "found":
            continue
        profile = {"site": r["site"], "category": r["category"],
                   "url": _valid_http_url(r["url"]) or r["url"]}
        for field in ("avatar", "display_name", "bio", "created", "details"):
            if r.get(field):
                profile[field] = r[field]
        profiles.append(profile)
    profiles.sort(key=lambda p: (p["site"].lower(), p["url"]))

    # avatars in parallel (bounded), then perceptual hashing (cached by URL)
    if HAS_IMAGING and profiles:
        with_avatar = [profile for profile in profiles if profile.get("avatar")]
        digests = _bounded_parallel(
            with_avatar, lambda profile: _avatar_hash(profile["avatar"]),
            AVATAR_BUDGET, 6)
        for profile, digest in zip(with_avatar, digests):
            if digest:
                profile["avatar_hash"] = digest
    avatar_groups = _cluster_avatars(profiles) if profiles else []

    result = {
        "profiles": profiles,
        "checked": len(applicable),
        "failed": failed,
        "avatar_groups": avatar_groups,
    }
    _cache_put(key, now, result)
    return result


# --------------------------------------------------------------------------
# Free breach lookup (XposedOrNot) + analytics
# --------------------------------------------------------------------------
XON_ANALYTICS = "https://api.xposedornot.com/v1/breach-analytics"
XON_CHECK = "https://api.xposedornot.com/v1/check-email/{}"
XON_TIMEOUT = 30

# XposedOrNot uses slightly different labels than HIBP; map the ones that the
# scoring model understands and keep the rest for display.
DATA_CLASS_ALIASES = {
    "passwords": "Passwords",
    "email addresses": "Email addresses",
    "phone numbers": "Phone numbers",
    "usernames": "Usernames",
    "dates of birth": "Date of birth",
    "security questions": "Security questions",
    "government issued ids": "Government IDs",
    "government ids": "Government IDs",
    "national ids": "Government IDs",
    "passport numbers": "Government IDs",
    "social security numbers": "Government IDs",
    "financial transactions": "Financial data",
    "credit card details": "Financial data",
    "bank account details": "Financial data",
    "financial data": "Financial data",
}

INDUSTRY_NAMES = {
    "misc": "Miscellaneous", "ente": "Entertainment", "heal": "Healthcare",
    "elec": "Electronics", "mini": "Mining", "musi": "Music",
    "manu": "Manufacturing", "ener": "Energy", "news": "News",
    "hosp": "Hospitality", "food": "Food", "phar": "Pharmaceutical",
    "educ": "Education", "cons": "Construction", "agri": "Agriculture",
    "tele": "Telecommunications", "info": "Information Technology",
    "tran": "Transportation", "aero": "Aerospace", "fina": "Financial",
    "reta": "Retail", "nonp": "Non-profit", "govt": "Government",
    "spor": "Sports", "envi": "Environment",
}
EMOJI_RE = re.compile(r"[^\w\s&/+\-]", re.UNICODE)


def _to_int(value, default=0):
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return default


def _classes(raw):
    """Return canonical data classes, or None when nothing known was reported.

    Placeholder tokens (``None``, ``n/a`` ...) and labels outside our canonical
    list are ignored. If no known class remains, callers must treat the
    exposed data types as unknown instead of assuming they are harmless.
    """
    if raw is None:
        return None
    known = set(DATA_CLASS_ALIASES.values())
    placeholders = {"none", "null", "unknown", "n/a", "na", "-", ""}
    if isinstance(raw, (list, tuple)):
        parts = [str(part) for part in raw]
    else:
        text = str(raw).strip()
        if not text or text.lower() in placeholders:
            return None
        parts = text.split(";")
    out = []
    for part in parts:
        name = part.strip()
        if not name or name.lower() in placeholders:
            continue
        canonical = DATA_CLASS_ALIASES.get(name.lower(), name)
        if canonical in known and canonical not in out:
            out.append(canonical)
    return out or None


def _from_names(email):
    """Fallback: the lighter ``check-email`` endpoint returns names only.

    DataClasses is left as None so the scoring layer knows the exposed data
    types are unknown and labels the assessment incomplete.
    """
    try:
        with requests.get(XON_CHECK.format(quote(email, safe="")),
                          headers=HEADERS, timeout=20) as response:
            code = response.status_code
            if code == 429:
                return "rate_limited", []
            if code == 404:
                return "clean", []
            if code != 200:
                return "error", []
            try:
                data = response.json()
            except ValueError:
                return "error", []
    except requests.RequestException:
        return "error", []
    if not isinstance(data, dict):
        return "error", []
    names = data.get("breaches") or []
    if isinstance(names, str):
        names = [names]
    if not isinstance(names, list):
        return "error", []
    flat = []
    for item in names:
        if isinstance(item, list):
            flat.extend(item)
        else:
            flat.append(item)
    seen, names = set(), []
    for name in flat:
        clean = name.strip() if isinstance(name, str) else ""
        key = clean.lower()
        if clean and key not in seen:
            seen.add(key)
            names.append(clean)
    if not names:
        return "clean", []
    breaches = [{"Name": name, "Domain": "", "BreachDate": "", "DataClasses": None}
                for name in names]
    return "found", breaches


def _normalise_analytics(data):
    """Convert the XposedOrNot analytics payload to a small, stable shape."""
    if not isinstance(data, dict):
        return None
    bm = data.get("BreachMetrics") or {}
    if not isinstance(bm, dict):
        bm = {}
    analytics = {}

    risk = bm.get("risk")
    if isinstance(risk, list) and risk and isinstance(risk[0], dict):
        analytics["risk"] = {
            "label": str(risk[0].get("risk_label") or ""),
            "score": _to_int(risk[0].get("risk_score")),
        }

    timeline = []
    years = bm.get("yearwise_details")
    if isinstance(years, list) and years and isinstance(years[0], dict):
        for key, value in years[0].items():
            if isinstance(key, str) and key.startswith("y") and key[1:].isdigit():
                timeline.append({"year": int(key[1:]), "count": max(0, _to_int(value))})
        timeline.sort(key=lambda item: item["year"])
    if timeline:
        analytics["timeline"] = timeline

    exposed = {}
    raw_exposed = bm.get("xposed_data") or []
    if isinstance(raw_exposed, list):
        for group in raw_exposed:
            if not isinstance(group, dict):
                continue
            for child in group.get("children") or []:
                if not isinstance(child, dict):
                    continue
                for leaf in child.get("children") or []:
                    if not isinstance(leaf, dict):
                        continue
                    name = _clean(EMOJI_RE.sub("", str(leaf.get("name") or "")), 80)
                    name = name.replace("data_", "").strip()
                    value = max(0, _to_int(leaf.get("value")))
                    if name and value > 0:
                        exposed[name] = exposed.get(name, 0) + value
    if exposed:
        analytics["exposed_data"] = [
            {"name": name, "value": value}
            for name, value in sorted(exposed.items(), key=lambda kv: (-kv[1], kv[0]))
        ][:20]

    industries = []
    raw_industry = bm.get("industry")
    if isinstance(raw_industry, list):
        pairs = raw_industry[0] if (raw_industry and isinstance(raw_industry[0], list)) else raw_industry
        if isinstance(pairs, list):
            for pair in pairs:
                if isinstance(pair, (list, tuple)) and len(pair) == 2:
                    code, count = str(pair[0]), max(0, _to_int(pair[1]))
                    if count > 0:
                        industries.append({"name": INDUSTRY_NAMES.get(code, code.title()),
                                           "value": count})
    if industries:
        industries.sort(key=lambda item: -item["value"])
        analytics["industries"] = industries

    strength = bm.get("passwords_strength")
    if isinstance(strength, list) and strength and isinstance(strength[0], dict):
        analytics["password_strength"] = {
            str(key): max(0, _to_int(value)) for key, value in strength[0].items()
        }

    pastes = data.get("PastesSummary")
    if isinstance(pastes, dict):
        analytics["pastes"] = {
            "count": max(0, _to_int(pastes.get("cnt"))),
            "domains": _clean(pastes.get("domain"), 200),
            "dates": _clean(pastes.get("tmpstmp"), 100),
        }
    return analytics or None


PASSWORD_RISK_LABELS = {
    "plaintext": "PlainText", "plain": "PlainText", "cleartext": "PlainText",
    "easytocrack": "EasyToCrack", "easy": "EasyToCrack",
    "mediumtocrack": "MediumToCrack", "medium": "MediumToCrack",
    "hardtocrack": "HardToCrack", "hard": "HardToCrack",
    "stronghash": "StrongHash", "strong": "StrongHash",
}


def _breach_references(raw):
    """Keep up to three safe http(s) reference links from the provider."""
    if isinstance(raw, str):
        parts = re.split(r"[\s,;]+", raw)
    elif isinstance(raw, (list, tuple)):
        parts = raw
    else:
        parts = []
    links = []
    for value in parts:
        if isinstance(value, str):
            url = _valid_http_url(value)
            if url and len(url) <= 500 and url not in links:
                links.append(url)
        if len(links) >= 3:
            break
    return links


def _password_risk(raw):
    key = re.sub(r"[^a-z]", "", str(raw or "").lower())
    return PASSWORD_RISK_LABELS.get(key, "")


def _breach_verified(raw):
    if isinstance(raw, bool):
        return raw
    text = str(raw or "").strip().lower()
    if text in ("yes", "true", "1", "verified"):
        return True
    if text in ("no", "false", "0", "unverified"):
        return False
    return None


def fetch_xposedornot_full(email):
    """Return (status, breaches, analytics) using the free XposedOrNot API."""
    try:
        with requests.get(XON_ANALYTICS, params={"email": email},
                          headers=HEADERS, timeout=XON_TIMEOUT) as response:
            code = response.status_code
            data = None
            if code == 200:
                try:
                    data = response.json()
                except ValueError:
                    data = None
    except requests.RequestException:
        return "error", [], None

    if code == 429:
        return "rate_limited", [], None
    if code == 200:
        if isinstance(data, dict):
            analytics = _normalise_analytics(data)
            details = (data.get("ExposedBreaches") or {}).get("breaches_details") or []
            if not isinstance(details, list):
                details = []
            breaches = []
            for item in details:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("breach") or "").strip()
                if not name:
                    continue
                breach = {
                    "Name": name,
                    "Domain": str(item.get("domain") or "").strip(),
                    "BreachDate": str(item.get("xposed_date") or "").strip(),
                    "DataClasses": _classes(item.get("xposed_data")),
                }
                raw_description = str(item.get("details") or item.get("description") or "")
                description = _clean(html.unescape(_clean(raw_description, 4000)), 600)
                if description:
                    breach["Description"] = description
                industry = _clean(item.get("industry"), 60)
                if industry and industry.lower() not in ("unknown", "n/a", "none", "-"):
                    breach["Industry"] = industry
                records = max(0, _to_int(item.get("xposed_records")))
                if records:
                    breach["Records"] = records
                risk = _password_risk(item.get("password_risk"))
                if risk:
                    breach["PasswordRisk"] = risk
                verified = _breach_verified(item.get("verified"))
                if verified is not None:
                    breach["Verified"] = verified
                references = _breach_references(item.get("references"))
                if references:
                    breach["References"] = references
                breaches.append(breach)
            if breaches:
                breaches.sort(key=lambda b: b["BreachDate"], reverse=True)
                return "found", breaches, analytics
            # empty analytics for a clean address -> confirm with the light API
            status, fallback = _from_names(email)
            return status, fallback, analytics
    status, breaches = _from_names(email)
    return status, breaches, None


def fetch_xposedornot(email):
    """Compatibility wrapper: return (status, breaches) only."""
    status, breaches, _ = fetch_xposedornot_full(email)
    return status, breaches


# --------------------------------------------------------------------------
# Infostealer exposure (Hudson Rock Cavalier, free)
# --------------------------------------------------------------------------
HUDSON_EMAIL = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email"
HUDSON_USER = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-username"
HUDSON_CACHE_MAX = 512
_hudson_cache: dict[str, tuple[float, dict]] = {}
_hudson_lock = threading.Lock()


def _hudson_get(key, now):
    with _hudson_lock:
        hit = _hudson_cache.get(key)
        if hit and now - hit[0] < CACHE_TTL:
            return dict(hit[1])
        if hit:
            _hudson_cache.pop(key, None)
    return None


def _hudson_put(key, now, result):
    with _hudson_lock:
        if len(_hudson_cache) >= HUDSON_CACHE_MAX and key not in _hudson_cache:
            expired = [k for k, v in _hudson_cache.items() if now - v[0] >= CACHE_TTL]
            for k in expired:
                _hudson_cache.pop(k, None)
            while len(_hudson_cache) >= HUDSON_CACHE_MAX:
                oldest = min(_hudson_cache.items(), key=lambda item: item[1][0])[0]
                _hudson_cache.pop(oldest, None)
        _hudson_cache[key] = (now, dict(result))


def fetch_hudsonrock(identifier, kind="email"):
    """Return only aggregate stealer metadata (count, dates, families).

    No credentials, IPs or computer names are kept.
    """
    key = kind + ":" + identifier.lower()
    now = time.time()
    hit = _hudson_get(key, now)
    if hit is not None:
        return hit
    url = HUDSON_EMAIL if kind == "email" else HUDSON_USER
    params = {"email": identifier} if kind == "email" else {"username": identifier}
    result = {"status": "clean", "count": 0, "dates": [], "families": [],
              "total_user_services": 0, "total_corporate_services": 0}
    try:
        with requests.get(url, params=params, headers=HEADERS, timeout=15) as response:
            status_code = response.status_code
            data = None
            if status_code == 200:
                try:
                    data = response.json()
                except ValueError:
                    data = None
    except requests.RequestException:
        result["status"] = "error"
        _hudson_put(key, now, result)
        return result
    if status_code == 400:
        # reserved domains (example.com) cannot be searched; not an infection
        result["status"] = "unavailable"
        _hudson_put(key, now, result)
        return result
    if status_code == 429:
        result["status"] = "rate_limited"
        _hudson_put(key, now, result)
        return result
    if status_code != 200 or not isinstance(data, dict):
        result["status"] = "error"
        _hudson_put(key, now, result)
        return result
    raw_stealers = data.get("stealers")
    stealers = [item for item in raw_stealers if isinstance(item, dict)] \
        if isinstance(raw_stealers, list) else []
    if stealers:
        dates, families = [], []
        for item in stealers:
            date = str(item.get("date_compromised") or "")[:10]
            family = _clean(item.get("stealer_family"), 40)
            if date and date not in dates:
                dates.append(date)
            if family and family not in families:
                families.append(family)
        result.update({
            "status": "found",
            "count": len(stealers),
            "dates": sorted(dates, reverse=True)[:10],
            "families": families[:10],
            "total_user_services": max(0, _to_int(data.get("total_user_services"))),
            "total_corporate_services": max(0, _to_int(data.get("total_corporate_services"))),
        })
    _hudson_put(key, now, result)
    return result
