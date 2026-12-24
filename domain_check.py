# -*- coding: utf-8 -*-
"""Email domain security posture: SPF, DMARC, DKIM, MX and DNSSEC.

Everything here uses public DNS only (dnspython + the system resolver), no API
keys and no hard-coded third-party DNS servers. Results are cached in memory
for one hour and the whole lookup is bounded by ``DOMAIN_CHECK_TIMEOUT``.
"""
from __future__ import annotations

import concurrent.futures
import os
import re
import threading
import time

import dns.exception
import dns.flags
import dns.resolver

CACHE_TTL = 3600
CACHE_MAX = 1024
DOMAIN_TIMEOUT = max(2.0, float(os.environ.get("DOMAIN_CHECK_TIMEOUT", "12") or 12))
_cache: dict[str, tuple[float, dict]] = {}
_lock = threading.Lock()

DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+$")

DKIM_SELECTORS = [
    "default", "google", "selector1", "selector2", "k1", "s1", "s2",
    "dkim", "mail", "20230601", "20221208", "20210112", "hs1", "hs2",
    "mandrill", "sendgrid", "amazonses", "mta",
]

SPF_LOOKUP_MECHANISM_RE = re.compile(r"^(?:include:|exists:|redirect=|(?:a|mx|ptr)(?::|/|$))", re.I)
SPF_ALL_RE = re.compile(r"^([+\-~?]?)all$", re.I)


def _txt(name, timeout=6.0):
    try:
        answers = dns.resolver.resolve(name, "TXT", lifetime=max(0.5, timeout))
        return [b"".join(r.strings).decode("utf-8", "replace") for r in answers]
    except (dns.exception.DNSException, OSError, ValueError):
        return []


def _records(name, rtype, timeout=6.0):
    try:
        return [str(r) for r in dns.resolver.resolve(name, rtype, lifetime=max(0.5, timeout))]
    except (dns.exception.DNSException, OSError, ValueError):
        return []


def _ad_flag(domain, timeout=6.0):
    """True when the system resolver returns a validated answer (AD flag).

    The query goes through the locally configured recursive resolver, so the
    scanner neither leaks domains to hard-coded public resolvers nor bypasses
    the host's DNS policy.
    """
    try:
        resolver = dns.resolver.Resolver()
        # Ask for DNSSEC records (EDNS DO bit) so a validating resolver sets
        # the AD flag on domains whose chain of trust checks out.
        resolver.use_edns(0, ednsflags=dns.flags.DO)
        answer = resolver.resolve(domain, "DNSKEY", lifetime=max(0.5, timeout))
        response = getattr(answer, "response", None)
        return bool(response is not None and (response.flags & dns.flags.AD))
    except (dns.exception.DNSException, OSError, ValueError):
        return False


def _analyse_spf(record):
    if not record:
        return {"present": False, "record": "", "qualifier": "", "lookups": 0,
                "strict": False}
    parts = record.split()
    tokens = parts[1:] if parts and parts[0].lower() == "v=spf1" else parts
    lookups = 0
    for token in tokens:
        term = token.lstrip("+-~?").strip()
        if not term or term.lower() in ("v=spf1", "all"):
            continue
        if term.lower().startswith("all") and term.lower() != "all":
            continue
        if SPF_LOOKUP_MECHANISM_RE.match(term):
            lookups += 1
    qualifier = ""
    strict = False
    for token in tokens:
        match = SPF_ALL_RE.match(token)
        if match:
            prefix = match.group(1) or "+"
            qualifier = prefix + "all"
            strict = prefix == "-"
            break
    return {"present": True, "record": record[:250], "qualifier": qualifier,
            "lookups": min(lookups, 50), "strict": strict}


def _parse_tags(record):
    tags = {}
    for part in (record or "").split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        key, value = part.split("=", 1)
        key = key.strip().lower()
        if key and key not in tags:
            tags[key] = value.strip()
    return tags


def _analyse_dmarc(record):
    if not record:
        return {"present": False, "record": "", "policy": ""}
    tags = _parse_tags(record)
    policy = tags.get("p", "").lower()
    if policy not in ("none", "quarantine", "reject"):
        policy = "none"
    return {"present": True, "record": record[:250], "policy": policy}


def _valid_dkim_record(record):
    """A usable DKIM key record needs a non-empty p= key and no wrong version."""
    tags = _parse_tags(record or "")
    version = tags.get("v", "").lower()
    if version and version != "dkim1":
        return False
    public_key = re.sub(r"\s+", "", tags.get("p", ""))
    if not public_key:
        return False
    # p= must look like base64 key material, not arbitrary text.
    return bool(re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", public_key))


def _dkim_selectors(domain, deadline):
    def probe(selector):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        for record in _txt(f"{selector}._domainkey.{domain}", min(3.0, remaining)):
            if _valid_dkim_record(record):
                return selector
        return None

    executor = concurrent.futures.ThreadPoolExecutor(max_workers=6)
    futures = {executor.submit(probe, selector): selector for selector in DKIM_SELECTORS}
    remaining = max(0.1, deadline - time.monotonic())
    done, not_done = concurrent.futures.wait(futures, timeout=remaining)
    found = []
    for future in done:
        try:
            if future.result():
                found.append(futures[future])
        except Exception:
            continue
    for future in not_done:
        future.cancel()
    executor.shutdown(wait=False, cancel_futures=True)
    order = {selector: index for index, selector in enumerate(DKIM_SELECTORS)}
    found.sort(key=lambda selector: order.get(selector, 999))
    return found


def _cache_get(domain, now):
    with _lock:
        hit = _cache.get(domain)
        if hit and now - hit[0] < CACHE_TTL:
            return hit[1]
        if hit:
            _cache.pop(domain, None)
    return None


def _cache_put(domain, now, result):
    with _lock:
        if len(_cache) >= CACHE_MAX and domain not in _cache:
            expired = [key for key, value in _cache.items() if now - value[0] >= CACHE_TTL]
            for key in expired:
                _cache.pop(key, None)
            while len(_cache) >= CACHE_MAX:
                oldest = min(_cache.items(), key=lambda item: item[1][0])[0]
                _cache.pop(oldest, None)
        _cache[domain] = (now, result)


def check_domain(domain):
    """Return a posture dict for a domain, or None if the domain is invalid."""
    domain = (domain or "").lower().strip().rstrip(".")
    if len(domain) > 253 or not DOMAIN_RE.match(domain):
        return None
    now = time.time()
    hit = _cache_get(domain, now)
    if hit is not None:
        return hit

    deadline = time.monotonic() + DOMAIN_TIMEOUT
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=5)
    futures = {
        "mx": executor.submit(_records, domain, "MX", min(6.0, DOMAIN_TIMEOUT)),
        "spf": executor.submit(_txt, domain, min(6.0, DOMAIN_TIMEOUT)),
        "dmarc": executor.submit(_txt, "_dmarc." + domain, min(6.0, DOMAIN_TIMEOUT)),
        "dnskey": executor.submit(_records, domain, "DNSKEY", min(6.0, DOMAIN_TIMEOUT)),
        "dkim": executor.submit(_dkim_selectors, domain, deadline),
    }
    concurrent.futures.wait(futures.values(), timeout=max(0.1, deadline - time.monotonic()))

    def result_of(key, default):
        future = futures.get(key)
        if future is not None and future.done():
            try:
                return future.result()
            except Exception:
                return default
        return default

    mx = result_of("mx", [])
    txt_root = result_of("spf", [])
    txt_dmarc = result_of("dmarc", [])
    dnskey_records = result_of("dnskey", [])
    dkim = result_of("dkim", [])
    executor.shutdown(wait=False, cancel_futures=True)

    spf_records = [t for t in txt_root if t.lower().startswith("v=spf1")]
    spf_raw = spf_records[0] if spf_records else None
    dmarc_raw = next((t for t in txt_dmarc if t.lower().startswith("v=dmarc1")), None)
    spf = _analyse_spf(spf_raw)
    # gmail.com and others publish "redirect=": the real "all" is in the target
    target, hops = spf_raw, 0
    while target and not spf["qualifier"] and hops < 3:
        match = re.search(r"(?:^|\s)redirect=(\S+)", target, re.I)
        if not match:
            break
        hops += 1
        target = next((t for t in _txt(match.group(1), 3.0)
                       if t.lower().startswith("v=spf1")), None)
        if target:
            final = _analyse_spf(target)
            spf["qualifier"], spf["strict"] = final["qualifier"], final["strict"]
    if len(spf_records) > 1:
        spf["multiple"] = len(spf_records)
    dmarc = _analyse_dmarc(dmarc_raw)
    dnskey = bool(dnskey_records)
    remaining = deadline - time.monotonic()
    ad = _ad_flag(domain, min(4.0, remaining)) if dnskey and remaining > 0.5 else False
    dnssec = "validated" if ad else ("signed" if dnskey else "none")
    null_mx = bool(mx) and all(
        record.split()[1].strip(".") == ""
        for record in mx if len(record.split()) > 1)

    score = 100
    recommendations = []
    if not mx or null_mx:
        score -= 20
        recommendations.append("Add MX records so the domain can receive mail (a null MX rejects all mail).")
    if not spf["present"]:
        score -= 25
        recommendations.append("Publish an SPF record (v=spf1 ...) at the domain root.")
    else:
        if spf["qualifier"] == "-all":
            pass
        elif spf["qualifier"] in ("~all", "softfail"):
            score -= 8
            recommendations.append("SPF ends with ~all (softfail); prefer -all once all senders are listed.")
        else:
            score -= 15
            recommendations.append("SPF ends with ?all/+all or has no all mechanism; use -all.")
        if spf["lookups"] > 10:
            score -= 8
            recommendations.append("SPF has more than 10 DNS lookups; flatten includes to avoid PermError.")
        if spf.get("multiple", 0) > 1:
            score -= 15
            recommendations.append("Multiple SPF records cause a permanent error (PermError); keep exactly one.")
    if not dmarc["present"]:
        score -= 25
        recommendations.append("Publish a DMARC record at _dmarc.<domain>.")
    elif dmarc["policy"] == "none":
        score -= 12
        recommendations.append("DMARC policy is p=none (monitor only); move to p=quarantine or p=reject.")
    elif dmarc["policy"] == "quarantine":
        score -= 4
        recommendations.append("DMARC policy is p=quarantine; p=reject gives the strongest protection.")
    if not dkim:
        score -= 15
        recommendations.append("No DKIM selector was found among the common selectors; sign outgoing mail with DKIM.")
    if dnssec == "none":
        score -= 5
        recommendations.append("Domain is not DNSSEC signed; enable DNSSEC at the registrar.")
    elif dnssec == "signed":
        score -= 2
        recommendations.append("DNSSEC is signed but the resolver did not validate it; check the DS record.")

    score = max(0, min(100, score))
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"

    result = {
        "domain": domain,
        "score": score,
        "grade": grade,
        "mx": [record[:120] for record in mx[:4]],
        "null_mx": null_mx,
        "spf": spf,
        "dmarc": dmarc,
        "dkim": dkim[:5],
        "dnssec": dnssec,
        "recommendations": recommendations,
    }
    _cache_put(domain, now, result)
    return result
