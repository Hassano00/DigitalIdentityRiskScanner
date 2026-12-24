"""Risk scoring, radar data and recommendations."""


# ----------------------------------------------------------------- scoring --
DATA_WEIGHTS = {
    "Passwords": 40, "Financial data": 30, "Government IDs": 25,
    "Security questions": 20, "Date of birth": 15, "Email addresses": 10,
    "Phone numbers": 10, "Usernames": 5,
}


REUSE_POINTS = {
    "unique": (0, "Every account has its own password"),
    "some": (8, "Some passwords are shared across accounts"),
    "same": (15, "Same password used almost everywhere"),
}


MFA_POINTS = {
    "app": (0, "Two-factor login uses an authenticator app or security key"),
    "sms": (7, "Two-factor login uses SMS only"),
    "none": (15, "Two-factor login is not enabled"),
}


EXPOSURE_POINTS = {
    "public_email": (3, "Email address visible on public profiles"),
    "public_phone": (3, "Phone number visible publicly"),
    "public_social": (3, "Social media profiles are public"),
    "same_username": (3, "Same username used on many sites"),
}


GRAVATAR_POINTS = (3, "A public Gravatar image is linked to this email")


def _clean_exposure(values):
    """Keep only known exposure keys, once each, in stable order."""
    if isinstance(values, str):
        values = [values]
    if not isinstance(values, (list, tuple, set)):
        return []
    out = []
    for value in values:
        if isinstance(value, str) and value in EXPOSURE_POINTS and value not in out:
            out.append(value)
    return out


def compute_risk(status, breaches, reuse, mfa, exposure, gravatar, profiles=None,
                 threat=None, domain_result=None):
    """Return (risk_score, risk_level, risk_factors, footprint_findings).

    ``status`` is "found"/"clean" for an email check and "osint" for a
    username scan, where ``profiles`` is the list of public accounts found.
    ``threat`` holds optional consent-based intel (infostealer + pastes) and
    ``domain_result`` the DNS posture of an email domain.
    """
    profiles = profiles or []
    if status not in ("found", "clean", "osint"):
        return 0, "Not Assessed", [], []
    exposure = _clean_exposure(exposure)

    score, factors, footprint = 0, [], []
    unknown_data = False

    if status == "found":
        exposed = set()
        for breach in breaches:
            data_classes = breach.get("DataClasses")
            if not isinstance(data_classes, (list, tuple, set)):
                unknown_data = True
                continue
            exposed.update(i for i in data_classes if i in DATA_WEIGHTS)

        for item in sorted(exposed, key=lambda i: -DATA_WEIGHTS[i]):
            score += DATA_WEIGHTS[item]
            factors.append(f"Exposed {item}: +{DATA_WEIGHTS[item]}")

        breach_points = min(len(breaches) * 10, 30)
        score += breach_points
        factors.append(
            f"Known breach presence ({len(breaches)} breach"
            f"{'es' if len(breaches) != 1 else ''}): +{breach_points}")

    if status == "osint" and profiles:
        profile_points = min(len(profiles) * 2, 12)
        score += profile_points
        factors.append(
            f"Public profiles found on {len(profiles)} platform"
            f"{'s' if len(profiles) != 1 else ''}: +{profile_points}")
        for profile in profiles:
            footprint.append(f"Public {profile['site']} profile")

    for choice, table in ((reuse, REUSE_POINTS), (mfa, MFA_POINTS)):
        if choice in table:
            points, label = table[choice]
            if points:
                score += points
                factors.append(f"{label}: +{points}")

    if gravatar:
        points, label = GRAVATAR_POINTS
        score += points
        footprint.append(label)
        factors.append(f"{label}: +{points}")
    for key in exposure:
        if key in EXPOSURE_POINTS:
            points, label = EXPOSURE_POINTS[key]
            score += points
            footprint.append(label)
            factors.append(f"{label}: +{points}")

    if threat:
        if (threat.get("infostealer") or {}).get("count", 0) > 0:
            score += 25
            factors.append("Infostealer malware logs found: +25")
            footprint.append("Credentials saved on an infected computer")
        if (threat.get("pastes") or {}).get("count", 0) > 0:
            score += 5
            factors.append("Identifier found in public pastes: +5")
            footprint.append("Mentioned in public pastes")

    if domain_result:
        spf = domain_result.get("spf") or {}
        dmarc = domain_result.get("dmarc") or {}
        if not spf.get("present") or not dmarc.get("present"):
            score += 5
            factors.append("Email domain lacks SPF/DMARC protection: +5")

    score = min(score, 100)
    if unknown_data:
        level = "Incomplete Assessment"
    elif score >= 60:
        level = "High"
    elif score >= 30:
        level = "Moderate"
    else:
        level = "Low"
    return score, level, factors, footprint


def build_radar(status, breaches, reuse, mfa, exposure, gravatar, profiles=None,
                threat=None, domain_result=None):
    """Six 0-100 axes used by the results-page radar chart."""
    profiles = profiles or []
    exposure = _clean_exposure(exposure)
    exposed = set()
    for breach in breaches or []:
        classes = breach.get("DataClasses")
        if isinstance(classes, (list, tuple, set)):
            exposed.update(classes)

    breach_axis = 0
    if status == "found":
        breach_axis = min(100, 30 + len(breaches) * 4 +
                          (20 if "Passwords" in exposed else 0))
    if threat and (threat.get("infostealer") or {}).get("count", 0) > 0:
        breach_axis = min(100, breach_axis + 30)

    sensitivity = min(100, sum(DATA_WEIGHTS.get(item, 0) for item in exposed))

    password_axis = {"some": 45, "same": 80}.get(reuse, 0)
    if "Passwords" in exposed:
        password_axis = min(100, password_axis + 20)

    mfa_axis = {"app": 0, "sms": 45, "none": 85}.get(mfa, 0)

    exposure_axis = 0
    if gravatar:
        exposure_axis += 25
    exposure_axis += 25 * sum(1 for key in exposure if key in EXPOSURE_POINTS)
    exposure_axis += min(30, len(profiles) * 4)
    if threat and (threat.get("pastes") or {}).get("count", 0) > 0:
        exposure_axis += 10
    exposure_axis = min(100, exposure_axis)

    domain_axis = 0
    if domain_result:
        domain_axis = max(0, min(100, 100 - int(domain_result.get("score", 100))))

    # An axis nobody answered or checked is "not assessed", not "safe".
    checked_breaches = status in ("found", "clean")
    return [
        {"label": "Breach history", "value": breach_axis, "assessed": checked_breaches},
        {"label": "Data sensitivity", "value": sensitivity, "assessed": checked_breaches},
        {"label": "Password hygiene", "value": password_axis,
         "assessed": reuse in REUSE_POINTS},
        {"label": "MFA gap", "value": mfa_axis, "assessed": mfa in MFA_POINTS},
        {"label": "Public exposure", "value": exposure_axis, "assessed": True},
        {"label": "Domain security", "value": domain_axis, "assessed": bool(domain_result)},
    ]


def build_recommendations(status, breaches, factors, footprint, profiles=None,
                          threat=None, domain_result=None, reuse=None, mfa=None):
    """Return a list of (icon, text) used by both the web page and the PDF.

    ``reuse`` and ``mfa`` are the cleaned answers stored with the scan. Older
    saved scans without them fall back to the factors they generated.
    """
    profiles = profiles or []
    if status not in ("found", "clean", "osint"):
        return []
    exposed = set()
    for b in breaches:
        classes = b.get("DataClasses")
        if isinstance(classes, (list, tuple, set)):
            exposed.update(classes)
    low = [str(f).lower() for f in (factors or [])]
    if reuse is None:
        reuse_flag = any(
            "passwords are shared across accounts" in f or
            "same password used almost everywhere" in f for f in low)
    else:
        reuse_flag = reuse in ("some", "same")
    if mfa is None:
        mfa_none = any("two-factor login is not enabled" in f for f in low)
        mfa_sms = any("two-factor login uses sms only" in f for f in low)
    else:
        mfa_none = mfa == "none"
        mfa_sms = mfa == "sms"

    recs = []
    if profiles:
        recs.append(("🕵️", "Review the public profiles listed above and remove or hide the accounts you no longer use."))
        recs.append(("👤", "Use a different username for sensitive accounts so that they cannot be linked together."))
    if "Passwords" in exposed:
        recs.append(("🔐", "Change your passwords immediately."))
    if "Passwords" in exposed or reuse_flag:
        recs.append(("🛡️", "Never reuse the same password across websites."))
    if "Email addresses" in exposed:
        recs.append(("📧", "Be careful of phishing emails targeting your address."))
    if "Usernames" in exposed:
        recs.append(("👤", "Review your account usernames and privacy settings."))
    if "Financial data" in exposed:
        recs.append(("💳", "Contact your bank and watch your statements for unusual activity."))
    if footprint:
        recs.append(("🌐", "Review your public profiles and remove contact details you do not need to share."))
    if mfa_none or (mfa is None and status == "found" and not mfa_sms):
        recs.append(("🔒", "Enable two-factor authentication on your accounts."))
    elif mfa_sms:
        recs.append(("🔒", "Upgrade from SMS codes to an authenticator app or security key."))
    if status == "clean" and not profiles and not reuse_flag and not mfa_none and not mfa_sms and not footprint:
        recs.append(("✅", "Keep using strong, unique passwords and enable two-factor authentication."))
    if status == "osint" and not profiles and not reuse_flag and not mfa_none and not mfa_sms:
        recs.append(("✅", "This username was not found on the checked platforms. Keep using a unique username."))
    if threat:
        if (threat.get("infostealer") or {}).get("count", 0) > 0:
            recs.append(("🦠", "Malware logs show this identifier on an infected computer. Scan it with antivirus and change passwords only from a clean device."))
        if (threat.get("pastes") or {}).get("count", 0) > 0:
            recs.append(("📄", "Your identifier appears in public pastes. Avoid password reuse and watch for targeted phishing."))
    if domain_result:
        for rec in (domain_result.get("recommendations") or [])[:3]:
            recs.append(("🌐", f"Email domain ({domain_result.get('domain')}): {rec}"))
    return recs
