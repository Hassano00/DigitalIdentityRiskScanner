"""PDF report (English and Arabic)."""
import io
import os
import re
from xml.sax.saxutils import escape
from flask import g
from i18n import translate
from scoring import DATA_WEIGHTS
from scoring import build_recommendations

try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    HAS_PDF = True
except ImportError:  # pip install reportlab
    HAS_PDF = False


try:
    import arabic_reshaper
    from bidi.algorithm import get_display
    HAS_ARABIC_SHAPING = True
except ImportError:  # optional: graceful fallback
    HAS_ARABIC_SHAPING = False


BASE_DIR = os.path.dirname(os.path.abspath(__file__))


FONT_REGULAR = "Helvetica"


FONT_BOLD = "Helvetica-Bold"


FONTS_DIR = os.path.join(BASE_DIR, "static", "fonts")


if HAS_PDF:
    try:
        pdfmetrics.registerFont(TTFont("DejaVuSans", os.path.join(FONTS_DIR, "DejaVuSans.ttf")))
        pdfmetrics.registerFont(TTFont("DejaVuSans-Bold", os.path.join(FONTS_DIR, "DejaVuSans-Bold.ttf")))
        pdfmetrics.registerFontFamily("DejaVuSans", normal="DejaVuSans",
                                      bold="DejaVuSans-Bold", italic="DejaVuSans",
                                      boldItalic="DejaVuSans-Bold")
        FONT_REGULAR, FONT_BOLD = "DejaVuSans", "DejaVuSans-Bold"
    except Exception:  # font files missing -> built-in fonts still work for Latin
        FONT_REGULAR, FONT_BOLD = "Helvetica", "Helvetica-Bold"


TOP_BREACHES = 10


# their DNS settings are the provider's job, not the user's
PUBLIC_PROVIDERS = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com",
                    "msn.com", "yahoo.com", "icloud.com", "me.com", "aol.com",
                    "proton.me", "protonmail.com"}


def _own_domain(domain_result):
    if domain_result and domain_result.get("domain") in PUBLIC_PROVIDERS:
        return None
    return domain_result


def _worst_first(breaches):
    """Most sensitive data first, then the most recent."""
    return sorted(breaches or [], key=lambda b: (
        sum(DATA_WEIGHTS.get(x, 0) for x in b.get("DataClasses") or []),
        str(b.get("BreachDate") or "")), reverse=True)


# --------------------------------------------------------------- PDF report --
LEVEL_COLORS = {"Low": "#28a745", "Moderate": "#d89b00", "High": "#d63a3a"}


def build_pdf_ar(d, scan_id):
    """Right-to-left Arabic report. Lines are wrapped before bidi reordering."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=2*cm, rightMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm, title="Risk Report")
    width = A4[0] - 4*cm - 12
    story = []

    def add(text, size=10, bold=False):
        font = FONT_BOLD if bold else FONT_REGULAR
        lines, line = [], ""
        for word in str(text).split():
            trial = f"{line} {word}".strip()
            if line and pdfmetrics.stringWidth(arabic_reshaper.reshape(trial), font, size) > width:
                lines.append(line)
                line = word
            else:
                line = trial
        lines.append(line)
        html = "<br/>".join(escape(get_display(arabic_reshaper.reshape(x), base_dir="R"))
                            for x in lines)
        story.append(Paragraph(html, ParagraphStyle(
            "ar", fontName=font, fontSize=size, leading=size * 1.6,
            alignment=2, spaceAfter=3)))

    def heading(text):
        story.append(Spacer(1, 8))
        add(text, 13, True)

    def tr(text):
        return translate_dynamic(text)

    add("تقرير مخاطر الهوية الرقمية", 18, True)
    add(f"تقرير عن: {d['identifier']}")
    add(f"تاريخ الإنشاء: {d['created_at']} UTC — رقم التقرير: {scan_id}", 8)
    levels = {"Low": "منخفضة", "Moderate": "متوسطة", "High": "مرتفعة",
              "Incomplete Assessment": "تقييم غير مكتمل", "Not Assessed": "لم يتم التقييم"}
    add(f"درجة الخطورة: {d['risk_score']} من 100 — "
        f"{levels.get(d['risk_level'], d['risk_level'])}", 15, True)
    heading("تفاصيل الدرجة")
    for item in d["risk_factors"] or ["لا توجد عوامل خطورة."]:
        add(f"• {tr(item)}")
    if d.get("profiles"):
        heading(f"الحسابات العامة ({len(d['profiles'])})")
        for p in d["profiles"]:
            add(f"• {p.get('site', '')}: {p.get('url', '')}")
    else:
        heading(f"التسريبات المكتشفة ({len(d.get('breaches') or [])})")
        for b in _worst_first(d.get("breaches"))[:TOP_BREACHES]:
            add(f"{b.get('Name') or '?'} {b.get('BreachDate') or ''}", 10, True)
            add("البيانات المكشوفة: " + "، ".join(
                tr(x) for x in b.get("DataClasses") or []), 9)
            extra = []
            if b.get("Records"):
                extra.append(f"عدد السجلات: {b['Records']}")
            if b.get("Industry"):
                extra.append(f"القطاع: {b['Industry']}")
            if b.get("PasswordRisk"):
                extra.append(f"خطورة كلمة المرور: {tr(b['PasswordRisk'])}")
            if isinstance(b.get("Verified"), bool):
                extra.append("اختراق موثّق" if b["Verified"] else "اختراق غير موثّق")
            if extra:
                add(" | ".join(extra), 8)
            if b.get("Description"):
                add(b["Description"], 8)
        more = len(d.get("breaches") or []) - TOP_BREACHES
        if more > 0:
            add(f"و{more} تسريبًا آخر. القائمة الكاملة في صفحة النتائج.", 9)
    domain = _own_domain(d.get("domain"))
    if domain:
        heading("أمان نطاق البريد")
        add(f"{domain.get('domain')}: التقدير {domain.get('grade')} ({domain.get('score')}/100)")
    threat = d.get("threat") or {}
    if threat:
        heading("البرمجيات السارقة والنصوص المنشورة")
        for key, label in (("infostealer", "سجلات البرمجيات السارقة"),
                           ("pastes", "النصوص المنشورة")):
            add(f"{label}: {(threat.get(key) or {}).get('count', 0)}")
    heading("التوصيات")
    for _, rec in build_recommendations(
            d["status"], d.get("breaches", []), d["risk_factors"], d["footprint"],
            d.get("profiles") or [], threat=d.get("threat"), domain_result=domain,
            reuse=d.get("reuse"), mfa=d.get("mfa")):
        add(f"• {tr(rec)}")
    story.append(Spacer(1, 12))
    add("التقرير يعتمد على بيانات تسريبات عامة، وهو مؤشر للمخاطر وليس ضمانًا للأمان."
        " الدرجة تقديرية وقد توجد نتائج خاطئة أو ناقصة.", 8)
    doc.build(story)
    return buf.getvalue()


def build_pdf(d, scan_id):
    if (getattr(g, "lang", "en") == "ar" and HAS_ARABIC_SHAPING
            and FONT_REGULAR == "DejaVuSans"):
        return build_pdf_ar(d, scan_id)
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=2*cm, rightMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm,
                            title="Digital Identity Risk Report")
    ss = getSampleStyleSheet()
    body = ParagraphStyle("b", parent=ss["BodyText"], fontSize=10, leading=14)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], textColor=colors.HexColor("#0a6fb8"),
                        spaceBefore=14, spaceAfter=6)
    small = ParagraphStyle("s", parent=body, fontSize=8, textColor=colors.grey)
    P = lambda t, st=body: Paragraph(escape(str(t)), st)

    level_color = colors.HexColor(LEVEL_COLORS.get(d["risk_level"], "#6b7280"))
    story = [
        Paragraph("Digital Identity Risk Report", ParagraphStyle(
            "t", parent=ss["Title"], textColor=colors.HexColor("#0a6fb8"))),
        P(f"Report for: {d['identifier']}"),
        P(f"Generated: {d['created_at']} UTC   |   Report ID: {scan_id}", small),
    ]
    if d.get("source"):
        label = "Breach data source" if d.get("scan_type") != "username" else "Check performed"
        story.append(P(f"{label}: {d['source']}", small))
    story.append(Spacer(1, 14))

    big = ParagraphStyle("big", parent=body, fontSize=12, leading=34, leftIndent=10)
    score_tbl = Table(
        [[Paragraph(f"<font size=26><b>{d['risk_score']}</b></font> / 100", big),
          Paragraph(f"<font size=16 color='{level_color.hexval()}'><b>"
                    f"{escape(d['risk_level'])}</b></font>", big)]],
        colWidths=[6*cm, 11*cm])
    score_tbl.setStyle(TableStyle([
        ("BOX", (0, 0), (-1, -1), 1, level_color),
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f4f8fc")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 12), ("BOTTOMPADDING", (0, 0), (-1, -1), 12)]))
    story.append(score_tbl)

    story.append(Paragraph("Score breakdown", h2))
    if d["risk_factors"]:
        story += [P(f"• {f}") for f in d["risk_factors"]]
    else:
        story.append(P("No risk factors were found."))

    profiles = d.get("profiles") or []
    if profiles:
        story.append(Paragraph(f"Public profiles found ({len(profiles)})", h2))
        for p in profiles:
            story.append(P(f"• {p.get('site', '')} ({p.get('category', '')}): {p.get('url', '')}"))
        checked, failed = d.get("sites_checked", 0), d.get("sites_failed", 0)
        if checked:
            note = f"{checked} platforms were checked."
            if failed:
                note += f" {failed} could not be reached and were not counted as missing."
            story.append(P(note, small))
    else:
        story.append(Paragraph(f"Detected breaches ({len(d['breaches'])})", h2))
        if d["breaches"]:
            for b in _worst_first(d["breaches"])[:TOP_BREACHES]:
                line = b.get("Name") or "Unknown"
                if b.get("Domain"):
                    line += f"  ({b['Domain']})"
                if b.get("BreachDate"):
                    line += f"  - {b['BreachDate']}"
                story.append(P(line, ParagraphStyle("bn", parent=body, fontName=FONT_BOLD)))
                exposed = ", ".join(b.get("DataClasses") or []) or "details unavailable"
                story.append(P(f"Exposed data: {exposed}", small))
                extra = []
                if b.get("Records"):
                    extra.append(f"Affected records: {b['Records']:,}")
                if b.get("Industry"):
                    extra.append(f"Industry: {b['Industry']}")
                if b.get("PasswordRisk"):
                    extra.append(f"Password risk: {b['PasswordRisk']}")
                if isinstance(b.get("Verified"), bool):
                    extra.append("Verified breach" if b["Verified"] else "Unverified breach")
                if extra:
                    story.append(P(" | ".join(extra), small))
                if b.get("Description"):
                    story.append(P(b["Description"], small))
                story.append(Spacer(1, 4))
            if len(d["breaches"]) > TOP_BREACHES:
                story.append(P(f"And {len(d['breaches']) - TOP_BREACHES} more. "
                               "See the results page for the full list.", small))
        else:
            story.append(P("No breaches found."))

    analytics = d.get("analytics") or {}
    if analytics:
        story.append(Paragraph("Breach analytics", h2))
        timeline = analytics.get("timeline") or []
        nonzero = [t for t in timeline if t.get("count")]
        if nonzero:
            story.append(P("Breaches by year: " + ", ".join(
                f"{t['year']}: {t['count']}" for t in nonzero)))
        exposed_types = analytics.get("exposed_data") or []
        if exposed_types:
            story.append(P("Exposed data types: " + ", ".join(
                f"{t['name']} ({t['value']})" for t in exposed_types[:10])))
        industries = analytics.get("industries") or []
        if industries:
            story.append(P("Industries affected: " + ", ".join(
                f"{t['name']} ({t['value']})" for t in industries[:8])))
        strength = analytics.get("password_strength") or {}
        if strength:
            story.append(P("Password strength in leaks: " + ", ".join(
                f"{k}: {v}" for k, v in strength.items())))

    domain_result = _own_domain(d.get("domain"))
    if domain_result:
        story.append(Paragraph("Email domain security", h2))
        story.append(P(f"Domain: {domain_result.get('domain')}   Grade: "
                       f"{domain_result.get('grade')} ({domain_result.get('score')}/100)"))
        spf, dmarc = domain_result.get("spf") or {}, domain_result.get("dmarc") or {}
        story.append(P(
            f"SPF: {'yes' if spf.get('present') else 'missing'}"
            f" ({spf.get('qualifier') or 'n/a'})   |   "
            f"DMARC: {'yes, p=' + str(dmarc.get('policy')) if dmarc.get('present') else 'missing'}   |   "
            f"DKIM selectors: {', '.join(domain_result.get('dkim') or []) or 'none found'}   |   "
            f"DNSSEC: {domain_result.get('dnssec')}", small))
        for rec in (domain_result.get("recommendations") or [])[:5]:
            story.append(P(f"• {rec}", small))

    threat = d.get("threat")
    if threat:
        story.append(Paragraph("Infostealer and paste exposure", h2))
        hs = threat.get("infostealer") or {}
        if hs.get("count", 0) > 0:
            line = (f"Infostealer logs: {hs['count']} record(s) found in malware logs"
                    f" ({', '.join(hs.get('families') or []) or 'family unknown'})")
            if hs.get("dates"):
                line += f"; latest: {', '.join(hs['dates'][:3])}"
            story.append(P(line))
        elif hs.get("status") == "clean":
            story.append(P("Infostealer logs: no records found."))
        else:
            story.append(P(f"Infostealer check: {hs.get('status', 'unavailable')}."))
        pastes = threat.get("pastes") or {}
        if pastes.get("count", 0) > 0:
            story.append(P(f"Public pastes: {pastes['count']} paste(s) mention this identifier"
                           f" ({pastes.get('domains') or 'domains unknown'})."))
        else:
            story.append(P("Public pastes: none found."))

    story.append(Paragraph("Digital footprint", h2))
    story += [P(f"• {f}") for f in d["footprint"]] or []
    if not d["footprint"]:
        story.append(P("No public footprint indicators found."))

    story.append(Paragraph("Recommendations", h2))
    recs = build_recommendations(d["status"], d["breaches"], d["risk_factors"],
                                 d["footprint"], profiles, threat=threat,
                                 domain_result=domain_result,
                                 reuse=d.get("reuse"), mfa=d.get("mfa"))
    story += [P(f"{i}. {t}") for i, (_, t) in enumerate(recs, 1)]

    story += [Spacer(1, 18), P(
        "This report is based on public breach records and the answers provided. "
        "It is an indication of risk, not a guarantee of safety. The score is a "
        "heuristic, and public-profile (OSINT) results can contain false positives "
        "or misses.", small)]
    doc.build(story)
    return buf.getvalue()


_DYNAMIC_AR = [
    (r"Exposed (.+): \+(\d+)", "بيانات مكشوفة ({0}): +{1}"),
    (r"Known breach presence \((\d+) breach(?:es)?\): \+(\d+)", "الظهور في تسريبات معروفة ({0}): +{1}"),
    (r"Public profiles found on (\d+) platforms?: \+(\d+)", "حسابات عامة على {0} منصة: +{1}"),
    (r"Public (.+) profile", "حساب عام على {0}"),
    (r"Done: (.+) \(user #(\d+)\)\.", "تم: {0} (مستخدم رقم {1})."),
    (r"Baseline: (\d+) breach\(es\) and (\d+) public profile\(s\)\.",
     "الأساس: {0} اختراق/اختراقات و{1} ملف/ملفات عامة."),
    (r"New since the last check: (.+)", "الجديد منذ آخر فحص: {0}"),
    (r"(.+): \+(\d+)", "{0}: +{1}"),
]


def translate_dynamic(text):
    """Translate generated sentences (risk factors, footprint, advice)."""
    text, lang = str(text), getattr(g, "lang", "en")
    if lang != "ar":
        return text
    if translate(text, lang) != text:
        return translate(text, lang)
    for pattern, template in _DYNAMIC_AR:
        match = re.fullmatch(pattern, text)
        if match:
            return template.format(*(translate(part, lang) for part in match.groups()))
    return text
