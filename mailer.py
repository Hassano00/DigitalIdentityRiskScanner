"""Outgoing email."""
import logging
import os
import smtplib
from email.message import EmailMessage

log = logging.getLogger("risk-scanner")


SMTP_HOST = os.environ.get("SMTP_HOST", "")


SMTP_PORT = int(os.environ.get("SMTP_PORT", "587") or 587)


SMTP_USER = os.environ.get("SMTP_USER", "")


SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")


SMTP_FROM = os.environ.get("SMTP_FROM", SMTP_USER or "alerts@localhost")


SMTP_TLS = os.environ.get("SMTP_TLS", "1") not in ("0", "false", "no")


def _send_alert_email(to_address, subject, body):
    """Send one plain-text alert when SMTP is configured; never raise."""
    if not (SMTP_HOST and to_address):
        return False
    try:
        message = EmailMessage()
        message["From"] = SMTP_FROM
        message["To"] = to_address
        message["Subject"] = subject
        message.set_content(body)
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=12) as smtp:
            if SMTP_TLS:
                smtp.starttls()
            if SMTP_USER:
                smtp.login(SMTP_USER, SMTP_PASSWORD)
            smtp.send_message(message)
        return True
    except Exception as exc:  # SMTP is optional in this project
        log.warning("Alert email failed: %s", exc)
        return False
