"""Mail through the homelab Postfix relay (no auth), copied from certs. Empty SMTP_HOST means log instead of send.
Never logs message bodies' secrets: the digest holds none, and no credentials exist here."""
import logging
import smtplib
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from flask import current_app

log = logging.getLogger(__name__)


def send(subject: str, text: str, html: str | None, to: str) -> tuple[bool, str]:
    """Returns (ok, reason). Never raises for SMTP/network errors."""
    cfg = current_app.config
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = cfg["MAIL_FROM"]
    msg["To"] = to
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain="vinscak.net")
    msg.set_content(text)
    if html:
        msg.add_alternative(html, subtype="html")
    host = cfg["SMTP_HOST"]
    if not host:
        log.info("mail not sent (SMTP_HOST empty): to=%s subject=%s", to, subject)
        return True, "logged"
    try:
        with smtplib.SMTP(host, cfg["SMTP_PORT"], timeout=10) as smtp:
            smtp.send_message(msg)
    except (OSError, smtplib.SMTPException) as e:
        log.warning("mail to %s failed: %s", to, e)
        return False, f"{type(e).__name__}: {e}"[:500]
    return True, ""
