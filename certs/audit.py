"""Audit trail: who did what, from where. No login, so the client IP and user agent are all we have."""
from flask import has_request_context, request

from .extensions import db
from .models import AuditEvent, Certificate


def record(action: str, certificate: Certificate | None = None, detail: dict | None = None) -> AuditEvent:
    """Add an AuditEvent to the session and flush it; the caller commits (so it lands with the change it describes).

    The IP is `request.remote_addr`, which ProxyFix has already set from X-Forwarded-For. If that is absent
    the raw header's first entry is used. Outside a request both stay empty."""
    ip = ua = None
    if has_request_context():
        ip = request.remote_addr
        if not ip:
            ip = (request.headers.get("X-Forwarded-For", "").split(",")[0].strip()) or None
        ua = request.headers.get("User-Agent")
    event = AuditEvent(
        action=action[:40],
        certificate_id=certificate.id if certificate is not None else None,
        detail=detail,
        client_ip=ip[:45] if ip else None,
        user_agent=ua[:255] if ua else None,
    )
    db.session.add(event)
    db.session.flush()
    return event
