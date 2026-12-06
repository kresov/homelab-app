"""NetBox-style object history: one ChangeLog row per create / update / delete / merge."""
from datetime import date, datetime

from flask import has_request_context, request

from .extensions import db
from .models import ChangeLog, object_type


def snapshot(obj) -> dict:
    """Column values of `obj`, JSON-safe."""
    out = {}
    for col in obj.__table__.columns:
        v = getattr(obj, col.key)
        if isinstance(v, (datetime, date)):
            v = v.isoformat()
        out[col.key] = v
    return out


def _repr(obj) -> str:
    for attr in ("name", "address", "prefix"):
        v = getattr(obj, attr, None)
        if v:
            return str(v)[:255]
    if getattr(obj, "start", None):
        return f"{obj.start}–{obj.end}"
    return f"#{getattr(obj, 'id', '?')}"


def record(actor: str, obj, action: str, before: dict | None, after: dict | None) -> ChangeLog:
    """Add a ChangeLog row to the session (the caller commits). Flushes so `obj.id` is known."""
    if getattr(obj, "id", None) is None:
        db.session.flush()
    row = ChangeLog(
        actor=actor, object_type=object_type(obj), object_id=getattr(obj, "id", None),
        object_repr=_repr(obj), action=action, before=before, after=after,
    )
    if has_request_context():
        row.client_ip = request.remote_addr
        row.user_agent = (request.headers.get("User-Agent") or "")[:255]
    db.session.add(row)
    return row
