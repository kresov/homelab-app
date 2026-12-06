"""Helpers shared by the page views."""
from flask import abort, current_app, url_for

from ..extensions import db
from ..models import ChangeLog, TagLink, object_type


def get_or_404(model, oid):
    obj = db.session.get(model, oid)
    if obj is None:
        abort(404)
    return obj


def tags_of(obj) -> list[TagLink]:
    return (TagLink.query.filter_by(object_type=object_type(obj), object_id=obj.id)
            .join(TagLink.tag).order_by("name").all())


def changes_of(obj) -> list[ChangeLog]:
    return (ChangeLog.query.filter_by(object_type=object_type(obj), object_id=obj.id)
            .order_by(ChangeLog.id.desc()).all())


def maybe_url(endpoint, **kw):
    """url_for, or None while the endpoint isn't built."""
    return url_for(endpoint, **kw) if endpoint in current_app.view_functions else None


def obj_url(obj) -> str | None:
    t = object_type(obj)
    ep = {"aggregate": None, "vlan": "ipam.vlan", "prefix": "ipam.prefix", "ip_range": None,
          "ip_address": "ipam.address", "device": "inventory.device", "virtual_machine": "inventory.vm"}.get(t)
    if not ep:
        return None
    key = {"ipam.vlan": "vid", "ipam.prefix": "pid", "ipam.address": "aid",
           "inventory.device": "did", "inventory.vm": "mid"}.get(ep)
    return maybe_url(ep, **{key: obj.id})


def edit_actions(obj) -> list[tuple[str, str, str]]:
    """Header buttons: app objects can be edited and deleted; doc objects only get their app fields."""
    t = object_type(obj)
    out = []
    edit = maybe_url("manage.edit", otype=t, oid=obj.id)
    if edit:
        out.append(("Edit" if obj.source == "app" else "Edit tags & notes", edit, ""))
    if obj.source == "app":
        delete = maybe_url("manage.delete", otype=t, oid=obj.id)
        if delete:
            out.append(("Delete", delete, "danger"))
    return out
