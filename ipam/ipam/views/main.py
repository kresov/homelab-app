from flask import Blueprint, current_app, render_template, request, url_for
from sqlalchemy.exc import SQLAlchemyError

from ..extensions import db

bp = Blueprint("main", __name__)

# (group, [(label, endpoint, icon)]). Endpoints that don't exist yet link to "#".
NAV = [
    (None, [("Overview", "main.overview", "home")]),
    ("IPAM", [
        ("Aggregates", "ipam.aggregates", "layers"),
        ("Prefixes", "ipam.prefixes", "grid"),
        ("VLANs", "ipam.vlans", "vlan"),
        ("IP ranges", "ipam.ranges", "range"),
        ("IP addresses", "ipam.addresses", "pin"),
    ]),
    ("Inventory", [
        ("Devices", "inventory.devices", "box"),
        ("Virtual machines", "inventory.vms", "vm"),
    ]),
    ("Discovery", [
        ("Queue", "manage.queue", "radar"),
        ("Sources", "manage.sources", "plug"),
    ]),
    ("Docs", [
        ("Not in docs yet", "manage.not_in_docs", "doc"),
        ("Import log", "manage.imports", "import"),
    ]),
    (None, [("Activity", "manage.activity", "clock")]),
]
SETTINGS = ("API", "api.schema", "code")


def _item(label, endpoint, icon, badges, group=None, active_endpoint=None):
    badge, badge_class = badges.get(label, (None, ""))
    live = endpoint in current_app.view_functions
    return {
        "group": group, "label": label, "icon": icon,
        "url": url_for(endpoint) if live else "#",
        "active": live and active_endpoint == endpoint,
        "badge": badge, "badge_class": badge_class,
    }


def badge_counts() -> dict:
    """Sidebar badges: label -> (count, css class)."""
    from .. import addrstate, queries

    badges = {}
    now = queries.request_now()
    q = addrstate.queue(now, queries.request_infos(now))
    n_queue = len(q["conflict"]) + len(q["seen"]) + len(q["stale"])
    if n_queue:
        badges["Queue"] = (n_queue, "due" if q["conflict"] else "warn")
    n_app = queries.not_in_docs_count()
    if n_app:
        badges["Not in docs yet"] = (n_app, "muted")
    from ..models import DocImport

    imp = DocImport.query.order_by(DocImport.id.desc()).first()
    if imp is not None and imp.ok and imp.stats and imp.stats.get("held"):
        badges["Sources"] = ("!", "warn")
    return badges


def menu_payload(active_endpoint="__request__", with_summary=False) -> dict:
    """The shell menu (see AGENTS.md, "The menu contract"). Never raises: if the database fails the badges and the
    summary are dropped. `active_endpoint` defaults to the current request's; /api/menu passes None. Only /api/menu
    asks for the summary: the overview runs the address-state queue, which pages embedding the menu shouldn't pay for."""
    if active_endpoint == "__request__":
        active_endpoint = request.endpoint
    badges, summary = {}, []
    try:
        badges = badge_counts()
        if with_summary:
            from .. import queries

            t = queries.overview(queries.request_now())["tiles"]
            queue = t["seen"] + t["conflicts"] + t["stale"]
            summary = [{"label": "Queue", "value": queue, "level": "due" if t["conflicts"] else "warn"},
                       {"label": "Conflicts", "value": t["conflicts"], "level": "due"},
                       {"label": "Not in docs", "value": t["not_in_docs"], "level": "muted"}]
    except SQLAlchemyError:
        db.session.rollback()  # a page must still render when the database is unhappy
        if with_summary:
            summary = [{"label": l, "value": None, "level": "muted"} for l in ("Queue", "Conflicts", "Not in docs")]
    items = [_item(label, endpoint, icon, badges, group, active_endpoint)
             for group, entries in NAV for label, endpoint, icon in entries]
    label, endpoint, icon = SETTINGS
    settings = _item(label, endpoint, icon, {}, None, active_endpoint)
    for k in ("group", "badge", "badge_class"):
        settings.pop(k)
    return {"app": "ipam", "items": items, "settings": settings, "summary": summary}


@bp.app_context_processor
def shell_context():
    return {"shell_menu": menu_payload(), "view_functions": current_app.view_functions}


@bp.get("/")
def overview():
    from .. import queries

    return render_template("overview.html", o=queries.overview(queries.request_now()))


@bp.get("/healthz")
def healthz():
    return "ok"
