from flask import Blueprint, current_app, render_template, request, url_for
from sqlalchemy.exc import SQLAlchemyError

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


def _item(label, endpoint, icon, badges):
    badge, badge_class = badges.get(label, (None, ""))
    live = endpoint in current_app.view_functions
    return {
        "label": label, "endpoint": endpoint, "icon": icon,
        "url": url_for(endpoint) if live else "#",
        "active": live and request.endpoint == endpoint,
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


@bp.app_context_processor
def nav():
    badges = {}
    try:
        badges = badge_counts()
    except SQLAlchemyError:
        pass  # a page must still render when the database is unhappy
    nav_items = [(g, [_item(*i, badges) for i in items]) for g, items in NAV]
    return {"nav_items": nav_items, "nav_settings": _item(*SETTINGS, badges), "view_functions": current_app.view_functions}


@bp.get("/")
def overview():
    from .. import queries

    return render_template("overview.html", o=queries.overview(queries.request_now()))


@bp.get("/healthz")
def healthz():
    return "ok"
