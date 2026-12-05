from flask import Blueprint, current_app, render_template, request, url_for

bp = Blueprint("main", __name__)

# (group, [(label, endpoint, icon)]). Endpoints of pages that aren't built yet are None and link to "#".
NAV = [
    (None, [("Overview", "main.overview", "home")]),
    ("Inventory", [
        ("Certificates", None, "cert"),
        ("Installations", None, "box"),
        ("Discovery", None, "radar"),
    ]),
    ("Lifecycle", [
        ("Issue", None, "plus"),
        ("Import", None, "import"),
        ("Activity", None, "clock"),
    ]),
]
SETTINGS = ("Settings", None, "gear")


def _item(label, endpoint, icon, badges):
    badge, badge_class = badges.get(label, (None, ""))
    live = endpoint in current_app.view_functions
    return {
        "label": label, "endpoint": endpoint, "icon": icon,
        "url": url_for(endpoint) if live else "#",
        "active": live and request.endpoint == endpoint,
        "badge": badge, "badge_class": badge_class,
    }


@bp.app_context_processor
def nav():
    """Sidebar data. `badges` maps a label to (count, css class); later tasks fill it in."""
    badges = {}
    nav_items = [(g, [_item(*i, badges) for i in items]) for g, items in NAV]
    return {"nav_items": nav_items, "nav_settings": _item(*SETTINGS, badges)}


@bp.get("/")
def overview():
    return render_template("overview.html")


@bp.get("/healthz")
def healthz():
    return "ok"
