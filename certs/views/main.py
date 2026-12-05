from sqlalchemy.exc import SQLAlchemyError
from flask import Blueprint, current_app, render_template, request, url_for

from .. import jobs, queries

bp = Blueprint("main", __name__)

# (group, [(label, endpoint, icon)]). Endpoints of pages that aren't built yet are None and link to "#".
NAV = [
    (None, [("Overview", "main.overview", "home")]),
    ("Inventory", [
        ("Certificates", "inventory.certificates", "cert"),
        ("Installations", "manage.installations", "box"),
        ("Discovery", "manage.discovery", "radar"),
    ]),
    ("Lifecycle", [
        ("Issue", "issue.form", "plus"),
        ("Import", "manage.import_cert", "import"),
        ("Activity", "manage.activity", "clock"),
    ]),
]
SETTINGS = ("Settings", "manage.settings", "gear")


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
    try:
        n = queries.badge_counts(queries.request_now())
        if n["attention"]:
            badges["Overview"] = (n["attention"], "due")
        if n["watched"]:
            badges["Certificates"] = (n["watched"], "muted")
        if n["untrusted"]:
            badges["Installations"] = (n["untrusted"], "warn")
    except SQLAlchemyError:
        pass  # a page must still render when the database is unhappy
    nav_items = [(g, [_item(*i, badges) for i in items]) for g, items in NAV]
    return {"nav_items": nav_items, "nav_settings": _item(*SETTINGS, badges)}


@bp.get("/")
def overview():
    now = queries.request_now()
    return render_template("overview.html", o=queries.overview(now), now=now, job_kinds=queries.JOB_KINDS,
                           stepca=jobs.last_run("stepca-sync"))


@bp.get("/healthz")
def healthz():
    return "ok"
