from sqlalchemy.exc import SQLAlchemyError
from flask import Blueprint, current_app, jsonify, render_template, request, url_for

from .. import jobs, queries
from ..extensions import csrf, db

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


def _item(label, endpoint, icon, badges, group=None, active_endpoint=None):
    badge, badge_class = badges.get(label, (None, ""))
    live = endpoint in current_app.view_functions
    return {
        "group": group, "label": label, "icon": icon,
        "url": url_for(endpoint) if live else "#",
        "active": live and active_endpoint == endpoint,
        "badge": badge, "badge_class": badge_class,
    }


def menu_payload(active_endpoint="__request__", with_summary=False) -> dict:
    """The shell menu (see AGENTS.md, "The menu contract"). Never raises: if the database fails the badges and the
    summary values are dropped. `active_endpoint` defaults to the current request's; /api/menu passes None. Only
    /api/menu asks for the summary: pages embed the menu with an empty one and don't pay for the overview query."""
    if active_endpoint == "__request__":
        active_endpoint = request.endpoint
    none_summary = [("Expiring", None, "muted"), ("Expired", None, "muted"), ("Untrusted", None, "muted")]
    badges, summary = {}, none_summary if with_summary else []
    try:
        now = queries.request_now()
        n = queries.badge_counts(now)
        if n["attention"]:
            badges["Overview"] = (n["attention"], "due")
        if n["watched"]:
            badges["Certificates"] = (n["watched"], "muted")
        if n["untrusted"]:
            badges["Installations"] = (n["untrusted"], "warn")
        if with_summary:
            t = queries.overview(now)["tiles"]
            summary = [("Expiring", t["expiring"], "warn"), ("Expired", t["expired"], "due"),
                       ("Untrusted", t["untrusted"], "warn")]
    except SQLAlchemyError:
        db.session.rollback()  # a page must still render when the database is unhappy
    items = [_item(label, endpoint, icon, badges, group, active_endpoint)
             for group, entries in NAV for label, endpoint, icon in entries]
    label, endpoint, icon = SETTINGS
    settings = _item(label, endpoint, icon, {}, None, active_endpoint)
    for k in ("group", "badge", "badge_class"):
        settings.pop(k)
    return {"app": "certs", "items": items, "settings": settings,
            "summary": [{"label": l, "value": v, "level": lv} for l, v, lv in summary]}


@bp.app_context_processor
def shell_context():
    return {"shell_menu": menu_payload()}


@csrf.exempt
@bp.get("/api/menu")
def api_menu():
    return jsonify(menu_payload(None, with_summary=True))


@bp.get("/")
def overview():
    now = queries.request_now()
    return render_template("overview.html", o=queries.overview(now), now=now, job_kinds=queries.JOB_KINDS,
                           stepca=jobs.last_run("stepca-sync"))


@bp.get("/healthz")
def healthz():
    return "ok"
