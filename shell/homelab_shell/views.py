"""Routes: the dashboard, /healthz, the /shell/* assets (no-cache + ETag), the launcher's status and icons,
and a JSON 404 for everything else."""
import hashlib
import json

from flask import Blueprint, Response, current_app, jsonify, render_template, request, send_from_directory
from werkzeug.exceptions import HTTPException, NotFound

from . import launcher

bp = Blueprint("shell", __name__)


def _revalidate(resp: Response) -> Response:
    # every page load revalidates, so a shell deploy shows up without version strings in the apps
    resp.headers["Cache-Control"] = "no-cache"
    return resp


def _static_dir() -> str:
    return current_app.root_path + "/static"


@bp.get("/")
def dashboard():
    return render_template("index.html", apps=current_app.config["APPS"], sections=launcher.sections(),
                           total=len(launcher.APPS))


@bp.get("/shell/api/status")
def launcher_status():
    resp = jsonify(launcher.status())
    resp.headers["Cache-Control"] = "no-store"
    return resp


@bp.get("/shell/icons/<name>")
def icons(name):
    if not name.endswith(".svg") or "/" in name or "\\" in name:
        raise NotFound()
    resp = send_from_directory(_static_dir() + "/icons", name, mimetype="image/svg+xml")
    resp.headers["Cache-Control"] = "public, max-age=86400"
    # third-party logos: never let one run script if opened directly
    resp.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; sandbox"
    return resp


@bp.get("/healthz")
def healthz():
    return Response("ok", mimetype="text/plain")


@bp.get("/shell/apps.json")
def apps_json():
    return _revalidate(jsonify(current_app.config["APPS"]))


@bp.get("/shell/shell.js")
def shell_js():
    with open(_static_dir() + "/shell.js", encoding="utf-8") as f:
        body = "window.HOMELAB_APPS = " + json.dumps(current_app.config["APPS"]) + ";\n" + f.read()
    resp = Response(body, mimetype="text/javascript")
    resp.set_etag(hashlib.sha256(body.encode("utf-8")).hexdigest())
    return _revalidate(resp.make_conditional(request))


@bp.get("/shell/dashboard.js")
def dashboard_js():
    return _revalidate(send_from_directory(_static_dir(), "dashboard.js", mimetype="text/javascript"))


@bp.get("/shell/shell.css")
def shell_css():
    return _revalidate(send_from_directory(_static_dir(), "shell.css", mimetype="text/css"))


@bp.get("/shell/fonts/<path:name>")
def fonts(name):
    if not name.endswith(".woff2"):
        raise NotFound()
    return _revalidate(send_from_directory(_static_dir() + "/fonts", name))


def register_errors(app):
    @app.errorhandler(HTTPException)
    def http_error(e: HTTPException):
        # the shell answers every path no app claims; a JSON error keeps a misrouted API call from failing quietly
        msg = "not found" if e.code == 404 else (e.name or "error").lower()
        return jsonify(error=msg), e.code
