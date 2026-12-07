"""homelab shell: the sidebar script and stylesheet every app loads, the app registry and the dashboard."""
from pathlib import Path

from flask import Flask

from .registry import load_apps

HERE = Path(__file__).resolve().parent
DEFAULT_APPS_FILE = HERE.parent / "apps.yml"


def create_app(config: dict | None = None) -> Flask:
    # static_folder=None: /shell/* is served by views.py with no-cache + ETag, not Flask's default /static
    app = Flask(__name__, static_folder=None)
    app.config.update(APPS_FILE=str(DEFAULT_APPS_FILE))
    if config:
        app.config.update(config)
    app.config["APPS"] = load_apps(Path(app.config["APPS_FILE"]))

    from . import views
    app.register_blueprint(views.bp)
    views.register_errors(app)
    if not app.config.get("TESTING"):
        from . import launcher
        launcher.ensure_checker()
    return app
