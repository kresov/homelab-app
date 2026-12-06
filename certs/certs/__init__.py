import os
from pathlib import Path

from flask import Flask
from sqlalchemy.engine import URL
from werkzeug.middleware.proxy_fix import ProxyFix

from .extensions import csrf, db, migrate

BUNDLED_ROOT = Path(__file__).resolve().parent / "static" / "root_ca.crt"


def _secret(name, default=None):
    """Read NAME_FILE (a Swarm secret path) if set, else the NAME env var."""
    path = os.environ.get(f"{name}_FILE")
    if path:
        return Path(path).read_text().strip()
    return os.environ.get(name, default)


def _database_uri():
    url = os.environ.get("DATABASE_URL")
    if url:
        return url
    return URL.create(
        "postgresql+psycopg",
        username=os.environ.get("POSTGRES_USER", "certs"),
        password=_secret("POSTGRES_PASSWORD", ""),
        host=os.environ.get("POSTGRES_HOST", "db"),
        port=int(os.environ.get("POSTGRES_PORT", "5432")),
        database=os.environ.get("POSTGRES_DB", "certs"),
    ).render_as_string(hide_password=False)


def _days(when):
    """Whole days from now until `when` (naive UTC); negative once it has passed."""
    from .models import utcnow

    return int((when - utcnow()).total_seconds() // 86400)


def _local(when, fmt="%d.%m.%Y %H:%M"):
    """Naive-UTC datetime in the app's timezone (Europe/Zagreb)."""
    if when is None:
        return "—"
    from datetime import timezone
    from zoneinfo import ZoneInfo

    try:
        tz = ZoneInfo(os.environ.get("TZ") or "Europe/Zagreb")
    except Exception:  # noqa: BLE001 - no tzdata: show UTC rather than fail
        tz = timezone.utc
    return when.replace(tzinfo=timezone.utc).astimezone(tz).strftime(fmt)


def _too_large(_exc):
    from flask import render_template

    return render_template(
        "error.html", title="Upload too large", message="That upload is larger than the 1 MB limit. A certificate is a few kilobytes: check you chose the right file."
    ), 413


def _csrf_failed(_exc):
    from flask import render_template

    return render_template(
        "error.html", title="Form expired",
        message="The security token on that form is missing or no longer valid, so nothing was changed. Go back, reload the page and submit again.",
    ), 400


def create_app(config=None):
    app = Flask(__name__)
    production = os.environ.get("CERTS_ENV") == "production"
    env = os.environ.get

    app.config.update(
        SECRET_KEY=_secret("SECRET_KEY"),
        SQLALCHEMY_DATABASE_URI=_database_uri() if production or env("DATABASE_URL") else "sqlite:///certs-dev.db",
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        # Swarm's VIP drops idle TCP connections (~15 min) without telling either side, so a pooled connection
        # can be dead when the next request picks it up. Test it first, and never keep one longer than 5 min.
        SQLALCHEMY_ENGINE_OPTIONS={"pool_pre_ping": True, "pool_recycle": 300},
        SESSION_COOKIE_SECURE=production,
        SESSION_COOKIE_NAME="certs_session",
        SESSION_COOKIE_PATH=env("SESSION_COOKIE_PATH", "/"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        PREFERRED_URL_SCHEME="https" if production else "http",
        MAX_CONTENT_LENGTH=1_048_576,
        WTF_CSRF_TIME_LIMIT=None,  # the token lasts as long as the session, so a long-open Issue form still posts
        SITE_URL=env("SITE_URL", "https://homelab.home.vinscak.net/certs"),
        # step-ca: API verified against the bundled root, read-only DB role, provisioner for issuing
        STEPCA_URL=env("STEPCA_URL", "https://ca.home.vinscak.net:9000"),
        STEPCA_ROOT=env("STEPCA_ROOT", str(BUNDLED_ROOT)),
        STEPCA_DB_HOST=env("STEPCA_DB_HOST", "10.0.100.21"),
        STEPCA_DB_NAME=env("STEPCA_DB_NAME", "stepca"),
        STEPCA_DB_USER=env("STEPCA_DB_USER", "certs_ro"),
        STEPCA_DB_PASSWORD=_secret("STEPCA_DB_PASSWORD"),
        STEPCA_PROVISIONER=env("STEPCA_PROVISIONER", "certs-app"),
        STEPCA_ACME_PROVISIONER=env("STEPCA_ACME_PROVISIONER", "acme"),
        ISSUING_CA_NOT_AFTER=env("ISSUING_CA_NOT_AFTER", "2031-10-28"),
        TRAEFIK_IPS=env("TRAEFIK_IPS", "10.0.100.40,10.0.200.40"),
        STEPCA_PROVISIONER_PASSWORD=_secret("STEPCA_PROVISIONER_PASSWORD"),
        # mail through the homelab Postfix relay; empty host = log instead of send
        SMTP_HOST=env("SMTP_HOST", ""),
        SMTP_PORT=int(env("SMTP_PORT", "25")),
        MAIL_FROM=env("MAIL_FROM", "certs <noreply@vinscak.net>"),
        ALERT_TO=env("ALERT_TO", "kreso@vinscak.net"),
        DIGEST_HOUR=int(env("DIGEST_HOUR", "7")),
        # scanner
        SCAN_CONCURRENCY=int(env("SCAN_CONCURRENCY", "32")),
        SCAN_CONNECT_TIMEOUT=float(env("SCAN_CONNECT_TIMEOUT", "1")),
        SCAN_HANDSHAKE_TIMEOUT=float(env("SCAN_HANDSHAKE_TIMEOUT", "3")),
        BACKUP_DIR=env("BACKUP_DIR", "/backup"),
    )
    if config:
        app.config.update(config)
    if production and not app.config["SECRET_KEY"]:
        raise RuntimeError("SECRET_KEY / SECRET_KEY_FILE is required in production")
    if not app.config["SECRET_KEY"]:
        app.config["SECRET_KEY"] = "dev-only-not-secret"

    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

    db.init_app(app)
    migrate.init_app(app, db, directory=str(Path(__file__).resolve().parents[1] / "migrations"))
    csrf.init_app(app)

    from . import models  # noqa: F401  (register tables with SQLAlchemy)
    from .views import inventory, issue, main, manage

    app.register_blueprint(main.bp)
    app.register_blueprint(inventory.bp)
    app.register_blueprint(manage.bp)
    app.register_blueprint(issue.bp)
    from . import cli

    cli.register(app)
    app.register_error_handler(413, _too_large)
    from flask_wtf.csrf import CSRFError

    app.register_error_handler(CSRFError, _csrf_failed)
    app.add_template_filter(_days, "days")
    app.add_template_filter(_local, "local")
    return app
