import os
from pathlib import Path

from flask import Flask
from sqlalchemy.engine import URL
from werkzeug.middleware.proxy_fix import ProxyFix

from .extensions import csrf, db, migrate


def _secret(name, default=None):
    """Read NAME_FILE (a Swarm secret path) if set, else the NAME env var.
    The placeholder value "unset" counts as not configured, so the stack can be deployed
    before every account exists."""
    path = os.environ.get(f"{name}_FILE")
    value = Path(path).read_text().strip() if path else os.environ.get(name, default)
    return None if value in ("unset", "") else value


def _database_uri():
    url = os.environ.get("DATABASE_URL")
    if url:
        return url
    return URL.create(
        "postgresql+psycopg",
        username=os.environ.get("POSTGRES_USER", "ipam"),
        password=_secret("POSTGRES_PASSWORD", ""),
        host=os.environ.get("POSTGRES_HOST", "db"),
        port=int(os.environ.get("POSTGRES_PORT", "5432")),
        database=os.environ.get("POSTGRES_DB", "ipam"),
    ).render_as_string(hide_password=False)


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


def _csrf_failed(_exc):
    from flask import render_template

    return render_template(
        "error.html", title="Form expired",
        message="The security token on that form is missing or no longer valid, so nothing was changed. Go back, reload the page and submit again.",
    ), 400


def create_app(config=None):
    app = Flask(__name__)
    production = os.environ.get("IPAM_ENV") == "production"
    env = os.environ.get

    app.config.update(
        SECRET_KEY=_secret("SECRET_KEY"),
        SQLALCHEMY_DATABASE_URI=_database_uri() if production or env("DATABASE_URL") else "sqlite:///ipam-dev.db",
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        # Swarm's VIP drops idle TCP connections (~15 min) without telling either side, so a pooled connection
        # can be dead when the next request picks it up. Test it first, and never keep one longer than 5 min.
        SQLALCHEMY_ENGINE_OPTIONS={"pool_pre_ping": True, "pool_recycle": 300},
        SESSION_COOKIE_SECURE=production,
        SESSION_COOKIE_NAME="ipam_session",
        SESSION_COOKIE_PATH=env("SESSION_COOKIE_PATH", "/"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        PREFERRED_URL_SCHEME="https" if production else "http",
        MAX_CONTENT_LENGTH=1_048_576,
        WTF_CSRF_TIME_LIMIT=None,
        SITE_URL=env("SITE_URL", "https://homelab.home.vinscak.net/ipam"),
        API_TOKEN=_secret("API_TOKEN"),
        # assets.md, read through the GitHub contents API (read-only fine-grained token)
        GITHUB_REPO=env("GITHUB_REPO", "kresov/homelab-skills"),
        GITHUB_PATH=env("GITHUB_PATH", "Infrastructure/assets.md"),
        GITHUB_REF=env("GITHUB_REF", "main"),
        GITHUB_TOKEN=_secret("GITHUB_TOKEN"),
        # Proxmox API, read-only token
        PROXMOX_URL=env("PROXMOX_URL", "https://10.0.10.11:8006"),
        PROXMOX_TOKEN_ID=env("PROXMOX_TOKEN_ID", "ipam@pve!ipam"),
        PROXMOX_TOKEN=_secret("PROXMOX_TOKEN"),
        PROXMOX_VERIFY_TLS=env("PROXMOX_VERIFY_TLS", "false").lower() in ("1", "true", "yes"),
        # gw-3600 Gaia, read-only user
        GAIA_URL=env("GAIA_URL", "https://10.0.100.1"),
        GAIA_USER=env("GAIA_USER", "ipam"),
        GAIA_PASSWORD=_secret("GAIA_PASSWORD"),
        GAIA_ARP_COMMAND=env("GAIA_ARP_COMMAND", "show-arp"),
        # sweep
        SWEEP_CONCURRENCY=int(env("SWEEP_CONCURRENCY", "32")),
        SWEEP_TIMEOUT=float(env("SWEEP_TIMEOUT", "1")),
        SWEEP_PORTS=[int(p) for p in env("SWEEP_PORTS", "22,53,80,443,445,3389,8006,8080,8443").split(",") if p.strip()],
        BACKUP_DIR=env("BACKUP_DIR", "/backups"),
        # daily digest through the homelab mail relay (empty SMTP_HOST: logged, not sent)
        SMTP_HOST=env("SMTP_HOST", ""),
        SMTP_PORT=int(env("SMTP_PORT", "25")),
        MAIL_FROM=env("MAIL_FROM", "ipam <noreply@vinscak.net>"),
        ALERT_TO=env("ALERT_TO", "kreso@vinscak.net"),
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
    from . import cli
    from .views import api, inventory, ipam, main, manage

    for mod in (main, ipam, inventory, manage, api):
        app.register_blueprint(mod.bp)
    csrf.exempt(api.bp)  # token-authenticated JSON, no browser forms
    cli.register(app)
    from flask_wtf.csrf import CSRFError

    app.register_error_handler(CSRFError, _csrf_failed)
    app.add_template_filter(_local, "local")
    return app
