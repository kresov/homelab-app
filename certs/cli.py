"""flask CLI commands: each prints a one-line summary and exits non-zero on a failed job."""
import sys
from pathlib import Path

import click
from flask import current_app

from .extensions import db


def _summary(run) -> None:
    """Print one line for a JobRun and exit 1 if it failed."""
    if run.ok:
        click.echo(f"{run.kind}: ok {run.stats or {}}")
        return
    click.echo(f"{run.kind}: failed: {run.message}", err=True)
    sys.exit(1)


def register(app) -> None:
    @app.cli.command("worker")
    def worker_cmd():
        """Run the background worker (scans, sync, digest, backup) until SIGTERM."""
        from . import worker

        worker.run_forever()

    @app.cli.command("sync-stepca")
    def sync_stepca_cmd():
        """Read step-ca's database (read-only) into the inventory."""
        from . import stepca_db

        _summary(stepca_db.sync())

    @app.cli.command("scan")
    @click.option("--target", "target_id", type=int, help="Scan one target by id.")
    @click.option("--host", help="Probe one HOST or HOST:PORT ad hoc (no target is saved).")
    @click.option("--kind", type=click.Choice(["hosts", "sweep"]), default="hosts", show_default=True)
    def scan_cmd(target_id, host, kind):
        """Run a scan now."""
        from . import scanner
        from .models import Target, utcnow

        if host is not None:
            name, _, port = host.partition(":")
            if not name or (port and not port.isdigit()):
                raise click.BadParameter("expected HOST or HOST:PORT", param_hint="--host")
            t = Target(kind="host", value=name, ports=[int(port)] if port else None)
            stats = scanner.scan_target(t, utcnow())
            click.echo(f"scan-host: {stats}")
            if stats["errors"]:
                sys.exit(1)
            return
        if target_id is not None:
            if db.session.get(Target, target_id) is None:
                click.echo(f"scan: no target with id {target_id}", err=True)
                sys.exit(1)
        _summary(scanner.scan(kind, target_id))

    @app.cli.command("send-digest")
    @click.option("--dry-run", is_flag=True, help="Print the digest, send nothing, record nothing.")
    @click.option("--force", is_flag=True, help="Send even before DIGEST_HOUR or if already sent today.")
    def send_digest_cmd(dry_run, force):
        """Send the daily expiry digest."""
        from . import alerts
        from .models import utcnow

        result = alerts.maybe_send_digest(utcnow(), force=force or dry_run, dry_run=dry_run)
        if dry_run:
            click.echo("dry run: nothing sent")
            click.echo(result)
        elif result is None:
            click.echo("digest: skipped (not due, or already sent today)")
        else:
            click.echo(f"digest: {result.items} item(s), sent={bool(result.sent)}")

    @app.cli.command("import-cert")
    @click.argument("file", type=click.Path(exists=True, dir_okay=False))
    @click.option("--password-file", type=click.Path(exists=True, dir_okay=False), help="File holding a .p12 password.")
    def import_cert_cmd(file, password_file):
        """Import certificates from a PEM, DER or .p12 file (private keys are never stored)."""
        from . import audit
        from .certparse import CertParseError, parse_certs
        from .inventory import upsert_certificate

        data = Path(file).read_bytes()
        if len(data) > current_app.config["MAX_CONTENT_LENGTH"]:
            click.echo("import: file is larger than 1 MB", err=True)
            sys.exit(1)
        password = Path(password_file).read_bytes().strip() if password_file else None
        try:
            infos = parse_certs(data, password)
        except CertParseError as exc:
            click.echo(f"import: failed: {exc}", err=True)
            sys.exit(1)
        saved = [upsert_certificate(i, "import") for i in infos]
        audit.record("import", saved[0] if len(saved) == 1 else None,
                     {"count": len(saved), "sha256": [c.sha256[:16] for c in saved], "via": "cli"})
        db.session.commit()
        click.echo(f"import: {len(saved)} certificate(s) saved")

    @app.cli.command("seed-targets")
    def seed_targets_cmd():
        """Insert the default scan targets (existing ones are left alone)."""
        from . import scanner
        from .models import Target

        added = scanner.seed_targets()
        click.echo(f"seed-targets: {added} new, {Target.query.count()} total")
