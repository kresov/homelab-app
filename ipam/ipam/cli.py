"""flask CLI: each command prints a one-line summary and exits non-zero on a failed job."""
import sys
from pathlib import Path

import click

from .extensions import db


def _summary(run) -> None:
    if run.ok:
        click.echo(f"{run.kind}: ok {run.stats or {}}")
        return
    click.echo(f"{run.kind}: failed: {run.message}", err=True)
    sys.exit(1)


def seed_vip() -> int:
    """The Swarm VIP 10.0.100.40 on docker-01/02/03 (docker.md, not in assets.md). Idempotent."""
    from .models import Device, IpAddress, VirtualMachine
    from .reserve import ReserveError, owner_named, reserve

    made = 0
    have = {a.owner_name.lower() for a in IpAddress.query.filter_by(host="10.0.100.40", role="vip").all()}
    for name in ("docker-01", "docker-02", "docker-03"):
        if name in have:
            continue
        owner = owner_named(name)
        if owner is None:
            continue
        try:
            reserve("10.0.100.40", description="Swarm VIP (keepalived), docker-internal: Traefik and every *.home name",
                    owner=owner, role="vip", status="active", actor="import")
        except ReserveError as exc:  # e.g. assets.md now claims .40 itself
            click.echo(f"seed: {name}: {exc}", err=True)
            continue
        made += 1
    return made


def register(app) -> None:
    @app.cli.command("worker")
    def worker_cmd():
        """Run the background worker (docs sync, ARP, Proxmox, sweeps, backup) until SIGTERM."""
        from . import worker

        worker.run_forever()

    @app.cli.command("sync-docs")
    @click.option("--force", is_flag=True, help="Reconcile even if the file hasn't changed.")
    @click.option("--allow-deletes", is_flag=True, help="Apply deletions even if the import would hold them.")
    @click.option("--file", "path", type=click.Path(exists=True, dir_okay=False), help="Read a local assets.md instead of GitHub.")
    def sync_docs_cmd(force, allow_deletes, path):
        """Import assets.md (from GitHub, or --file)."""
        from . import docsync

        text = Path(path).read_text(encoding="utf-8") if path else None
        _summary(docsync.sync(force=force, text=text, allow_deletes=allow_deletes))

    @app.cli.command("collect")
    @click.argument("source", type=click.Choice(["arp", "proxmox", "sweep-servers", "sweep-all"]))
    def collect_cmd(source):
        """Run one discovery source now."""
        from . import collect_arp, collect_proxmox, collect_sweep

        run = {"arp": collect_arp.collect, "proxmox": collect_proxmox.collect,
               "sweep-servers": lambda: collect_sweep.sweep("servers"),
               "sweep-all": lambda: collect_sweep.sweep("all")}[source]()
        _summary(run)

    @app.cli.command("send-digest")
    @click.option("--dry-run", is_flag=True, help="Print the mail instead of sending it.")
    @click.option("--force", is_flag=True, help="Send even if nothing is new since the last digest.")
    def send_digest_cmd(dry_run, force):
        """Send (or print) the daily digest now."""
        from . import digest
        from .models import utcnow

        run = digest.run(utcnow(), dry_run=dry_run, force=force)
        if dry_run and run.stats and run.stats.get("text"):
            click.echo(run.stats["subject"])
            click.echo(run.stats["text"])
        if run.ok:
            brief = {k: v for k, v in (run.stats or {}).items() if k not in ("keys", "text", "subject")}
            click.echo(f"digest: ok {brief}")
        else:
            _summary(run)

    @app.cli.command("seed")
    def seed_cmd():
        """Add what assets.md doesn't hold: the Swarm VIP on docker-01/02/03."""
        click.echo(f"seed: {seed_vip()} VIP claim(s) added")

    @app.cli.command("seed-demo")
    def seed_demo_cmd():
        """Development only: create the tables, import the test fixture, seed, add a few observations."""
        from datetime import timedelta

        from . import docsync, observe
        from .models import utcnow

        db.create_all()
        fixture = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "assets.md"
        _run = docsync.sync(force=True, text=fixture.read_text(encoding="utf-8"))
        seed_vip()
        now = utcnow()
        for host, src, mac, detail in [
            ("10.0.100.92", "proxmox", "bc:24:11:00:00:92", {"vmid": 100092, "name": "claude", "node": "proxmox-01"}),
            ("10.0.100.41", "arp", "bc:24:11:00:00:41", {"vendor": "Proxmox Server Solutions GmbH"}),
            ("10.0.20.140", "arp", "da:a1:19:00:00:01", {"vendor": "(randomised MAC)"}),
            ("10.0.20.141", "sweep", None, {"ports": [80, 443], "ptr": "printer2.home.vinscak.net"}),
            ("10.0.10.13", "arp", "00:0c:29:00:00:13", {"vendor": "VMware, Inc."}),
        ]:
            observe.upsert(host, src, mac=mac, detail=detail, now=now - timedelta(minutes=3))
        db.session.commit()
        click.echo("seed-demo: done")
