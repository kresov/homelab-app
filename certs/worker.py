"""Worker: a one-minute tick that runs manual requests, then scheduled jobs,
each under a Postgres advisory lock so a restart or a second replica can't run
the same job concurrently. Digest idempotence is enforced in alerts (unique rows)."""
import gzip
import logging
import os
import shutil
import signal
import subprocess
import threading
from contextlib import contextmanager
from datetime import datetime, time as dtime, timedelta, timezone
from pathlib import Path
from typing import Iterator
from zoneinfo import ZoneInfo

from flask import current_app

from . import jobs, scanner, stepca_db
from .extensions import db
from .models import JobRun, utcnow

log = logging.getLogger(__name__)

# kind -> ("hourly" | ("daily", local time) | "always")
SCHEDULE = {
    "stepca-sync": "hourly",
    "scan-hosts": "hourly",
    "scan-sweep": ("daily", dtime(2, 30)),
    "digest": "always",
    "backup": ("daily", dtime(3, 30)),
}
BACKUP_KEEP_DAYS = 14


def _tz() -> ZoneInfo:
    return ZoneInfo(os.environ.get("TZ") or "Europe/Zagreb")


def _to_local(naive_utc: datetime, like: datetime) -> datetime:
    return naive_utc.replace(tzinfo=timezone.utc).astimezone(like.tzinfo or _tz())


def due(kind: str, now_local: datetime, last: JobRun | None) -> bool:
    """`now_local` is local time (aware, or naive meaning Europe/Zagreb); `last.started` is naive UTC."""
    if now_local.tzinfo is None:
        now_local = now_local.replace(tzinfo=_tz())
    rule = SCHEDULE[kind]
    if rule == "always":
        return True
    if last is None:
        return rule == "hourly" or now_local.timetz().replace(tzinfo=None) >= rule[1]
    last_local = _to_local(last.started, now_local)
    if rule == "hourly":
        return now_local - last_local >= timedelta(minutes=60)
    return now_local.time() >= rule[1] and last_local.date() < now_local.date()


@contextmanager
def advisory_lock(kind: str) -> Iterator[bool]:
    """Session-level pg_try_advisory_lock(hashtext(kind)) on a dedicated connection.
    Always True on non-Postgres dialects (tests)."""
    if db.engine.dialect.name != "postgresql":
        yield True
        return
    from sqlalchemy import text

    conn = db.engine.connect().execution_options(isolation_level="AUTOCOMMIT")
    got = False
    try:
        got = bool(conn.execute(text("SELECT pg_try_advisory_lock(hashtext(:k))"), {"k": kind}).scalar())
        yield got
    finally:
        # AUTOCOMMIT: the connection is never "idle in transaction" during the job.
        # A session lock outlives close() (the connection goes back to the pool still
        # holding it), so if unlock fails the connection is invalidated, not pooled.
        try:
            if got:
                conn.execute(text("SELECT pg_advisory_unlock(hashtext(:k))"), {"k": kind})
        except Exception:  # noqa: BLE001
            log.exception("worker: unlock of %s failed, discarding connection", kind)
            conn.invalidate()
        finally:
            conn.close()


def backup(now: datetime) -> JobRun:
    with jobs.job_run("backup") as run:
        if db.engine.dialect.name != "postgresql":
            run.stats = {"skipped": "sqlite"}
            return run
        url = db.engine.url
        out_dir = Path(current_app.config["BACKUP_DIR"])
        out_dir.mkdir(parents=True, exist_ok=True)
        target = out_dir / f"certs-{now:%Y%m%d}.sql.gz"
        tmp = target.with_suffix(".tmp")
        env = dict(os.environ)
        if url.password:
            env["PGPASSWORD"] = url.password  # env only, never argv or logs
        cmd = ["pg_dump", "-h", url.host or "", "-p", str(url.port or 5432),
               "-U", url.username or "", "-d", url.database or ""]
        proc = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        with gzip.open(tmp, "wb") as gz:
            shutil.copyfileobj(proc.stdout, gz)
        err = proc.stderr.read().decode(errors="replace")[:500]
        if proc.wait() != 0:
            tmp.unlink(missing_ok=True)
            raise RuntimeError(f"pg_dump exit {proc.returncode}: {err}")
        tmp.replace(target)
        cutoff = now.timestamp() - BACKUP_KEEP_DAYS * 86400
        removed = 0
        for f in out_dir.glob("certs-*.sql.gz"):
            if f != target and f.stat().st_mtime < cutoff:
                f.unlink()
                removed += 1
        run.stats = {"file": target.name, "bytes": target.stat().st_size, "removed": removed}
    return run


def _run_kind(kind: str, now: datetime, args: dict | None) -> None:
    args = args or {}
    if kind == "stepca-sync":
        stepca_db.sync()
    elif kind == "scan-hosts":
        scanner.scan("hosts", target_id=args.get("target_id"))
    elif kind == "scan-sweep":
        scanner.scan("sweep", target_id=args.get("target_id"))
    elif kind == "digest":
        from . import alerts

        alerts.maybe_send_digest(now)
    elif kind == "backup":
        backup(now)
    else:
        raise ValueError(f"unknown job kind {kind!r}")


def _locked_run(kind: str, now: datetime, args: dict | None = None, recheck_local: datetime | None = None) -> bool:
    """True if the job ran (or failed trying); False if another worker holds the lock
    or, for scheduled runs (`recheck_local` given), another worker just ran it."""
    with advisory_lock(kind) as got:
        if not got:
            log.info("worker: %s busy elsewhere, skipped", kind)
            return False
        if recheck_local is not None:
            # due() was decided before we got the lock; a peer may have run it since.
            db.session.rollback()  # fresh read, no stale snapshot
            if not due(kind, recheck_local, jobs.last_run(kind)):
                log.info("worker: %s already run by another worker, skipped", kind)
                return False
        try:
            _run_kind(kind, now, args)
        except Exception:  # noqa: BLE001 - one job must not stop the others
            db.session.rollback()
            log.exception("worker: %s failed", kind)
        return True


def tick(now: datetime) -> list[str]:
    """`now` is naive UTC. Manual requests first, then due jobs. Returns kinds run."""
    ran: list[str] = []
    for req in jobs.take_requests():
        if req.kind not in SCHEDULE:
            log.warning("worker: ignoring request for unknown kind %r", req.kind)
            continue
        if _locked_run(req.kind, now, req.args):
            ran.append(req.kind)
        else:
            jobs.untake_request(req)  # retry next tick
    now_local = now.replace(tzinfo=timezone.utc).astimezone(_tz())
    for kind in SCHEDULE:
        if kind in ran:
            continue
        try:
            if not due(kind, now_local, jobs.last_run(kind)):
                continue
        except Exception:  # noqa: BLE001
            db.session.rollback()
            log.exception("worker: schedule check for %s failed", kind)
            continue
        if _locked_run(kind, now, recheck_local=now_local):
            ran.append(kind)
    return ran


def run_forever(interval: int = 60) -> None:
    """Call inside an app context. Survives per-tick errors; stops on SIGTERM/SIGINT."""
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, lambda *_: stop.set())
        except ValueError:  # not the main thread
            pass
    log.info("worker: started, interval %ss", interval)
    try:
        while not stop.is_set():
            try:
                tick(utcnow())
            except Exception:  # noqa: BLE001
                db.session.rollback()
                log.exception("worker: tick failed")
            stop.wait(interval)
    except KeyboardInterrupt:
        pass
    log.info("worker: stopped")
