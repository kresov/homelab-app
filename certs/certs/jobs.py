"""Job-run bookkeeping shared by the sync, scanner, worker and digest."""
from contextlib import contextmanager
from typing import Iterator

from .extensions import db
from .models import JobRequest, JobRun, utcnow


@contextmanager
def job_run(kind: str) -> Iterator[JobRun]:
    """Record a run of `kind`. Commits its own row; an exception is stored in
    `message` (ok=False) and not re-raised. The caller sets `run.stats`."""
    run = JobRun(kind=kind, started=utcnow())
    db.session.add(run)
    db.session.commit()
    run_id = run.id
    try:
        yield run
        run.ok = True
    except Exception as exc:  # noqa: BLE001 - recorded, never re-raised
        db.session.rollback()
        run = db.session.get(JobRun, run_id)
        run.ok = False
        run.message = f"{type(exc).__name__}: {exc}"[:2000]
    run.finished = utcnow()
    db.session.commit()


def last_run(kind: str, ok_only: bool = False) -> JobRun | None:
    q = JobRun.query.filter_by(kind=kind)
    if ok_only:
        q = q.filter_by(ok=True)
    return q.order_by(JobRun.id.desc()).first()


def request_job(kind: str, args: dict | None = None) -> JobRequest:
    """Queue a manual run for the worker (the web app never runs jobs itself)."""
    req = JobRequest(kind=kind, args=args)
    db.session.add(req)
    db.session.commit()
    return req


def take_requests() -> list[JobRequest]:
    """Claim all untaken requests. Each is claimed with a conditional UPDATE, so
    two workers never both get the same request."""
    taken = []
    for req in JobRequest.query.filter(JobRequest.taken_at.is_(None)).order_by(JobRequest.id).all():
        res = db.session.execute(
            db.update(JobRequest)
            .where(JobRequest.id == req.id, JobRequest.taken_at.is_(None))
            .values(taken_at=utcnow())
        )
        if res.rowcount == 1:
            taken.append(req)
    db.session.commit()
    return taken


def untake_request(req: JobRequest) -> None:
    """Hand a claimed request back (its job was busy elsewhere)."""
    db.session.execute(db.update(JobRequest).where(JobRequest.id == req.id).values(taken_at=None))
    db.session.commit()
