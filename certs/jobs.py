"""Job-run bookkeeping shared by the sync, scanner, worker and digest."""
from contextlib import contextmanager
from typing import Iterator

from .extensions import db
from .models import JobRun, utcnow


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
