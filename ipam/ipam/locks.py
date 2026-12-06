"""Postgres advisory locks: one holder per key across web workers and worker replicas.
On SQLite (tests, dev) the lock is a no-op that always succeeds."""
import logging
from contextlib import contextmanager
from typing import Iterator

from .extensions import db

log = logging.getLogger(__name__)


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
            log.exception("lock: unlock of %s failed, discarding connection", kind)
            conn.invalidate()
        finally:
            conn.close()
