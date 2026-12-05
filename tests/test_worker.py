import sys
import types
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

import pytest

from certs import jobs, scanner, stepca_db, worker
from certs.extensions import db
from certs.models import JobRequest, JobRun

ZG = ZoneInfo("Europe/Zagreb")


def local(y, mo, d, h, mi):
    return datetime(y, mo, d, h, mi, tzinfo=ZG)


def utc_naive(dt):
    return dt.astimezone(timezone.utc).replace(tzinfo=None)


def run_at(kind, dt):
    return JobRun(kind=kind, started=utc_naive(dt), ok=True)


def test_hourly_due_after_60_minutes():
    last = run_at("stepca-sync", local(2026, 12, 5, 13, 0))
    assert worker.due("stepca-sync", local(2026, 12, 5, 14, 0), last)
    assert not worker.due("stepca-sync", local(2026, 12, 5, 13, 59), last)
    assert worker.due("stepca-sync", local(2026, 12, 5, 13, 0), None)


def test_sweep_due_once_after_0230_local():
    last = run_at("scan-sweep", local(2026, 12, 4, 2, 31))
    assert worker.due("scan-sweep", local(2026, 12, 5, 2, 30), last)
    assert not worker.due("scan-sweep", local(2026, 12, 5, 2, 29), last)
    today = run_at("scan-sweep", local(2026, 12, 5, 2, 30))
    assert not worker.due("scan-sweep", local(2026, 12, 5, 3, 0), today)


def test_backup_due_after_0330_and_digest_always():
    assert worker.due("backup", local(2026, 12, 5, 3, 30), None)
    assert not worker.due("backup", local(2026, 12, 5, 3, 29), None)
    assert worker.due("digest", local(2026, 12, 5, 1, 0), run_at("digest", local(2026, 12, 5, 0, 59)))


@pytest.fixture
def fakes(monkeypatch):
    calls = []

    def fake(name):
        def f(*a, **k):
            calls.append(name)
            with jobs.job_run(name):
                pass
        return f

    monkeypatch.setattr(stepca_db, "sync", fake("stepca-sync"))
    monkeypatch.setattr(scanner, "scan", lambda kind="hosts", target_id=None: fake(f"scan-{kind}")())
    mod = types.ModuleType("certs.alerts")
    mod.maybe_send_digest = lambda now=None: calls.append("digest")
    monkeypatch.setitem(sys.modules, "certs.alerts", mod)
    monkeypatch.setattr(worker, "backup", lambda now: calls.append("backup"))
    return calls


def test_tick_runs_requests_first(app, fakes):
    jobs.request_job("scan-hosts")
    ran = worker.tick(datetime(2026, 12, 5, 12, 0))
    assert ran[0] == "scan-hosts"
    assert ran.count("scan-hosts") == 1
    assert JobRequest.query.filter(JobRequest.taken_at.is_(None)).count() == 0


def test_take_requests_only_once(app):
    jobs.request_job("backup")
    assert len(jobs.take_requests()) == 1
    assert jobs.take_requests() == []


def test_failed_job_does_not_stop_others(app, fakes, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("down")

    monkeypatch.setattr(stepca_db, "sync", boom)
    ran = worker.tick(datetime(2026, 12, 5, 12, 0))
    assert "scan-hosts" in ran and "digest" in ran


def test_busy_lock_skips_job_and_keeps_request(app, fakes, monkeypatch):
    from contextlib import contextmanager

    @contextmanager
    def busy(kind):
        yield kind != "scan-hosts"

    monkeypatch.setattr(worker, "advisory_lock", busy)
    jobs.request_job("scan-hosts")
    ran = worker.tick(datetime(2026, 12, 5, 12, 0))
    assert "scan-hosts" not in ran
    assert JobRequest.query.filter(JobRequest.taken_at.is_(None)).count() == 1


def test_advisory_lock_is_noop_true_on_sqlite(app):
    with worker.advisory_lock("x") as got:
        assert got is True


def test_backup_skips_on_sqlite(app):
    run = worker.backup(datetime(2026, 12, 5, 3, 30))
    assert run.ok is True
    assert run.stats == {"skipped": "sqlite"}
    assert run.kind == "backup"


def test_scheduled_run_rechecks_due_inside_lock(app, fakes, monkeypatch):
    from contextlib import contextmanager

    @contextmanager
    def peer_ran_first(kind):
        # a peer finished the job between our due() check and our lock
        if kind == "stepca-sync":
            db.session.add(JobRun(kind=kind, started=datetime(2026, 12, 5, 12, 0), ok=True))
            db.session.commit()
        yield True

    monkeypatch.setattr(worker, "advisory_lock", peer_ran_first)
    ran = worker.tick(datetime(2026, 12, 5, 12, 0))
    assert "stepca-sync" not in ran
    assert "stepca-sync" not in fakes
    assert "scan-hosts" in ran


def test_run_forever_survives_exception_and_stops_on_sigterm(app, monkeypatch):
    import signal

    calls = []

    def fake_tick(now):
        calls.append(now)
        if len(calls) == 1:
            raise RuntimeError("boom")
        signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)  # ask the loop to stop
        return []

    monkeypatch.setattr(worker, "tick", fake_tick)
    old = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGINT)}
    try:
        worker.run_forever(interval=0)  # Event.wait(0): no real sleep
    finally:
        for s, h in old.items():
            signal.signal(s, h)
    assert len(calls) == 2
