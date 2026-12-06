from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from ipam import docsync, jobs, worker
from ipam.models import JobRun

ZG = ZoneInfo("Europe/Zagreb")


def local(h, mi, d=5):
    return datetime(2026, 12, d, h, mi, tzinfo=ZG)


def run_at(kind, dt):
    return JobRun(kind=kind, started=dt.astimezone(timezone.utc).replace(tzinfo=None), ok=True)


def test_every_5_due():
    last = run_at("arp", local(13, 0))
    assert not worker.due("arp", local(13, 4), last)
    assert worker.due("arp", local(13, 5), last)
    assert worker.due("arp", local(13, 5), None)


def test_hourly_due():
    last = run_at("docs-sync", local(13, 0))
    assert not worker.due("docs-sync", local(13, 59), last)
    assert worker.due("docs-sync", local(14, 0), last)


def test_sweep_all_daily_at_3():
    assert not worker.due("sweep-all", local(2, 59), None)
    assert worker.due("sweep-all", local(3, 0), None)
    last = run_at("sweep-all", local(3, 0))
    assert not worker.due("sweep-all", local(23, 0), last)
    assert worker.due("sweep-all", local(3, 0, d=6), last)


def test_tick_runs_requests_first(app, monkeypatch):
    seen = []
    monkeypatch.setattr(docsync, "sync", lambda force=False, allow_deletes=False: seen.append(force))
    jobs.request_job("docs-sync", {"force": True})
    monkeypatch.setattr(worker.collect_arp, "collect", lambda: None)
    monkeypatch.setattr(worker.collect_proxmox, "collect", lambda: None)
    monkeypatch.setattr(worker.collect_sweep, "sweep", lambda scope: None)
    ran = worker.tick(datetime(2026, 12, 5, 12, 0))
    assert ran[0] == "docs-sync"
    assert seen == [True]


def test_unknown_kind_ignored(app, monkeypatch):
    jobs.request_job("nope")
    monkeypatch.setattr(worker, "SCHEDULE", {})
    assert worker.tick(datetime(2026, 12, 5, 12, 0)) == []


def test_backup_skipped_on_sqlite(app):
    run = worker.backup(datetime(2026, 12, 5, 2, 30))
    assert run.ok and run.stats == {"skipped": "sqlite"}
