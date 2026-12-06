from datetime import date, datetime, timedelta

import pytest

from certs import alerts, mailer
from certs.extensions import db
from certs.models import AlertLog, DigestRun, Endpoint, JobRun
from tests.test_rules import endpoint, mk, observe

D1 = datetime(2026, 12, 5, 8, 0)  # 09:00 Zagreb
D2 = D1 + timedelta(days=1)


@pytest.fixture
def outbox(monkeypatch):
    box = []
    monkeypatch.setattr(mailer, "send", lambda subject, text, html, to: (box.append((subject, text, html, to)) or (True, "")))
    return box


def cert(days_total, days_left, now=D1, **kw):
    na = now + timedelta(days=days_left)
    return mk(na - timedelta(days=days_total), na, src="import", **kw)


def test_no_digest_before_7_local(app, outbox):
    cert(365, 5)
    assert alerts.maybe_send_digest(datetime(2026, 12, 5, 5, 59)) is None  # 06:59 Zagreb
    assert outbox == [] and DigestRun.query.count() == 0


def test_empty_digest_sends_nothing_but_records_run(app, outbox):
    run = alerts.maybe_send_digest(D1)
    assert outbox == []
    r = DigestRun.query.one()
    assert (r.sent, r.items, r.date) == (False, 0, date(2026, 12, 5))


def test_threshold_alert_once(app, outbox):
    c = cert(365, 29, cn="x.example")
    alerts.maybe_send_digest(D1)
    assert len(outbox) == 1
    subject, text, html, to = outbox[0]
    assert subject == "certs: 1 items need attention" and "x.example" in text and to == app.config["ALERT_TO"]
    assert AlertLog.query.filter_by(certificate_id=c.id, threshold="30").count() == 1
    alerts.maybe_send_digest(D2)
    assert len(outbox) == 1
    assert DigestRun.query.count() == 2


def test_acme_30d_cert_at_20_days_not_reported(app, outbox):
    # 30-day lifetime: counting thresholds are 7 and 1 only
    cert(30, 20, stepca_provisioner="acme")
    alerts.maybe_send_digest(D1)
    assert outbox == []


def test_second_run_same_day_sends_nothing(app, outbox):
    cert(365, 5)
    assert alerts.maybe_send_digest(D1) is not None
    assert alerts.maybe_send_digest(D1 + timedelta(hours=2)) is None
    assert len(outbox) == 1


def test_duplicate_claim_treated_as_sent(app, outbox, monkeypatch):
    cert(365, 5)
    db.session.add(DigestRun(date=date(2026, 12, 5), sent=True, items=1))
    db.session.commit()
    monkeypatch.setattr(alerts.db.session, "scalar", lambda *a, **k: None)  # simulate losing the race after the check
    assert alerts.maybe_send_digest(D1) is None
    assert outbox == []


def test_baseline_and_ignored_endpoints_not_reported(app, outbox):
    alerts.maybe_send_digest(D1 - timedelta(days=1))  # a previous run so the window is bounded
    for ip, kw in (("10.0.0.1", {"baseline": True}), ("10.0.0.2", {"ignored": True})):
        db.session.add(Endpoint(ip=ip, port=443, first_seen=D1 - timedelta(hours=1), **kw))
    db.session.commit()
    alerts.maybe_send_digest(D1)
    assert outbox == []


def test_new_endpoint_reported(app, outbox):
    alerts.maybe_send_digest(D1 - timedelta(days=1))
    db.session.add(Endpoint(ip="10.0.0.9", port=8443, first_seen=D1 - timedelta(hours=1)))
    db.session.commit()
    alerts.maybe_send_digest(D1)
    assert len(outbox) == 1 and "10.0.0.9:8443" in outbox[0][1]


def test_issued_here_listed_next_day(app, outbox):
    alerts.maybe_send_digest(D1)
    c = cert(365, 300, now=D1, issued_by_app=True, cn="made.example")
    c.first_seen = D1 + timedelta(hours=2)
    db.session.commit()
    alerts.maybe_send_digest(D2)
    assert len(outbox) == 1 and "made.example" in outbox[0][1]


def test_failed_job_reported(app, outbox):
    alerts.maybe_send_digest(D1 - timedelta(days=1))
    db.session.add(JobRun(kind="scan-hosts", started=D1 - timedelta(hours=3), ok=False, message="boom"))
    db.session.commit()
    alerts.maybe_send_digest(D1)
    assert len(outbox) == 1 and "boom" in outbox[0][1]


def test_send_failure_recorded_not_retried_same_day(app, monkeypatch):
    cert(365, 5)
    monkeypatch.setattr(mailer, "send", lambda *a: (False, "refused"))
    run = alerts.maybe_send_digest(D1)
    db.session.expire_all()
    run = DigestRun.query.one()
    assert run.sent is False and run.items == 1
    assert AlertLog.query.count() == 0
    assert JobRun.query.filter_by(kind="digest", ok=False).one().message.endswith("refused")
    assert alerts.maybe_send_digest(D1 + timedelta(hours=1)) is None


def test_dry_run_writes_nothing(app, outbox):
    cert(365, 5, cn="dry.example")
    text = alerts.maybe_send_digest(D1, dry_run=True)
    assert "dry.example" in text
    assert DigestRun.query.count() == 0 and AlertLog.query.count() == 0 and outbox == []


def _untrusted_setup(trusted):
    c = cert(365, 300, cn="u.example")
    e = endpoint()
    e.first_seen = D1 - timedelta(days=30)  # not a new endpoint
    return c, observe(c, e, last_seen=D1, trusted=trusted)


def test_untrusted_reported_once(app, outbox):
    c, ob = _untrusted_setup(False)
    alerts.maybe_send_digest(D1)
    assert len(outbox) == 1 and "u.example" in outbox[0][1]
    assert AlertLog.query.filter_by(certificate_id=c.id, threshold="untrusted").count() == 1
    alerts.maybe_send_digest(D2)
    assert len(outbox) == 1


def test_trusted_to_untrusted_flip_in_place_reported(app, outbox):
    c, ob = _untrusted_setup(True)
    alerts.maybe_send_digest(D1)
    assert outbox == []
    ob.trusted = False
    db.session.commit()
    alerts.maybe_send_digest(D2)
    assert len(outbox) == 1 and "u.example" in outbox[0][1]


def test_flip_back_clears_and_realerts(app, outbox):
    c, ob = _untrusted_setup(False)
    alerts.maybe_send_digest(D1)
    assert len(outbox) == 1
    ob.trusted = True
    db.session.commit()
    alerts.maybe_send_digest(D2)
    assert len(outbox) == 1 and AlertLog.query.filter_by(threshold="untrusted").count() == 0
    ob.trusted = False
    db.session.commit()
    alerts.maybe_send_digest(D2 + timedelta(days=1))
    assert len(outbox) == 2


def test_repeated_job_failures_collapse_to_one_item_per_kind(app, outbox):
    alerts.maybe_send_digest(D1 - timedelta(days=1))
    for h in range(24):
        db.session.add(JobRun(kind="stepca-sync", started=D1 - timedelta(hours=24 - h), ok=False, message=f"unreachable {h}"))
    db.session.add(JobRun(kind="scan-hosts", started=D1 - timedelta(hours=2), ok=False, message="boom"))
    db.session.commit()
    items = [i for i in alerts.collect(D1) if i.kind == "job-failed"]
    assert len(items) == 2
    sync = next(i for i in items if i.title == "stepca-sync")
    assert "24" in sync.detail and "unreachable 23" in sync.detail
