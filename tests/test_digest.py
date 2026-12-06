from datetime import timedelta

from helpers import claim, seen, vlan

from ipam import digest, mailer
from ipam.models import JobRun, utcnow


def _sent(monkeypatch):
    out = []
    monkeypatch.setattr(mailer, "send", lambda subject, text, html, to: out.append((subject, text, html, to)) or (True, ""))
    return out


def test_digest_only_when_something_is_new(app, monkeypatch):
    sent = _sent(monkeypatch)
    vlan(20, "10.0.20.0/24")
    seen("10.0.20.99", source="arp", mac="00:50:56:aa:bb:cc")
    r = digest.run(utcnow())
    assert r.ok and r.stats["sent"] and len(sent) == 1
    subject, text, html, to = sent[0]
    assert "1 new item" in subject and "10.0.20.99" in text and "[new]" in text and to == "kreso@vinscak.net"
    r = digest.run(utcnow())
    assert r.stats["skipped"] == "nothing new" and len(sent) == 1
    seen("10.0.20.98", source="arp", mac="00:50:56:aa:bb:cd")
    digest.run(utcnow())
    assert len(sent) == 2 and "10.0.20.98" in sent[1][1]


def test_digest_escapes_and_handles_mail_failure(app, monkeypatch):
    vlan(20, "10.0.20.0/24")
    seen("10.0.20.97", source="sweep", detail={"ptr": "<b>x</b>.home"})
    sent = _sent(monkeypatch)
    digest.run(utcnow())
    assert "<b>x</b>" not in sent[0][2]
    seen("10.0.20.96", source="sweep")
    monkeypatch.setattr(mailer, "send", lambda *a: (False, "relay down"))
    r = digest.run(utcnow())
    assert r.ok is False and "relay down" in r.message
    monkeypatch.setattr(mailer, "send", lambda *a: (True, ""))
    assert digest.run(utcnow()).stats.get("sent")  # the failed day's items still count as new


def test_dry_run_keeps_items_new(app, monkeypatch):
    sent = _sent(monkeypatch)
    vlan(20, "10.0.20.0/24")
    seen("10.0.20.95", source="arp", mac="00:50:56:aa:bb:ce")
    r = app.test_cli_runner().invoke(args=["send-digest", "--dry-run"])
    assert r.exit_code == 0 and "10.0.20.95" in r.output and not sent
    digest.run(utcnow())
    assert len(sent) == 1


def test_digest_scheduled_daily():
    from ipam import worker

    assert worker.SCHEDULE["digest"][0] == "daily"
