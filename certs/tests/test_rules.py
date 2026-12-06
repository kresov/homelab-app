from datetime import datetime, timedelta

from certs.extensions import db
from certs.models import CertSource, Certificate, Endpoint, Observation, Target
from certs.rules import annotate, counting_thresholds

NOW = datetime(2026, 12, 5, 12, 0)
LE = "CN=R11,O=Let's Encrypt,C=US"
CA = "CN=Homelab CA"
_n = [0]


def mk(not_before, not_after, issuer=CA, cn="a.example", sans=("dns:a.example",), src="scan", **kw):
    _n[0] += 1
    c = Certificate(
        sha256=f"{_n[0]:064x}", serial_hex=str(_n[0]), subject_dn=f"CN={cn}", common_name=cn,
        sans=list(sans), issuer_dn=issuer, not_before=not_before, not_after=not_after,
        key_type="ec", sig_alg="sha256", pem="x", **kw,
    )
    c.sources.append(CertSource(source=src))
    db.session.add(c)
    db.session.commit()
    return c


def span(days_total, days_left):
    na = NOW + timedelta(days=days_left)
    return na - timedelta(days=days_total), na


def endpoint(ip="10.0.0.5", port=443, schedule=None, ignored=False):
    tid = None
    if schedule:
        t = Target(kind="host", value=ip, schedule=schedule)
        db.session.add(t)
        db.session.flush()
        tid = t.id
    e = Endpoint(ip=ip, port=port, target_id=tid, ignored=ignored)
    db.session.add(e)
    db.session.flush()
    return e


def observe(c, e, last_seen=NOW, trusted=True):
    o = Observation(endpoint_id=e.id, certificate_id=c.id, trusted=trusted, last_seen=last_seen)
    db.session.add(o)
    db.session.commit()
    return o


def st(c):
    return annotate([c], NOW)[c.id]


def test_counting_thresholds_examples():
    d = lambda days: (datetime(2026, 1, 1), datetime(2026, 1, 1) + timedelta(days=days))
    assert counting_thresholds(*d(1)) == []
    assert counting_thresholds(*d(30)) == [7, 1]
    assert counting_thresholds(*d(90)) == [14, 7, 1]
    assert counting_thresholds(*d(365)) == [30, 14, 7, 1]


def test_30d_acme_cert_with_20_days_left_is_ok_not_30d(app):
    c = mk(*span(30, 20), stepca_provisioner="acme")
    s = st(c)
    assert s.health == "ok" and s.due == [] and s.days_left == 20


def test_30d_acme_cert_past_two_thirds_no_successor_is_late(app):
    c = mk(*span(30, 9), stepca_provisioner="acme")
    s = st(c)
    assert s.renews == "acme" and s.health == "renewal-late"


def test_threshold_health_levels(app):
    assert st(mk(*span(365, 20), cn="b", sans=())).health == "30d"
    assert st(mk(*span(365, 6), cn="c", sans=())).health == "7d"
    s = st(mk(*span(365, 6), cn="d", sans=()))
    assert s.due == ["30", "14", "7"]
    assert st(mk(*span(365, -1), cn="e", sans=())).due[-1] == "expired"


def test_successor_supersedes_and_silences(app):
    old = mk(*span(90, 10), issued_by_app=True)
    new = mk(NOW - timedelta(days=1), NOW + timedelta(days=89), issued_by_app=True)
    r = annotate([old, new], NOW)
    assert r[old.id].superseded and not r[old.id].alerts
    assert not r[new.id].superseded and r[new.id].alerts


def test_no_sans_superseded_by_cn(app):
    old = mk(*span(90, 10), cn="x", sans=(), issued_by_app=True)
    mk(NOW - timedelta(days=1), NOW + timedelta(days=89), cn="x", sans=())
    assert st(old).superseded


def test_same_sans_different_issuer_not_superseded(app):
    old = mk(*span(90, 10))
    mk(NOW - timedelta(days=1), NOW + timedelta(days=89), issuer=LE)
    assert not st(old).superseded


def test_imported_and_ca_and_issued_here_are_watched(app):
    imp = mk(*span(90, 50), cn="i", sans=(), src="import")
    ca = mk(*span(90, 50), cn="ca", sans=(), is_ca=True, src="stepca")  # scan-only CAs: see test_ca_watch.py
    here = mk(*span(90, 50), cn="h", sans=(), issued_by_app=True)
    assert st(imp).watched and st(imp).renews == "imported"
    assert st(ca).watched
    assert st(here).watched and st(here).renews == "issued-here"


def test_scan_only_cert_not_served_recently_not_watched(app):
    c = mk(*span(90, 50))
    e = endpoint(schedule="hourly")
    observe(c, e, last_seen=NOW - timedelta(hours=4))
    assert not st(c).watched
    c2 = mk(*span(90, 50), cn="z", sans=())
    observe(c2, e, last_seen=NOW - timedelta(hours=2))
    assert st(c2).watched


def test_nightly_and_no_target_windows(app):
    c = mk(*span(90, 50))
    observe(c, endpoint(schedule="nightly"), last_seen=NOW - timedelta(hours=49))
    assert st(c).watched
    c2 = mk(*span(90, 50), cn="z", sans=())
    observe(c2, endpoint(ip="10.0.0.6"), last_seen=NOW - timedelta(hours=51))
    assert not st(c2).watched


def test_watched_override_false_wins(app):
    c = mk(*span(90, 50), issued_by_app=True, watched_override=False)
    assert not st(c).watched and not st(c).alerts
    c2 = mk(*span(90, 50), cn="y", sans=(), watched_override=True)
    assert st(c2).watched


def test_ignored_endpoint_only_means_no_alerts(app):
    c = mk(*span(90, 50))
    observe(c, endpoint(ignored=True))
    s = st(c)
    assert s.watched and not s.alerts
    observe(c, endpoint(ip="10.0.0.7"))
    assert st(c).alerts


def test_untrusted_from_latest_observation(app):
    c = mk(*span(90, 50))
    e = endpoint()
    observe(c, e, last_seen=NOW - timedelta(hours=2), trusted=False)
    assert st(c).untrusted
    observe(c, e, last_seen=NOW, trusted=True)
    assert not st(c).untrusted
    c2 = mk(*span(90, 50), cn="q", sans=())
    observe(c2, endpoint(ip="10.0.0.8", ignored=True), trusted=False)
    assert not st(c2).untrusted


def test_traefik_le_renews(app):
    c = mk(*span(90, 20), issuer=LE)
    observe(c, endpoint(ip="10.0.100.40"))
    s = st(c)
    assert s.renews == "traefik-le" and s.health == "renewal-late"
    c2 = mk(*span(90, 20), issuer=LE, cn="o", sans=())
    observe(c2, endpoint(ip="10.9.9.9"))
    assert st(c2).renews == "unknown"


def test_revoked_beats_expired(app):
    c = mk(*span(90, -5), revoked_at=NOW - timedelta(days=9))
    s = st(c)
    assert s.health == "revoked" and not s.alerts


def test_annotate_query_count_is_bulk(app):
    certs = [mk(*span(90, 50), cn=f"n{i}", sans=(f"dns:n{i}",)) for i in range(10)]
    for c in certs:
        observe(c, endpoint(ip=f"10.1.0.{c.id}"))
    from sqlalchemy import event
    n = []
    event.listen(db.engine, "before_cursor_execute", lambda *a: n.append(1))
    certs = db.session.query(Certificate).all()
    n.clear()
    annotate(certs, NOW)
    assert len(n) <= 5


def test_short_lived_newer_cert_does_not_supersede_long_one(app):
    long_ = mk(NOW - timedelta(days=100), NOW + timedelta(days=265), issued_by_app=True)
    mk(NOW - timedelta(hours=1), NOW + timedelta(hours=23), issued_by_app=True)  # a 24h test cert
    assert not st(long_).superseded


def test_revoked_newer_cert_does_not_supersede(app):
    old = mk(*span(90, 10), issued_by_app=True)
    mk(NOW - timedelta(days=1), NOW + timedelta(days=89), issued_by_app=True, revoked_at=NOW)
    assert not st(old).superseded
