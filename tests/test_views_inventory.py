import csv
import io
from datetime import timedelta

import pytest

from certs.certparse import info_from_x509
from certs.extensions import db
from certs.inventory import upsert_certificate
from certs.models import AuditEvent, Certificate, Endpoint, JobRequest, Observation, utcnow
from tests import pki

CSV_HEADER = "common_name,sans,issuer,algorithm,renews,sources,not_before,not_after,health,served_on,sha256".split(",")


def _add(ca, cn, sans, days, source="import", key="ec", **kw):
    _, c = pki.make_leaf(ca, cn, sans, days=days, key=key)
    cert = upsert_certificate(info_from_x509(c), source, **kw)
    db.session.commit()
    return cert


@pytest.fixture
def seeded(app):
    ca = pki.make_ca("Test CA")
    out = {
        "soon": _add(ca, "soon.example", ["soon.example", "www.soon.example"], 5),
        "month": _add(ca, "month.example", ["month.example"], 80),  # placeholder, moved below
        "later": _add(ca, "later.example", ["later.example"], 365 * 3),
        "weak": _add(ca, "weak.example", ["weak.example"], 365 * 3, key="rsa1024"),
        "here": _add(ca, "here.example", ["here.example"], 365 * 3, source="stepca", issued_by_app=True),
        "revoked": _add(ca, "revoked.example", ["revoked.example"], 365 * 3, revoked_at=utcnow()),
    }
    s = out["soon"]
    s.not_before = utcnow() - timedelta(days=85)
    s.not_after = utcnow() + timedelta(days=5)  # lifetime 90d: the 7 and 1 day thresholds count... 7 crossed
    m = out["month"]
    m.not_before = utcnow() - timedelta(days=170)
    m.not_after = utcnow() + timedelta(days=20)  # lifetime 190d, 30d threshold counts
    # superseded: same issuer and SANs, older not_before
    old = _add(ca, "later.example", ["later.example"], 365 * 3)
    old.not_before = utcnow() - timedelta(days=400)
    out["old"] = old
    db.session.commit()
    return out


def test_overview_tiles_and_sections(client, seeded):
    r = client.get("/")
    assert r.status_code == 200
    body = r.get_data(as_text=True)
    for s in ("Watched certificates", "Expiration timeline", "Needs attention", "By issuing CA", "By how it renews", "By algorithm", "step-ca sync"):
        assert s in body
    assert "soon.example" in body


def test_overview_without_any_data(client):
    r = client.get("/")
    assert r.status_code == 200
    body = r.get_data(as_text=True)
    assert "step-ca not synced yet" in body
    assert "Nothing needs attention" in body


def test_view_expiring_30_lists_only_due(client, seeded):
    body = client.get("/certificates?view=expiring-30").get_data(as_text=True)
    assert "soon.example" in body and "month.example" in body
    assert "later.example" not in body and "here.example" not in body
    body = client.get("/certificates?view=expiring-7").get_data(as_text=True)
    assert "soon.example" in body and "month.example" not in body


def test_other_views(client, seeded):
    assert "revoked.example" in client.get("/certificates?view=revoked").get_data(as_text=True)
    assert "weak.example" in client.get("/certificates?view=weak").get_data(as_text=True)
    body = client.get("/certificates?view=issued-here").get_data(as_text=True)
    assert "here.example" in body and "weak.example" not in body


def test_superseded_hidden_unless_toggled(client, seeded):
    def n(url):
        rows = list(csv.DictReader(io.StringIO(client.get(url + "&format=csv").get_data(as_text=True))))
        return [r for r in rows if r["common_name"] == "later.example"]

    assert len(n("/certificates?view=watched")) == 1
    assert len(n("/certificates?view=watched&superseded=1")) == 2


def test_search_by_san_and_serial(client, seeded):
    body = client.get("/certificates?view=all&q=www.soon").get_data(as_text=True)
    assert "soon.example" in body and "month.example" not in body
    serial = seeded["month"].serial_hex
    body = client.get(f"/certificates?view=all&q={serial}").get_data(as_text=True)
    assert "month.example" in body and "soon.example" not in body


def test_bad_params_never_500(client, seeded):
    for url in ("/certificates?view=zzz", "/certificates?page=abc", "/certificates?page=-4", "/certificates?source=%00",
                "/certificates?renews=zz&algorithm=zz&issuer=zz", "/certificates?week=nope", "/certificates/999",
                "/certificates/1?tab=zzz", "/certificates/1/download?what=zzz"):
        assert client.get(url).status_code in (200, 404), url


def test_csv_export_whole_list(client, seeded):
    ca = pki.make_ca("Bulk CA")
    for i in range(55):
        _add(ca, f"bulk{i}.example", [f"bulk{i}.example"], 300)
    r = client.get("/certificates?view=all&format=csv")
    assert r.mimetype == "text/csv"
    rows = list(csv.reader(io.StringIO(r.get_data(as_text=True))))
    assert rows[0] == CSV_HEADER
    assert len(rows) - 1 == Certificate.query.count() > 50
    # HTML list is paginated, CSV is not
    assert "of 62" in client.get("/certificates?view=all").get_data(as_text=True)


def test_csv_neutralises_formulas(client, seeded):
    ca = pki.make_ca("Evil CA")
    _add(ca, "=HYPERLINK(1)", ["x.example"], 300)
    r = client.get("/certificates?view=all&format=csv")
    assert "'=HYPERLINK(1)" in r.get_data(as_text=True)


def test_detail_tabs_and_pem_download(client, seeded):
    c = seeded["soon"]
    for tab in ("overview", "installations", "chain", "history", "pem"):
        r = client.get(f"/certificates/{c.id}?tab={tab}")
        assert r.status_code == 200 and "soon.example" in r.get_data(as_text=True)
    assert "BEGIN CERTIFICATE" in client.get(f"/certificates/{c.id}?tab=pem").get_data(as_text=True)
    r = client.get(f"/certificates/{c.id}/download?what=cert")
    assert r.status_code == 200 and b"BEGIN CERTIFICATE" in r.data and b"PRIVATE" not in r.data
    assert "attachment" in r.headers["Content-Disposition"]
    assert client.get("/certificates/9999").status_code == 404


def test_installations_tab_lists_endpoint(client, seeded):
    c = seeded["soon"]
    e = Endpoint(ip="10.0.0.9", port=443, host="srv")
    db.session.add(e)
    db.session.flush()
    db.session.add(Observation(endpoint_id=e.id, certificate_id=c.id, trusted=False, trust_error="self signed"))
    db.session.commit()
    body = client.get(f"/certificates/{c.id}?tab=installations").get_data(as_text=True)
    assert f"/endpoints/{e.id}" in body and "self signed" in body


def test_watch_toggle_writes_audit(client, seeded):
    c = seeded["later"]
    assert c.watched_override is None
    r = client.post(f"/certificates/{c.id}/watch", headers={"User-Agent": "pytest-ua"})
    assert r.status_code == 302
    db.session.refresh(c)
    assert c.watched_override is False  # imported => watched by default, toggle turns it off
    ev = AuditEvent.query.filter_by(action="watch").one()
    assert ev.certificate_id == c.id and ev.user_agent == "pytest-ua"
    client.post(f"/certificates/{c.id}/watch")
    db.session.refresh(c)
    assert c.watched_override is True


def test_audit_record_reads_forwarded_ip(app):
    from certs import audit

    with app.test_request_context("/", headers={"User-Agent": "ua", "X-Forwarded-For": "10.1.2.3"}):
        ev = audit.record("x", detail={"a": 1})
        assert ev.user_agent == "ua" and ev.client_ip == "10.1.2.3"
    with app.app_context():
        assert audit.record("y").client_ip is None


def test_sync_now_queues_request(client):
    r = client.post("/sync")
    assert r.status_code == 302
    assert JobRequest.query.one().kind == "stepca-sync"


def test_sidebar_badges(client, seeded):
    body = client.get("/").get_data(as_text=True)
    assert 'href="/certificates"' in body
