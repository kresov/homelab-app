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
    old.not_after = utcnow() + timedelta(days=365 * 2)  # a successor must also end later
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


def test_audit_ip_comes_from_proxyfix_not_raw_header(client, seeded):
    c = seeded["later"]
    # ProxyFix(x_for=1) trusts only the last hop, so a client-supplied first entry must not win
    client.post(f"/certificates/{c.id}/watch", headers={"X-Forwarded-For": "6.6.6.6, 10.1.2.3"})
    assert AuditEvent.query.filter_by(action="watch").one().client_ip == "10.1.2.3"


def test_audit_record_outside_request(app):
    from certs import audit

    ev = audit.record("y", detail={"a": 1})
    assert ev.client_ip is None and ev.user_agent is None


def test_sync_now_queues_request(client):
    r = client.post("/sync")
    assert r.status_code == 302
    assert JobRequest.query.one().kind == "stepca-sync"


def test_sidebar_badges(client, seeded):
    body = client.get("/").get_data(as_text=True)
    assert 'href="/certificates"' in body


def test_tile_numbers_and_agree_with_linked_views(seeded):
    from certs import queries

    now = utcnow()
    o = queries.overview(now)
    t = o["tiles"]
    assert (t["watched"], t["known"], t["healthy"], t["expiring"], t["expiring_7"], t["expired"], t["revoked"], t["untrusted"]) == (6, 7, 3, 2, 1, 0, 1, 0)
    counts = queries.view_counts(queries.load(now))
    for tile, view in (("watched", "watched"), ("expiring", "expiring-30"), ("expiring_7", "expiring-7"),
                       ("expired", "expired"), ("revoked", "revoked"), ("untrusted", "untrusted")):
        assert t[tile] == counts[view] == len(queries.filter_certs(view, None, None, None, None, None, False, now)), tile
    # timeline: the two due certificates fall in the first weeks; the one inside 7 days is red
    assert sum(b["count"] for b in o["timeline"]) == 2 and len(o["timeline"]) == 13
    assert [b["worst"] for b in o["timeline"] if b["count"]][0] == "e"
    assert [a["cert"].common_name for a in o["attention"]] == ["soon.example", "month.example"]
    assert queries.badge_counts(now) == {"attention": 2, "watched": 6, "untrusted": 0}


def test_untrusted_and_superseded_tiles(seeded):
    from certs import queries

    c = seeded["later"]
    e = Endpoint(ip="10.0.0.7", port=443)
    db.session.add(e)
    db.session.flush()
    db.session.add(Observation(endpoint_id=e.id, certificate_id=c.id, trusted=False, last_seen=utcnow()))
    # an untrusted observation of the superseded twin must not count in the tile either
    e2 = Endpoint(ip="10.0.0.8", port=443)
    db.session.add(e2)
    db.session.flush()
    db.session.add(Observation(endpoint_id=e2.id, certificate_id=seeded["old"].id, trusted=False, last_seen=utcnow()))
    db.session.commit()
    now = utcnow()
    t = queries.overview(now)["tiles"]
    assert t["untrusted"] == 1 == queries.view_counts(queries.load(now))["untrusted"]
    assert t["healthy"] == 2  # later.example no longer reads healthy
    assert t["untrusted"] == len(queries.filter_certs("untrusted", None, None, None, None, None, False, now))


def test_attention_is_capped_at_eight(app):
    from certs import queries

    ca = pki.make_ca("Cap CA")
    for i in range(12):
        c = _add(ca, f"due{i}.example", [f"due{i}.example"], 90)
        c.not_before = utcnow() - timedelta(days=85)
        c.not_after = utcnow() + timedelta(days=3 + i / 10)
    db.session.commit()
    o = queries.overview(utcnow())
    assert len(o["attention"]) == 8 and o["attention_total"] == 12
    assert queries.badge_counts(utcnow())["attention"] == 12


def _count_statements(client, url):
    from sqlalchemy import event

    n = []
    fn = lambda *a, **k: n.append(1)  # noqa: E731
    event.listen(db.engine, "before_cursor_execute", fn)
    try:
        assert client.get(url).status_code == 200
    finally:
        event.remove(db.engine, "before_cursor_execute", fn)
    return len(n)


def _bulk(ca, start, count):
    for i in range(start, start + count):
        c = _add(ca, f"bulk{i}.example", [f"bulk{i}.example"], 90, source="scan" if i % 2 else "import")
        c.not_before = utcnow() - timedelta(days=85)
        c.not_after = utcnow() + timedelta(days=5 + i % 20)
        e = Endpoint(ip=f"10.9.0.{i}", port=443)
        db.session.add(e)
        db.session.flush()
        db.session.add(Observation(endpoint_id=e.id, certificate_id=c.id, trusted=bool(i % 3), last_seen=utcnow()))
    db.session.commit()


def test_pages_use_bulk_queries_not_one_per_row(client):
    ca = pki.make_ca("Bulk CA")
    _bulk(ca, 0, 20)
    urls = ("/", "/certificates?view=all", "/certificates?view=all&format=csv")
    small = {u: _count_statements(client, u) for u in urls}
    _bulk(ca, 20, 20)  # still within one page (50 rows)
    big = {u: _count_statements(client, u) for u in urls}
    assert big == small, (small, big)
    assert max(big.values()) < 40


def test_overview_digest_pulse_from_digest_runs(app):
    from datetime import date, datetime, timedelta
    from certs import queries
    from certs.models import DigestRun, JobRun
    now = datetime(2026, 12, 5, 10, 0)

    def digest():
        return queries.overview(now)["jobs"]["digest"]

    assert digest() is None
    db.session.add(DigestRun(date=date(2026, 12, 4), sent=True, items=3))
    db.session.commit()
    d = digest()
    assert d["ok"] is True and "3 items" in d["text"] and "04.12." in d["text"]
    # a failed mail on a later day flips it; a later good run clears it
    db.session.add(DigestRun(date=date(2026, 12, 5), sent=False, items=2))
    db.session.add(JobRun(kind="digest", started=datetime(2026, 12, 5, 8, 0), ok=False, message="digest mail failed: x"))
    db.session.commit()
    d = digest()
    assert d["ok"] is False and "failed" in d["text"]
    db.session.add(DigestRun(date=date(2026, 12, 6), sent=False, items=0))
    db.session.commit()
    assert digest()["ok"] is True


def test_list_loading_defers_pem_but_pages_needing_it_work(client, seeded):
    from sqlalchemy import inspect
    from certs import queries
    rows = queries.load(utcnow())
    assert rows and all("pem" in inspect(c).unloaded for c, _ in rows)
    cid = seeded["here"].id
    assert "BEGIN CERTIFICATE" in client.get(f"/certificates/{cid}?tab=pem").get_data(as_text=True)
    assert "BEGIN CERTIFICATE" in client.get(f"/certificates/{cid}/download?what=chain").get_data(as_text=True)
