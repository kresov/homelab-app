import io
import re

import pytest
from cryptography.hazmat.primitives import serialization

from certs.certparse import info_from_x509
from certs.extensions import db
from certs.inventory import upsert_certificate
from certs.models import AuditEvent, Certificate, Endpoint, JobRequest, Observation, Target, TrustRoot, utcnow
from tests import pki


def _ca():
    ca = pki.make_ca("Import Test CA")
    return ca, pki.pem(ca[1]).decode()


def test_import_preview_then_save_with_trust_root(client):
    _, ca_pem = _ca()
    r = client.post("/import", data={"pem": ca_pem})
    assert r.status_code == 200
    body = r.get_data(as_text=True)
    assert "Import Test CA" in body and "trust_" in body
    assert Certificate.query.count() == 0  # a preview saves nothing
    sha = info_from_x509(_ca_cert(ca_pem)).sha256
    hidden = re.search(r'name="payload" value="([^"]*)"', body)
    assert hidden
    import html
    r = client.post("/import", data={"step": "save", "payload": html.unescape(hidden.group(1)), f"trust_{sha}": "on"})
    assert r.status_code in (200, 302)
    cert = Certificate.query.one()
    assert cert.watched_override is None
    assert [s.source for s in cert.sources] == ["import"]
    assert TrustRoot.query.filter_by(certificate_id=cert.id).count() == 1
    ev = AuditEvent.query.filter_by(action="import").one()
    assert ev.certificate_id is None or ev.certificate_id == cert.id


def _ca_cert(pem_text):
    from cryptography import x509
    return x509.load_pem_x509_certificate(pem_text.encode())


def test_import_save_without_trust_box_adds_no_root(client):
    _, ca_pem = _ca()
    body = client.post("/import", data={"pem": ca_pem}).get_data(as_text=True)
    import html
    payload = html.unescape(re.search(r'name="payload" value="([^"]*)"', body).group(1))
    client.post("/import", data={"step": "save", "payload": payload})
    assert Certificate.query.count() == 1 and TrustRoot.query.count() == 0


def test_import_p12_wrong_password_shows_error(client):
    ca = pki.make_ca("P12 CA")
    key, leaf = pki.make_leaf(ca, "p12.example", ["p12.example"])
    p12 = pki.make_p12(key, leaf, [ca[1]], b"right")
    r = client.post("/import", data={"file": (io.BytesIO(p12), "x.p12"), "password": "wrong"},
                    content_type="multipart/form-data")
    assert r.status_code == 200
    assert "password is wrong" in r.get_data(as_text=True)
    assert Certificate.query.count() == 0
    r = client.post("/import", data={"file": (io.BytesIO(p12), "x.p12"), "password": "right"},
                    content_type="multipart/form-data")
    assert "p12.example" in r.get_data(as_text=True)


def test_import_garbage_shows_error(client):
    for data in ({"pem": "hello not a cert"}, {"pem": ""}):
        r = client.post("/import", data=data)
        assert r.status_code == 200
        assert "Could not read" in r.get_data(as_text=True) or "Paste" in r.get_data(as_text=True)
    r = client.post("/import", data={"file": (io.BytesIO(b"\x00\x01\x02garbage"), "a.bin")},
                    content_type="multipart/form-data")
    assert r.status_code == 200 and "Could not read" in r.get_data(as_text=True)
    assert Certificate.query.count() == 0


def test_import_csr_and_private_key_refused_and_not_stored(client):
    csr = pki.make_csr("a.example", ["a.example"])
    r = client.post("/import", data={"pem": csr.decode()})
    assert r.status_code == 200 and "Could not read" in r.get_data(as_text=True)
    key, _ = pki.make_leaf(pki.make_ca("K"), "k.example", ["k.example"])
    keypem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    r = client.post("/import", data={"pem": keypem.decode()})
    body = r.get_data(as_text=True)
    assert r.status_code == 200 and "private key" in body.lower()
    assert "BEGIN PRIVATE KEY" not in body
    assert Certificate.query.count() == 0


def test_import_save_bad_payload_is_friendly(client):
    r = client.post("/import", data={"step": "save", "payload": "tampered"})
    assert r.status_code == 200 and "Could not read" in r.get_data(as_text=True)


def test_upload_over_1mb_rejected_cleanly(client):
    r = client.post("/import", data={"file": (io.BytesIO(b"A" * 1_200_000), "big.pem")},
                    content_type="multipart/form-data")
    assert r.status_code == 413
    body = r.get_data(as_text=True)
    assert "too large" in body.lower() and "<aside" in body and "Traceback" not in body


def test_target_crud_and_validation(client):
    r = client.post("/targets", data={"kind": "cidr", "value": "10.0.0.0/8", "schedule": "nightly"})
    assert r.status_code == 200 and "too large" in r.get_data(as_text=True).lower()
    assert Target.query.count() == 0
    for bad in ({"kind": "cidr", "value": "nonsense"}, {"kind": "host", "value": "bad host!"},
                {"kind": "host", "value": "a.example", "ports": "443,70000"},
                {"kind": "host", "value": "a.example", "ports": "abc"},
                {"kind": "weird", "value": "a.example"}):
        r = client.post("/targets", data={"schedule": "nightly", **bad})
        assert r.status_code == 200 and Target.query.count() == 0, bad
    r = client.post("/targets", data={"kind": "cidr", "value": "10.1.0.0/22", "schedule": "nightly", "enabled": "on", "note": "lab"})
    assert r.status_code == 302
    t = Target.query.one()
    assert (t.kind, t.value, t.ports, t.enabled, t.note) == ("cidr", "10.1.0.0/22", None, True, "lab")
    r = client.post("/targets", data={"id": t.id, "kind": "host", "value": "x.example", "ports": "443, 8443", "sni": "x.example", "schedule": "hourly"})
    assert r.status_code == 302
    t = Target.query.one()
    assert (t.kind, t.value, t.ports, t.enabled, t.schedule) == ("host", "x.example", [443, 8443], False, "hourly")
    assert client.get("/discovery").status_code == 200
    assert "x.example" in client.get("/discovery").get_data(as_text=True)
    client.post(f"/targets/{t.id}/delete")
    assert Target.query.count() == 0
    assert [e.action for e in AuditEvent.query.order_by(AuditEvent.id)] == ["target.add", "target.edit", "target.delete"]


def test_scan_now_queues_request(client):
    h = Target(kind="host", value="h.example", schedule="hourly")
    c = Target(kind="cidr", value="10.2.0.0/24", schedule="nightly")
    db.session.add_all([h, c])
    db.session.commit()
    client.post(f"/targets/{h.id}/scan")
    client.post(f"/targets/{c.id}/scan")
    reqs = JobRequest.query.order_by(JobRequest.id).all()
    assert [(r.kind, r.args) for r in reqs] == [("scan-hosts", {"target_id": h.id}), ("scan-sweep", {"target_id": c.id})]
    assert client.post("/targets/999/scan").status_code == 404


@pytest.fixture
def seeded_endpoint(app):
    ca = pki.make_ca("EP CA")
    _, c = pki.make_leaf(ca, "ep.example", ["ep.example"], days=90)
    cert = upsert_certificate(info_from_x509(c), "scan")
    e = Endpoint(host="ep.example", ip="10.0.100.5", port=443, sni="ep.example")
    db.session.add(e)
    db.session.flush()
    db.session.add(Observation(endpoint_id=e.id, certificate_id=cert.id, trusted=False, trust_error="unknown issuer"))
    db.session.commit()
    return e


def test_ignore_endpoint_toggle(client, seeded_endpoint):
    e = seeded_endpoint
    assert "ep.example:443" in client.get("/installations").get_data(as_text=True)
    assert "ep.example:443" not in client.get("/installations?view=ignored").get_data(as_text=True)
    r = client.post(f"/endpoints/{e.id}/ignore", data={"note": "lab box"})
    assert r.status_code == 302
    db.session.refresh(e)
    assert e.ignored and e.ignored_note == "lab box"
    assert "ep.example:443" in client.get("/installations?view=ignored").get_data(as_text=True)
    client.post(f"/endpoints/{e.id}/ignore")
    db.session.refresh(e)
    assert not e.ignored
    assert [x.action for x in AuditEvent.query.order_by(AuditEvent.id)] == ["endpoint.ignore", "endpoint.unignore"]
    assert client.post("/endpoints/9999/ignore").status_code == 404


def test_endpoint_page_and_installation_views(client, seeded_endpoint):
    e = seeded_endpoint
    r = client.get(f"/endpoints/{e.id}")
    assert r.status_code == 200 and "ep.example" in r.get_data(as_text=True)
    assert client.get("/endpoints/9999").status_code == 404
    for v in ("untrusted", "errors", "new", "ignored", "all", "bogus"):
        assert client.get(f"/installations?view={v}").status_code == 200
    assert "unknown issuer" in client.get("/installations?view=untrusted").get_data(as_text=True)
    e.last_error = "timed out"
    db.session.commit()
    assert "timed out" in client.get("/installations?view=errors").get_data(as_text=True)


def test_certificate_installations_tab_has_ignore_button(client, seeded_endpoint):
    cid = Certificate.query.one().id
    body = client.get(f"/certificates/{cid}?tab=installations").get_data(as_text=True)
    assert f"/endpoints/{seeded_endpoint.id}/ignore" in body


def test_activity_lists_events_and_ip_note(client):
    from certs import audit
    audit.record("watch")
    audit.record("import")
    db.session.commit()
    body = client.get("/activity").get_data(as_text=True)
    assert "no real client IPs yet" in body and "watch" in body and "import" in body
    body = client.get("/activity?action=import").get_data(as_text=True)
    assert "import" in body and '<span class="chip">watch</span>' not in body
    assert client.get("/activity?action=%00junk").status_code == 200


def test_settings_shows_rule(client):
    r = client.get("/settings")
    body = r.get_data(as_text=True)
    assert r.status_code == 200 and "a third of" in body and "10d639c8" in body
    assert "kreso@vinscak.net" in body


def test_nav_lights_up(client):
    import json, re
    body = client.get("/").get_data(as_text=True)
    menu = json.loads(re.search(r'id="shell-menu">(.*?)</script>', body, re.S).group(1))
    urls = {i["url"] for i in menu["items"]} | {menu["settings"]["url"]}
    for path in ("/installations", "/discovery", "/import", "/activity", "/settings"):
        assert path in urls


def test_overview_untrusted_endpoint_has_inline_ignore(client, seeded_endpoint):
    e = seeded_endpoint
    body = client.get("/").get_data(as_text=True)
    assert f"/endpoints/{e.id}/ignore" in body and "ep.example:443" in body and "untrusted" in body
    r = client.post(f"/endpoints/{e.id}/ignore", data={"next": "/"})
    assert r.status_code == 302 and r.headers["Location"] == "/"
    body = client.get("/").get_data(as_text=True)
    assert f"/endpoints/{e.id}/ignore" not in body
    from certs import queries
    assert queries.badge_counts(utcnow())["attention"] == 0


@pytest.mark.parametrize("nxt", ["/\evil.example", "//evil.example", "https://evil.example/", "http:/x", "relative"])
def test_ignore_next_open_redirect_blocked(client, seeded_endpoint, nxt):
    r = client.post(f"/endpoints/{seeded_endpoint.id}/ignore", data={"next": nxt})
    assert r.status_code == 302 and r.headers["Location"].startswith("/installations")


def test_target_schedule_defaults_from_kind(client):
    client.post("/targets", data={"kind": "host", "value": "h1.example", "enabled": "on"})
    client.post("/targets", data={"kind": "host", "value": "h2.example", "schedule": "", "enabled": "on"})
    client.post("/targets", data={"kind": "cidr", "value": "10.9.0.0/24", "enabled": "on"})
    got = {t.value: t.schedule for t in Target.query.all()}
    assert got == {"h1.example": "hourly", "h2.example": "hourly", "10.9.0.0/24": "nightly"}


def test_ignore_button_returns_under_prefix(client, seeded_endpoint):
    html = client.get("/installations", environ_base={"HTTP_X_FORWARDED_PREFIX": "/certs"}).get_data(as_text=True)
    assert 'name="next" value="/certs/installations"' in html
