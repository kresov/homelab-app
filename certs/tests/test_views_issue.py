import base64
import io
import re
import zipfile
from datetime import datetime, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs12

from certs import issuer
from certs.certparse import info_from_x509
from certs.extensions import db
from certs.inventory import upsert_certificate
from certs.models import AuditEvent, Certificate, FormNonce
from tests import pki
from tests.test_views_inventory import seeded  # noqa: F401


class FakeCA:
    """Stands in for StepCA: signs CSRs locally with a throw-away CA."""

    def __init__(self):
        self.ca = pki.make_ca("Fake Issuing CA")
        self.sign_calls = []
        self.revoke_calls = []
        self.fail = None

    def sign(self, csr_pem, not_after, usages):
        self.sign_calls.append((csr_pem, not_after, tuple(usages)))
        if self.fail:
            raise issuer.StepCAError(self.fail)
        csr = x509.load_pem_x509_csr(csr_pem.encode())
        ca_key, ca_cert = self.ca
        now = datetime.now(timezone.utc)
        b = (
            x509.CertificateBuilder().subject_name(csr.subject).issuer_name(ca_cert.subject)
            .public_key(csr.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(not_after.replace(tzinfo=timezone.utc))
        )
        for ext in csr.extensions:
            b = b.add_extension(ext.value, ext.critical)
        cert = b.sign(ca_key, hashes.SHA256())
        chain = pki.pem(cert) + pki.pem(ca_cert) + getattr(self, "extra_chain", "").encode()
        return pki.pem(cert).decode(), chain.decode()

    def revoke(self, serial_dec, reason_code, reason):
        if self.fail:
            raise issuer.StepCAError(self.fail)
        self.revoke_calls.append((serial_dec, reason_code, reason))


@pytest.fixture
def fake_ca(monkeypatch):
    fake = FakeCA()
    monkeypatch.setattr(issuer.StepCA, "from_config", classmethod(lambda cls, app: fake))
    return fake


def _nonce(client, mode="generate"):
    body = client.get(f"/issue?mode={mode}").get_data(as_text=True)
    return re.search(r'name="nonce" value="([^"]+)"', body).group(1)


def _gen(client, **over):
    data = {"mode": "generate", "nonce": _nonce(client), "common_name": "vpn.home.vinscak.net", "sans": "ip: 10.0.20.57",
            "key_type": "ec", "usage_client": "on", "lifetime": "30d", "download": "p12", "legacy_p12": "on"}
    data.update(over)
    data = {k: v for k, v in data.items() if v is not None}
    return client.post("/issue", data=data)


def test_generate_p12_legacy_result_page(client, fake_ca):
    r = _gen(client)
    assert r.status_code == 200
    assert "no-store" in r.headers["Cache-Control"]
    body = r.get_data(as_text=True)
    m = re.search(r'class="pw"[^>]*>([^<]+)<', body)
    assert m
    pw = m.group(1).strip()
    href = re.search(r'href="data:application/x-pkcs12;base64,([^"]+)"', body).group(1)
    key, cert, chain = pkcs12.load_key_and_certificates(base64.b64decode(href), pw.encode())
    assert key is not None and cert.subject.rfc4514_string() == "CN=vpn.home.vinscak.net"
    assert fake_ca.sign_calls[0][2] == ("client",)
    c = Certificate.query.filter_by(common_name="vpn.home.vinscak.net").one()
    assert c.issued_by_app and c.stepca_provisioner == "certs-app"


def test_generate_pem_zip(client, fake_ca):
    body = _gen(client, download="pem", legacy_p12=None).get_data(as_text=True)
    href = re.search(r'href="data:application/zip;base64,([^"]+)"', body).group(1)
    z = zipfile.ZipFile(io.BytesIO(base64.b64decode(href)))
    assert len(z.namelist()) == 3
    assert any(b"PRIVATE KEY" in z.read(n) for n in z.namelist())
    assert 'class="pw"' not in body


def test_generate_key_never_persisted(client, fake_ca, app):
    body = _gen(client).get_data(as_text=True)
    pw = re.search(r'class="pw"[^>]*>([^<]+)<', body).group(1).strip()
    from sqlalchemy import inspect, text
    with db.engine.connect() as conn:
        for t in inspect(db.engine).get_table_names():
            for row in conn.execute(text(f"select * from {t}")):
                blob = " ".join(str(x) for x in row)
                assert "PRIVATE KEY" not in blob and pw not in blob
    ev = AuditEvent.query.filter_by(action="issue").one()
    assert set(ev.detail) == {"mode", "key_type", "usage", "lifetime", "download"}
    assert ev.certificate_id is not None


def test_refresh_does_not_show_key_again(client, fake_ca):
    _gen(client)
    r = client.get("/issue")
    assert r.status_code == 200 and "pkcs12" not in r.get_data(as_text=True)


def test_double_submit_same_nonce(client, fake_ca):
    n = _nonce(client)
    assert _gen(client, nonce=n).status_code == 200
    r = _gen(client, nonce=n)
    body = r.get_data(as_text=True)
    assert "already submitted" in body and "data:application" not in body
    assert len(fake_ca.sign_calls) == 1


def test_unknown_nonce(client, fake_ca):
    body = _gen(client, nonce="nope").get_data(as_text=True)
    assert "expired" in body and not fake_ca.sign_calls


def _csr_post(client, csr, **over):
    data = {"mode": "csr", "nonce": _nonce(client, "csr"), "csr_text": csr, "usage_server": "on", "lifetime": "90d"}
    data.update(over)
    return client.post("/issue", data=data)


def test_csr_mode_redirects_to_detail(client, fake_ca):
    csr = pki.make_csr("nas.home.vinscak.net", ["nas.home.vinscak.net"]).decode()
    r = _csr_post(client, csr)
    assert r.status_code == 302
    c = Certificate.query.filter_by(common_name="nas.home.vinscak.net").one()
    assert r.headers["Location"].endswith(f"/certificates/{c.id}")


def test_csr_file_upload(client, fake_ca):
    csr = pki.make_csr("f.home.vinscak.net", ["f.home.vinscak.net"])
    r = client.post("/issue", data={"mode": "csr", "nonce": _nonce(client, "csr"), "usage_server": "on", "lifetime": "24h",
                                    "csr_file": (io.BytesIO(csr), "x.csr")}, content_type="multipart/form-data")
    assert r.status_code == 302


def test_csr_garbage_error(client, fake_ca):
    r = _csr_post(client, "this is not a csr")
    assert r.status_code == 200 and "banner error" in r.get_data(as_text=True)
    assert not fake_ca.sign_calls


def test_csr_bad_signature_error(client, fake_ca, monkeypatch):
    from certs import certparse
    csr = pki.make_csr("bad.example", ["bad.example"]).decode()
    real = certparse.parse_csr

    def bad(data):
        from dataclasses import replace
        return replace(real(data), signature_valid=False)

    monkeypatch.setattr("certs.views.issue.parse_csr", bad)
    body = _csr_post(client, csr).get_data(as_text=True)
    assert "signature" in body and not fake_ca.sign_calls


def test_needs_a_usage(client, fake_ca):
    body = _gen(client, usage_client=None).get_data(as_text=True)
    assert "at least one" in body and not fake_ca.sign_calls


def test_bad_common_name_friendly(client, fake_ca):
    r = _gen(client, sans="ip: not-an-ip")
    assert r.status_code == 200 and "banner error" in r.get_data(as_text=True)


def test_lifetime_capped_at_issuing_ca(client, fake_ca):
    body = _gen(client, lifetime="until", until_date="2035-01-01").get_data(as_text=True)
    assert "28.10.2031" in body and not fake_ca.sign_calls


def test_until_date_ok(client, fake_ca):
    assert _gen(client, lifetime="until", until_date="2027-01-01").status_code == 200
    assert fake_ca.sign_calls[0][1].year == 2027


def test_stepca_error_shown(client, fake_ca):
    fake_ca.fail = "provisioner says no"
    body = _gen(client).get_data(as_text=True)
    assert "provisioner says no" in body and "banner error" in body


def test_not_configured_disables_issue(client):
    body = client.get("/issue").get_data(as_text=True)
    assert "step-ca issuing isn" in body
    assert re.search(r'<button class="btn primary" type="submit" disabled>', body)
    r = client.post("/issue", data={"mode": "generate", "nonce": "x", "common_name": "a.example", "usage_server": "on", "lifetime": "30d", "key_type": "ec"})
    assert r.status_code == 200 and "isn" in r.get_data(as_text=True)


def test_revoke_only_app_issued(client, fake_ca, seeded):
    acme = seeded["later"]
    assert client.post(f"/certificates/{acme.id}/revoke", data={"reason_code": "0"}).status_code == 400
    assert client.post(f"/certificates/{seeded['revoked'].id}/revoke", data={"reason_code": "0"}).status_code == 400
    here = seeded["here"]
    r = client.post(f"/certificates/{here.id}/revoke", data={"reason_code": "1"})
    assert r.status_code == 302
    db.session.refresh(here)
    assert here.revoked_at is not None and "keyCompromise" in here.revoked_reason
    assert fake_ca.revoke_calls[0][0] == str(int(here.serial_hex, 16)) and fake_ca.revoke_calls[0][1] == 1
    assert AuditEvent.query.filter_by(action="revoke", certificate_id=here.id).count() == 1


def test_revoke_bad_reason_and_error(client, fake_ca, seeded):
    here = seeded["here"]
    assert client.post(f"/certificates/{here.id}/revoke", data={"reason_code": "99"}).status_code == 400
    fake_ca.fail = "boom"
    r = client.post(f"/certificates/{here.id}/revoke", data={"reason_code": "0"}, follow_redirects=True)
    assert r.status_code == 200 and "boom" in r.get_data(as_text=True)
    db.session.refresh(here)
    assert here.revoked_at is None


def test_revoke_button_visibility(client, seeded):
    assert "/revoke" in client.get(f"/certificates/{seeded['here'].id}").get_data(as_text=True)
    assert "/revoke" not in client.get(f"/certificates/{seeded['later'].id}").get_data(as_text=True)
    assert "/revoke" not in client.get(f"/certificates/{seeded['revoked'].id}").get_data(as_text=True)


def test_csrf_enforced_on_issue():
    from certs import create_app
    app = create_app({"TESTING": True, "SQLALCHEMY_DATABASE_URI": "sqlite://", "WTF_CSRF_ENABLED": True})
    with app.app_context():
        db.create_all()
        assert app.test_client().post("/issue", data={"mode": "generate"}).status_code == 400
        assert app.test_client().post("/certificates/1/revoke", data={}).status_code == 400


def test_issue_nav_and_recent(client, fake_ca):
    _gen(client)
    body = client.get("/issue").get_data(as_text=True)
    assert "Recently issued here" in body and "vpn.home.vinscak.net" in body


def _short_intermediate_ca(fake, days=400):
    """Make the fake's chain carry a (non-root) intermediate that expires in `days` days."""
    from datetime import timedelta
    from cryptography.hazmat.primitives.asymmetric import ec
    root_key, root = fake.ca
    ik = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Fake Intermediate")])
    inter = (x509.CertificateBuilder().subject_name(name).issuer_name(root.subject).public_key(ik.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
             .not_valid_after(now + timedelta(days=days))
             .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True).sign(root_key, hashes.SHA256()))
    fake.ca = (ik, inter)
    fake.extra_chain = pki.pem(root).decode()
    return (now + timedelta(days=days)).date()


def test_cap_learned_from_intermediate_in_chain(client, fake_ca, caplog):
    end = _short_intermediate_ca(fake_ca)
    assert _gen(client).status_code == 200  # first issue teaches the cap
    body = client.get("/issue").get_data(as_text=True)
    assert end.strftime("%d.%m.%Y") in body
    late = _gen(client, lifetime="until", until_date="2031-01-01").get_data(as_text=True)
    assert end.strftime("%d.%m.%Y") in late and len(fake_ca.sign_calls) == 1
    assert "before ISSUING_CA_NOT_AFTER" in caplog.text


def test_unparseable_cap_config_does_not_500(client, fake_ca, app, caplog):
    app.config["ISSUING_CA_NOT_AFTER"] = "not-a-date"
    assert client.get("/issue").status_code == 200
    assert _gen(client).status_code == 200
    assert "ISSUING_CA_NOT_AFTER" in caplog.text


def test_non_json_stepca_response_friendly(client, monkeypatch):
    ca = issuer.StepCA("https://ca.test", "certs-app", "pw")

    def boom(*a, **k):
        raise ValueError("not json")  # what a raw requests.JSONDecodeError subclasses

    monkeypatch.setattr(ca, "sign", boom)
    monkeypatch.setattr(issuer.StepCA, "from_config", classmethod(lambda cls, app: ca))
    r = _gen(client)
    assert r.status_code == 200 and "banner error" in r.get_data(as_text=True)


def test_repeat_after_failed_sign_wording(client, fake_ca):
    fake_ca.fail = "nope"
    n = _nonce(client)
    _gen(client, nonce=n)
    body = _gen(client, nonce=n).get_data(as_text=True)
    assert "If a certificate was issued it&#39;s in Activity" in body


def test_csr_issue_stores_issuing_ca_so_chain_download_has_two_certs(client, fake_ca):
    csr = pki.make_csr("chain.home.vinscak.net", ["chain.home.vinscak.net"]).decode()
    assert _csr_post(client, csr).status_code == 302
    leaf = Certificate.query.filter_by(common_name="chain.home.vinscak.net").one()
    ca = Certificate.query.filter_by(common_name="Fake Issuing CA").one()
    assert ca.is_ca and [s.source for s in ca.sources] == ["stepca"] and not ca.issued_by_app
    body = client.get(f"/certificates/{leaf.id}/download?what=chain").get_data(as_text=True)
    assert body.count("BEGIN CERTIFICATE") == 2


def test_generate_issue_also_stores_issuing_ca(client, fake_ca):
    assert _gen(client).status_code == 200
    assert Certificate.query.filter_by(common_name="Fake Issuing CA", is_ca=True).count() == 1


def test_sign_failure_with_odd_response_is_logged_without_secrets(client, fake_ca, caplog):
    import logging
    fake_ca.sign = lambda *a: (_ for _ in ()).throw(KeyError("crt"))
    with caplog.at_level(logging.WARNING):
        r = _gen(client)
    assert r.status_code == 200 and "could not issue" in r.get_data(as_text=True)
    rec = [x for x in caplog.records if "issue" in x.getMessage().lower() and x.exc_info]
    assert rec


def test_csrf_error_is_friendly_page_in_app_shell():
    from certs import create_app
    app = create_app({"TESTING": True, "SQLALCHEMY_DATABASE_URI": "sqlite://", "WTF_CSRF_ENABLED": True})
    assert app.config["WTF_CSRF_TIME_LIMIT"] is None  # a long-open Issue form must not expire
    with app.app_context():
        db.create_all()
        r = app.test_client().post("/issue", data={"mode": "generate"})
        body = r.get_data(as_text=True)
        assert r.status_code == 400
        assert "security token" in body and "Overview" in body and 'id="shell-menu"' in body
        assert "CSRF" not in body
