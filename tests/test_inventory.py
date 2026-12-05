from certs.certparse import info_from_x509
from certs.extensions import db
from certs.inventory import upsert_certificate
from certs.models import Certificate, CertSource
from tests import pki


def _info():
    ca = pki.make_ca("CA")
    _, c = pki.make_leaf(ca, "x", ["x.example"])
    return info_from_x509(c)


def test_upsert_merges_sources(app):
    info = _info()
    upsert_certificate(info, "scan")
    db.session.commit()
    upsert_certificate(info, "stepca", provisioner="acme")
    db.session.commit()
    assert Certificate.query.count() == 1
    assert CertSource.query.count() == 2
    assert Certificate.query.one().stepca_provisioner == "acme"


def test_upsert_keeps_issued_by_app(app):
    info = _info()
    upsert_certificate(info, "stepca", issued_by_app=True)
    db.session.commit()
    c = upsert_certificate(info, "stepca", issued_by_app=None)
    db.session.commit()
    assert c.issued_by_app is True
    assert CertSource.query.count() == 1
