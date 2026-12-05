"""CA certificates found only by scanning are watched only when they chain to a HomeLab/trusted root."""
import ssl
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID

from certs import alerts, queries, rules, scanner
from certs.certparse import info_from_x509
from certs.extensions import db
from certs.inventory import upsert_certificate
from certs.models import Certificate, Target, TrustRoot, utcnow
from tests import pki
from tests.test_scanner import Srv, _target, _tls_handler, local_roots  # noqa: F401


def make_intermediate(ca, name):
    ca_key, ca_cert = ca
    key = pki._key("ec")
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(pki._name(name))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=20))  # expires soon: would alert if watched
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return key, cert


def _add(cert, source):
    row = upsert_certificate(info_from_x509(cert), source)
    db.session.commit()
    return row


def _watched(row):
    return rules.annotate([db.session.get(Certificate, row.id)], utcnow())[row.id].watched


def _serve(app, tmp_path, leaf_key, leaf, inter, local):
    f = tmp_path / "c.pem"
    f.write_bytes(pki.pem(leaf) + pki.pem(inter[1]))
    k = tmp_path / "k.pem"
    k.write_bytes(leaf_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(f), str(k))
    srv = Srv(_tls_handler(ctx))
    app.config.update(SCAN_CONNECT_TIMEOUT=0.5, SCAN_HANDSHAKE_TIMEOUT=0.7)
    t = _target([srv.port], sni="x.test")
    try:
        scanner.scan_target(t, utcnow())
    finally:
        srv.close()


def test_scan_stores_but_does_not_watch_public_intermediate(app, tmp_path, local_roots):
    public_root = pki.make_ca("Public Root")
    inter = make_intermediate(public_root, "Public R11")
    lk, leaf = pki.make_leaf(inter, "x.test", ["x.test"])
    _serve(app, tmp_path, lk, leaf, inter, local_roots)
    row = Certificate.query.filter_by(common_name="Public R11").one()
    assert row.is_ca and not _watched(row)
    now = utcnow()
    assert all(i.cert_id != row.id for i in alerts.collect(now) if i.cert_id)
    rows = queries.load(now)
    assert not [c for c, st in rows if c.id == row.id and st.watched]
    assert not [c for c, st in rows if c.id == row.id and st.alerts]


def test_scan_watches_intermediate_from_trust_root(app, tmp_path, local_roots):
    root = pki.make_ca("Lab Root")
    rrow = _add(root[1], "import")
    db.session.add(TrustRoot(certificate_id=rrow.id))
    db.session.commit()
    inter = make_intermediate(root, "Lab Issuing")
    lk, leaf = pki.make_leaf(inter, "x.test", ["x.test"])
    _serve(app, tmp_path, lk, leaf, inter, local_roots)
    row = Certificate.query.filter_by(common_name="Lab Issuing").one()
    assert {s.source for s in row.sources} == {"scan"}
    assert _watched(row)


def test_intermediate_below_intermediate_chains(app):
    root = pki.make_ca("Lab Root")
    db.session.add(TrustRoot(certificate_id=_add(root[1], "scan").id))
    db.session.commit()
    mid = make_intermediate(root, "Mid")
    low = make_intermediate(mid, "Low")
    assert _watched(_add(mid[1], "scan")) and _watched(_add(low[1], "scan"))


def test_same_name_forged_issuer_does_not_chain(app):
    root = pki.make_ca("Lab Root")
    db.session.add(TrustRoot(certificate_id=_add(root[1], "import").id))
    db.session.commit()
    fake = pki.make_ca("Lab Root")  # same DN, different key
    inter = make_intermediate(fake, "Forged")
    assert not _watched(_add(inter[1], "scan"))


def test_bundled_homelab_root_counts(app, tmp_path, monkeypatch):
    root = pki.make_ca("Bundled Root")
    f = tmp_path / "root.crt"
    f.write_bytes(pki.pem(root[1]))
    monkeypatch.setattr(rules, "BUNDLED_ROOT", f)
    inter = make_intermediate(root, "Bundled Issuing")
    assert _watched(_add(root[1], "scan")) and _watched(_add(inter[1], "scan"))


def test_stepca_source_ca_is_watched(app):
    inter = make_intermediate(pki.make_ca("Elsewhere"), "Step Inter")
    assert _watched(_add(inter[1], "stepca"))


def test_imported_ca_is_watched(app):
    assert _watched(_add(pki.make_ca("Imported CA")[1], "import"))


def test_override_true_on_scan_only_public_ca(app):
    row = _add(make_intermediate(pki.make_ca("Pub"), "Pub Inter")[1], "scan")
    assert not _watched(row)
    row.watched_override = True
    db.session.commit()
    assert _watched(row)
    row.watched_override = False
    db.session.commit()
    assert not _watched(row)
