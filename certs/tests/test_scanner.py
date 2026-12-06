import socket
import ssl
import threading
import time
from datetime import timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID

from certs import scanner
from certs.certparse import info_from_x509
from certs.extensions import db
from certs.inventory import upsert_certificate
from certs.jobs import last_run
from certs.models import Certificate, Endpoint, Observation, Target, TrustRoot, utcnow
from tests import pki

T = dict(connect_timeout=0.5, handshake_timeout=0.7)


class Srv:
    """Tiny threaded TCP server; `handler(conn)` runs per connection."""

    def __init__(self, handler):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.handler = handler
        self.conns = []
        self.t = threading.Thread(target=self._run, daemon=True)
        self.t.start()

    def _run(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.conns.append(conn)
            threading.Thread(target=self._one, args=(conn,), daemon=True).start()

    def _one(self, conn):
        try:
            conn.settimeout(5)
            self.handler(conn)
        except Exception:
            pass

    def close(self):
        self.sock.close()
        for c in self.conns:
            try:
                c.close()
            except OSError:
                pass


@pytest.fixture
def pki_pair(tmp_path):
    ca = pki.make_ca("Scan Test CA")
    key, leaf = pki.make_leaf(ca, "scan.test", ["scan.test"])
    f = tmp_path / "chain.pem"
    f.write_bytes(
        pki.pem(leaf) + pki.pem(ca[1])
    )
    k = tmp_path / "key.pem"
    k.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(f), str(k))
    return ca, leaf, ctx


def _tls_handler(ctx):
    def h(conn):
        with ctx.wrap_socket(conn, server_side=True) as s:
            s.recv(1)
    return h


@pytest.fixture
def tls_server(pki_pair):
    ca, leaf, ctx = pki_pair
    s = Srv(_tls_handler(ctx))
    s.ca, s.leaf = ca, leaf
    yield s
    s.close()


@pytest.fixture
def smtp_starttls_server(pki_pair):
    ca, leaf, ctx = pki_pair

    def h(conn):
        f = conn.makefile("rwb")
        f.write(b"220 test ESMTP\r\n")
        f.flush()
        assert f.readline().upper().startswith(b"EHLO")
        f.write(b"250-test\r\n250 STARTTLS\r\n")
        f.flush()
        assert f.readline().strip().upper() == b"STARTTLS"
        f.write(b"220 go ahead\r\n")
        f.flush()
        with ctx.wrap_socket(conn, server_side=True) as s:
            s.recv(1)

    s = Srv(h)
    s.ca, s.leaf = ca, leaf
    yield s
    s.close()


@pytest.fixture
def silent_tcp_server():
    s = Srv(lambda conn: time.sleep(5))
    yield s
    s.close()


@pytest.fixture
def http_server():
    def h(conn):
        conn.recv(100)
        conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
        conn.close()

    s = Srv(h)
    yield s
    s.close()


def test_probe_returns_leaf_and_chain(tls_server):
    r = scanner.probe("127.0.0.1", tls_server.port, "scan.test", **T)
    assert r.error is None
    assert len(r.chain_der) == 2
    leaf = x509.load_der_x509_certificate(r.chain_der[0])
    assert leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "scan.test"


def test_starttls_smtp(smtp_starttls_server, monkeypatch):
    monkeypatch.setattr(scanner, "STARTTLS_SMTP_PORTS", (smtp_starttls_server.port,))
    r = scanner.probe("127.0.0.1", smtp_starttls_server.port, None, **T)
    assert r.error is None
    assert len(r.chain_der) == 2


def test_silent_port_times_out(silent_tcp_server):
    t0 = time.monotonic()
    r = scanner.probe("127.0.0.1", silent_tcp_server.port, None, **T)
    assert time.monotonic() - t0 < T["handshake_timeout"] + 1
    assert r.error and not r.chain_der


def test_silent_starttls_port_times_out(silent_tcp_server, monkeypatch):
    monkeypatch.setattr(scanner, "STARTTLS_SMTP_PORTS", (silent_tcp_server.port,))
    t0 = time.monotonic()
    r = scanner.probe("127.0.0.1", silent_tcp_server.port, None, **T)
    assert time.monotonic() - t0 < T["handshake_timeout"] + 1
    assert r.error


def test_plain_http_port_is_error(http_server):
    r = scanner.probe("127.0.0.1", http_server.port, None, **T)
    assert r.error and not r.chain_der


def test_closed_port_is_error():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    r = scanner.probe("127.0.0.1", port, None, **T)
    assert r.error


def test_verify_trusted_and_untrusted():
    ca = pki.make_ca("V CA")
    _, leaf = pki.make_leaf(ca, "v.test", ["v.test"])
    chain = [pki.der(leaf), pki.der(ca[1])]
    now = utcnow().replace(tzinfo=None)
    from datetime import timezone
    now = now.replace(tzinfo=timezone.utc)
    assert scanner.verify_chain(chain, [ca[1]], now, "v.test") == (True, None)
    assert scanner.verify_chain(chain, [ca[1]], now, None) == (True, None)
    ok, err = scanner.verify_chain(chain, [], now, "v.test")
    assert ok is False and err
    ok, err = scanner.verify_chain(chain, [ca[1]], now, "other.test")
    assert ok is False and err
    other = pki.make_ca("Other CA")
    ok, err = scanner.verify_chain(chain, [other[1]], now, "v.test")
    assert ok is False and err


def test_verify_expired_leaf():
    from datetime import timezone
    ca = pki.make_ca("E CA")
    _, leaf = pki.make_leaf(ca, "e.test", ["e.test"], days=30)
    now = (utcnow() + timedelta(days=60)).replace(tzinfo=timezone.utc)
    ok, err = scanner.verify_chain([pki.der(leaf)], [ca[1]], now, "e.test")
    assert ok is False and err


def test_trust_root_table_extends_store(app):
    ca = pki.make_ca("Extra Root")
    row = upsert_certificate(info_from_x509(ca[1]), "import")
    db.session.add(TrustRoot(certificate_id=row.id))
    db.session.commit()
    roots = scanner.trust_roots()
    assert ca[1] in roots
    assert len(roots) > 10  # bundled root + certifi


def _target(ports, **kw):
    t = Target(kind="host", value="localhost", ports=ports, schedule="hourly", enabled=True, **kw)
    db.session.add(t)
    db.session.commit()
    return t


@pytest.fixture
def local_roots(monkeypatch):
    # make the scan's resolver deterministic and offline
    monkeypatch.setattr(
        scanner, "_resolve", lambda host: ["127.0.0.1"]
    )
    monkeypatch.setattr(scanner, "reverse_dns", lambda ip: None)


def test_scan_target_first_run_is_baseline(app, tls_server, pki_pair, local_roots):
    ca = tls_server.ca
    extra = upsert_certificate(info_from_x509(ca[1]), "import")
    db.session.add(TrustRoot(certificate_id=extra.id))
    t = _target([tls_server.port], sni="scan.test")
    app.config.update(SCAN_CONNECT_TIMEOUT=0.5, SCAN_HANDSHAKE_TIMEOUT=0.7)
    stats = scanner.scan_target(t, utcnow())
    assert stats["tls"] == 1 and stats["new_endpoints"] == 1 and stats["errors"] == 0
    ep = Endpoint.query.one()
    assert ep.baseline is True and ep.sni == "scan.test" and ep.last_error is None
    ob = Observation.query.one()
    assert ob.trusted is True
    assert Certificate.query.filter_by(common_name="scan.test").count() == 1

    # a new endpoint found in a later run is not baseline
    s2 = Srv(_tls_handler(pki_pair[2]))
    try:
        t.ports = [tls_server.port, s2.port]
        db.session.commit()
        stats = scanner.scan_target(t, utcnow())
        assert stats["new_endpoints"] == 1
        eps = {e.port: e for e in Endpoint.query.all()}
        assert eps[tls_server.port].baseline is True
        assert eps[s2.port].baseline is False
    finally:
        s2.close()


def test_scan_target_records_untrusted_and_bad_ports(app, tls_server, silent_tcp_server, http_server, local_roots):
    app.config.update(SCAN_CONNECT_TIMEOUT=0.5, SCAN_HANDSHAKE_TIMEOUT=0.7)
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    closed = s.getsockname()[1]
    s.close()
    t = _target([tls_server.port, silent_tcp_server.port, http_server.port, closed])
    t0 = time.monotonic()
    stats = scanner.scan_target(t, utcnow())
    assert time.monotonic() - t0 < 5
    assert stats["probed"] == 4 and stats["open"] == 3 and stats["tls"] == 1 and stats["errors"] == 2
    eps = {e.port: e for e in Endpoint.query.all()}
    assert closed not in eps
    assert eps[silent_tcp_server.port].last_error
    assert eps[http_server.port].last_error
    assert Observation.query.one().trusted is False


def test_scan_cidr_reverse_dns_reprobes_with_name(app, tls_server, monkeypatch):
    app.config.update(SCAN_CONNECT_TIMEOUT=0.5, SCAN_HANDSHAKE_TIMEOUT=0.7)
    monkeypatch.setattr(scanner, "reverse_dns", lambda ip: "scan.test")
    t = Target(kind="cidr", value="127.0.0.1/32", ports=[tls_server.port], schedule="nightly", enabled=True)
    db.session.add(t)
    db.session.commit()
    scanner.scan_target(t, utcnow())
    assert sorted(e.sni for e in Endpoint.query.all()) == ["", "scan.test"]


def test_scan_job_records_run(app, tls_server, local_roots):
    app.config.update(SCAN_CONNECT_TIMEOUT=0.5, SCAN_HANDSHAKE_TIMEOUT=0.7)
    _target([tls_server.port])
    run = scanner.scan("hosts")
    assert run.ok is True and run.stats["tls"] == 1
    assert last_run("scan-hosts").ok is True


def test_scan_job_survives_unresolvable_host(app, monkeypatch):
    def boom(host):
        raise OSError("no such host")

    monkeypatch.setattr(scanner, "_resolve", boom)
    _target([443])
    run = scanner.scan("hosts")
    assert run.ok is True and run.stats["errors"] >= 1


def test_expand_target(monkeypatch):
    monkeypatch.setattr(scanner, "_resolve", lambda h: ["10.1.1.1"])
    t = Target(kind="cidr", value="10.0.0.0/30", ports=[443, 25])
    out = scanner.expand_target(t)
    assert sorted(out) == sorted(
        [(ip, ip, p, None) for ip in ("10.0.0.1", "10.0.0.2") for p in (443, 25)]
    )
    h = Target(kind="host", value="www.example.test", ports=None)
    out = scanner.expand_target(h)
    assert len(out) == len(scanner.DEFAULT_PORTS)
    assert all(o[:2] == ("www.example.test", "10.1.1.1") and o[3] == "www.example.test" for o in out)


def test_seed_targets_idempotent(app):
    n = scanner.seed_targets()
    assert n > 0
    assert scanner.seed_targets() == 0
    total = Target.query.count()
    assert total == 8
    dmz = Target.query.filter_by(value="10.0.200.0/24").one()
    assert dmz.enabled is False and dmz.note == "needs gw-3600 rule"
    assert Target.query.filter_by(value="10.0.100.0/23").one().enabled is True
    mail = Target.query.filter_by(value="mail.home.vinscak.net").one()
    assert mail.ports == [25, 465, 587, 993]


def test_scan_job_continues_after_non_sql_failure(app, tls_server, local_roots, monkeypatch):
    app.config.update(SCAN_CONNECT_TIMEOUT=0.5, SCAN_HANDSHAKE_TIMEOUT=0.7)
    bad = _target([tls_server.port])
    bad.value = "bad.test"
    db.session.commit()
    _target([tls_server.port])
    real = scanner.scan_target

    def flaky(target, now):
        if target.value == "bad.test":
            raise RuntimeError("boom")
        return real(target, now)

    monkeypatch.setattr(scanner, "scan_target", flaky)
    run = scanner.scan("hosts")
    assert run.ok is True
    assert run.stats["errors"] == 1 and run.stats["tls"] == 1


def test_nightly_host_target_is_scanned_by_the_nightly_job(app, tls_server, local_roots):
    app.config.update(SCAN_CONNECT_TIMEOUT=0.5, SCAN_HANDSHAKE_TIMEOUT=0.7)
    t = _target([tls_server.port])
    t.schedule = "nightly"
    db.session.commit()
    assert scanner.scan("hosts").stats["probed"] == 0
    run = scanner.scan("sweep")
    assert run.stats["tls"] == 1


def _digest_box(monkeypatch):
    from certs import mailer
    box = []
    monkeypatch.setattr(mailer, "send", lambda subject, text, html, to: (box.append(text) or (True, "")))
    return box


def test_untrusted_at_baseline_is_silent_but_a_later_flip_alerts(app, tls_server, local_roots, monkeypatch):
    from certs import alerts
    from certs.models import AlertLog
    app.config.update(SCAN_CONNECT_TIMEOUT=0.5, SCAN_HANDSHAKE_TIMEOUT=0.7, DIGEST_HOUR=0)
    box = _digest_box(monkeypatch)
    t = _target([tls_server.port], sni="scan.test")
    n0 = utcnow()
    scanner.scan_target(t, n0)
    assert Observation.query.one().trusted is False
    alerts.maybe_send_digest(n0)
    assert box == []  # initial state is not reported
    assert AlertLog.query.filter_by(threshold="untrusted").count() == 1

    root = upsert_certificate(info_from_x509(tls_server.ca[1]), "import")
    tr = TrustRoot(certificate_id=root.id)
    db.session.add(tr)
    db.session.commit()
    n1 = n0 + timedelta(days=1)
    scanner.scan_target(t, n1)
    assert Observation.query.one().trusted is True
    alerts.maybe_send_digest(n1)
    assert box == [] and AlertLog.query.filter_by(threshold="untrusted").count() == 0

    db.session.delete(tr)
    db.session.commit()
    n2 = n0 + timedelta(days=2)
    scanner.scan_target(t, n2)
    alerts.maybe_send_digest(n2)
    assert len(box) == 1 and "scan.test" in box[0]


def test_new_endpoint_after_baseline_still_reported(app, tls_server, pki_pair, local_roots, monkeypatch):
    from certs import alerts
    app.config.update(SCAN_CONNECT_TIMEOUT=0.5, SCAN_HANDSHAKE_TIMEOUT=0.7, DIGEST_HOUR=0)
    box = _digest_box(monkeypatch)
    t = _target([tls_server.port], sni="scan.test")
    n0 = utcnow()
    scanner.scan_target(t, n0)
    alerts.maybe_send_digest(n0)
    s2 = Srv(_tls_handler(pki_pair[2]))
    try:
        t.ports = [tls_server.port, s2.port]
        db.session.commit()
        n1 = n0 + timedelta(days=1)
        scanner.scan_target(t, n1)
        alerts.maybe_send_digest(n1)
    finally:
        s2.close()
    assert len(box) == 1 and str(s2.port) in box[0] and "New endpoints" in box[0]


def test_scan_records_served_intermediate(app, local_roots):
    from cryptography.hazmat.primitives import hashes
    root = pki.make_ca("Root R")
    # build a real intermediate signed by root
    import datetime as dt
    from cryptography import x509 as X
    from cryptography.hazmat.primitives.asymmetric import ec
    ikey = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    inter = (X.CertificateBuilder().subject_name(pki._name("Inter I")).issuer_name(root[1].subject)
             .public_key(ikey.public_key()).serial_number(X.random_serial_number())
             .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=700))
             .add_extension(X.BasicConstraints(ca=True, path_length=0), critical=True)
             .add_extension(X.SubjectKeyIdentifier.from_public_key(ikey.public_key()), critical=False)
             .sign(root[0], hashes.SHA256()))
    _, leaf = pki.make_leaf((ikey, inter), "i.test", ["i.test"])
    chain = [pki.der(leaf), pki.der(inter)]
    res = scanner.ProbeResult(chain, None)
    t = _target([443])
    scanner._record(t.id, True, ("i.test", "127.0.0.1", 443, "i.test", True, res), [root[1]], utcnow())
    db.session.commit()
    row = Certificate.query.filter_by(common_name="Inter I").one()
    assert row.is_ca is True and [s.source for s in row.sources] == ["scan"]
