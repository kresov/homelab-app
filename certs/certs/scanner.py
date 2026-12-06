"""TLS scanner: probe hosts/subnets, record the served chain, check trust, upsert the inventory."""
import functools
import ipaddress
import logging
import socket
import ssl
import time
import warnings
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import certifi
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.verification import PolicyBuilder, Store
from flask import current_app
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from . import BUNDLED_ROOT
from .certparse import CertParseError, info_from_x509
from .extensions import db
from .inventory import upsert_certificate
from .jobs import job_run
from .models import AlertLog, Certificate, Endpoint, JobRun, Observation, Target, TrustRoot, utcnow

log = logging.getLogger(__name__)

DEFAULT_PORTS = (443, 465, 587, 25, 636, 993, 995, 5001, 8006, 8007, 8443, 9000)
STARTTLS_SMTP_PORTS = (25, 587)
EHLO_NAME = "homelab.home.vinscak.net"

SEED_CIDRS = [
    ("10.0.100.0/23", True, None),
    ("10.0.200.0/24", False, "needs gw-3600 rule"),
]
SEED_HOSTS = [
    ("webmail.vinscak.net", [443]),
    ("www.vinscak.net", [443]),
    ("infisical.home.vinscak.net", [443]),
    ("ca.home.vinscak.net", [9000]),
    ("mail.home.vinscak.net", [25, 465, 587, 993]),
    ("homelab.home.vinscak.net", [443]),
]


@dataclass
class ProbeResult:
    chain_der: list[bytes]
    error: str | None


def _client_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")  # we inspect, we don't trust: see old servers too
    except ssl.SSLError:
        pass
    return ctx


def _read_smtp_reply(f, deadline: float, sock: socket.socket) -> str:
    """Read a (possibly multi-line) SMTP reply; return its last line."""
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("timed out")
        sock.settimeout(remaining)
        line = f.readline(1024)
        if not line:
            raise ConnectionError("connection closed")
        text = line.decode("latin-1").rstrip("\r\n")
        if len(text) < 4 or text[3] != "-":
            return text


def _starttls_smtp(sock: socket.socket, deadline: float) -> None:
    f = sock.makefile("rwb")
    try:
        banner = _read_smtp_reply(f, deadline, sock)
        if not banner.startswith("220"):
            raise ConnectionError(f"unexpected SMTP banner: {banner[:60]}")
        f.write(f"EHLO {EHLO_NAME}\r\n".encode())
        f.flush()
        ehlo = _read_smtp_reply(f, deadline, sock)
        if not ehlo.startswith("250"):
            raise ConnectionError(f"EHLO refused: {ehlo[:60]}")
        f.write(b"STARTTLS\r\n")
        f.flush()
        reply = _read_smtp_reply(f, deadline, sock)
        if not reply.startswith("220"):
            raise ConnectionError(f"STARTTLS refused: {reply[:60]}")
    finally:
        try:
            f.close()  # the socket stays open
        except OSError:
            pass


def _probe(host: str, port: int, sni: str | None, connect_timeout: float, handshake_timeout: float):
    """Returns (opened, ProbeResult). Never raises."""
    try:
        sock = socket.create_connection((host, port), timeout=connect_timeout)
    except OSError as exc:
        return False, ProbeResult([], f"connect failed: {exc}"[:200])
    try:
        deadline = time.monotonic() + handshake_timeout
        if port in STARTTLS_SMTP_PORTS:
            _starttls_smtp(sock, deadline)
        sock.settimeout(max(deadline - time.monotonic(), 0.05))
        with _client_context().wrap_socket(sock, server_hostname=sni or None) as tls:
            chain = tls.get_unverified_chain()
            der = [c if isinstance(c, bytes) else c.public_bytes(ssl.Encoding.DER) for c in chain or []]
        if not der:
            return True, ProbeResult([], "no certificate presented")
        return True, ProbeResult(der, None)
    except (TimeoutError, socket.timeout):
        return True, ProbeResult([], "timed out waiting for TLS handshake")
    except ssl.SSLError as exc:
        return True, ProbeResult([], f"not TLS / handshake failed: {exc.reason or exc}"[:200])
    except (OSError, ValueError) as exc:
        return True, ProbeResult([], f"{type(exc).__name__}: {exc}"[:200])
    finally:
        try:
            sock.close()
        except OSError:
            pass


def probe(host: str, port: int, sni: str | None, *, connect_timeout: float, handshake_timeout: float) -> ProbeResult:
    return _probe(host, port, sni, connect_timeout, handshake_timeout)[1]


@functools.cache
def _static_roots() -> tuple[x509.Certificate, ...]:
    roots = list(x509.load_pem_x509_certificates(BUNDLED_ROOT.read_bytes()))
    with warnings.catch_warnings():  # one certifi root has a non-positive serial; harmless for a trust anchor
        warnings.simplefilter("ignore")
        roots += x509.load_pem_x509_certificates(Path(certifi.where()).read_bytes())
    return tuple(roots)


def trust_roots() -> list[x509.Certificate]:
    roots = list(_static_roots())
    rows = (
        db.session.query(Certificate.pem)
        .join(TrustRoot, TrustRoot.certificate_id == Certificate.id)
        .all()
    )
    for (pem,) in rows:
        try:
            roots.append(x509.load_pem_x509_certificate(pem.encode()))
        except ValueError:
            log.warning("scanner: unparsable TrustRoot certificate skipped")
    return roots


def _subject(name: str) -> x509.GeneralName:
    try:
        return x509.IPAddress(ipaddress.ip_address(name))
    except ValueError:
        return x509.DNSName(name)


def verify_chain(
    chain_der: list[bytes], roots: list[x509.Certificate], now: datetime, sni: str | None = None
) -> tuple[bool, str | None]:
    """Verify the served chain. The name is checked only when `sni` is given; otherwise
    the chain is checked against the leaf's own first SAN (validity and trust only)."""
    if not roots:
        return False, "no trusted roots configured"
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    try:
        certs = [x509.load_der_x509_certificate(d) for d in chain_der]
        if not certs:
            return False, "empty chain"
        leaf, inter = certs[0], certs[1:]
        if sni:
            subject = _subject(sni)
        else:
            sans = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            names = list(sans)
            if not names:
                return False, "leaf has no subject alternative names"
            subject = names[0]
            if isinstance(subject, x509.DNSName) and subject.value.startswith("*."):
                subject = x509.DNSName("probe" + subject.value[1:])
        verifier = PolicyBuilder().store(Store(roots)).time(now).build_server_verifier(subject)
        verifier.verify(leaf, inter)
        return True, None
    except x509.ExtensionNotFound:
        return False, "leaf has no subject alternative names"
    except Exception as exc:  # noqa: BLE001 - VerificationError, ValueError, parse errors
        return False, (str(exc) or type(exc).__name__)[:200]


def _resolve(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
    return sorted({i[4][0] for i in infos})


def reverse_dns(ip: str) -> str | None:
    try:
        name = socket.gethostbyaddr(ip)[0]
    except (OSError, UnicodeError):
        return None
    return None if not name or name == ip else name


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def expand_target(target: Target) -> list[tuple[str, str, int, str | None]]:
    ports = [int(p) for p in (target.ports or DEFAULT_PORTS)]
    if target.kind == "cidr":
        net = ipaddress.ip_network(target.value, strict=False)
        return [(str(ip), str(ip), p, None) for ip in net.hosts() for p in ports]
    host = target.value
    if _is_ip(host):
        ips, sni = [host], target.sni or None
    else:
        ips, sni = _resolve(host), target.sni or host
    return [(host, ip, p, sni) for ip in ips for p in ports]


def _probe_item(item, cidr: bool, ct: float, ht: float):
    """Worker-thread job (no DB access). Returns a list of (host, ip, port, sni, opened, result)."""
    host, ip, port, sni = item
    opened, res = _probe(ip, port, sni, ct, ht)
    out = [(host, ip, port, sni, opened, res)]
    if cidr and opened and sni is None and not res.error:
        name = reverse_dns(ip)
        if name:
            opened2, res2 = _probe(ip, port, name, ct, ht)
            out.append((name, ip, port, name, opened2, res2))
    return out


def _record_once(target_id, first_run, result, roots, now):
    """Upsert endpoint, certificate and observation for one probe. Returns (created, is_tls)."""
    host, ip, port, sni, _opened, res = result
    sni_key = sni or ""
    ep = Endpoint.query.filter_by(ip=ip, port=port, sni=sni_key).one_or_none()
    created = ep is None
    if created:
        ep = Endpoint(
            host=host, ip=ip, port=port, sni=sni_key, target_id=target_id,
            baseline=first_run, first_seen=now,
        )
        db.session.add(ep)
    ep.last_seen = now
    if host and (not ep.host or ep.host == ep.ip):
        ep.host = host
    if ep.target_id is None:
        ep.target_id = target_id
    ep.protocol = "starttls-smtp" if port in STARTTLS_SMTP_PORTS else "tls"
    if res.error:
        ep.last_error = res.error
        db.session.flush()
        return created, False
    ep.last_error = None
    db.session.flush()
    try:
        certs = [x509.load_der_x509_certificate(d) for d in res.chain_der]
        info = info_from_x509(certs[0])
    except (ValueError, CertParseError) as exc:
        ep.last_error = f"unparsable certificate: {exc}"[:200]
        db.session.flush()
        return created, False
    cert = upsert_certificate(info, "scan")
    for extra in certs[1:]:  # served intermediates (and a served root) join the inventory, so chains can be built
        try:
            upsert_certificate(info_from_x509(extra), "scan")
        except (ValueError, CertParseError):
            continue
    trusted, err = verify_chain(res.chain_der, roots, now, sni or None)
    chain_hashes = [info_from_x509(c).sha256 for c in certs]
    ob = Observation.query.filter_by(endpoint_id=ep.id, certificate_id=cert.id).one_or_none()
    if ob is None:
        ob = Observation(endpoint_id=ep.id, certificate_id=cert.id, first_seen=now)
        db.session.add(ob)
    ob.last_seen = now
    ob.trusted = trusted
    ob.trust_error = err
    ob.chain_sha256s = chain_hashes
    db.session.flush()
    if created and ep.baseline and not trusted:
        # the initial state is not news: mark it reported, so only a later trusted -> untrusted flip alerts
        if AlertLog.query.filter_by(certificate_id=cert.id, threshold="untrusted").first() is None:
            db.session.add(AlertLog(certificate_id=cert.id, threshold="untrusted", sent_on=now))
            db.session.flush()
    return created, True


def _record(target_id, first_run, result, roots, now):
    """One savepoint per endpoint; a bad one never loses the rest. Returns (created, is_tls, db_error)."""
    try:
        try:
            with db.session.begin_nested():
                created, tls = _record_once(target_id, first_run, result, roots, now)
        except IntegrityError:
            # a concurrent writer inserted the same endpoint/certificate; it exists now
            with db.session.begin_nested():
                created, tls = _record_once(target_id, first_run, result, roots, now)
        return created, tls, False
    except SQLAlchemyError as exc:
        log.warning("scanner: skipping %s:%s: %s", result[1], result[2], type(exc).__name__)
        return False, False, True


def scan_target(target: Target, now: datetime) -> dict:
    stats = {"probed": 0, "open": 0, "tls": 0, "errors": 0, "new_endpoints": 0}
    cfg = current_app.config
    ct, ht = cfg["SCAN_CONNECT_TIMEOUT"], cfg["SCAN_HANDSHAKE_TIMEOUT"]
    target_id = target.id
    cidr = target.kind == "cidr"
    first_run = Endpoint.query.filter_by(target_id=target_id).first() is None
    try:
        items = expand_target(target)
    except (OSError, ValueError) as exc:
        log.warning("scanner: cannot expand target %s: %s", target.value, exc)
        stats["errors"] += 1
        return stats
    roots = trust_roots()
    stats["probed"] = len(items)
    with ThreadPoolExecutor(max_workers=max(1, int(cfg["SCAN_CONCURRENCY"]))) as pool:
        batches = list(pool.map(lambda it: _probe_item(it, cidr, ct, ht), items))
    for batch in batches:
        for result in batch:
            if not result[4]:
                continue  # closed port: skipped
            stats["open"] += 1
            created, tls, db_err = _record(target_id, first_run, result, roots, now)
            if db_err:
                stats["errors"] += 1
                continue
            if created:
                stats["new_endpoints"] += 1
            if tls:
                stats["tls"] += 1
            else:
                stats["errors"] += 1
    db.session.commit()
    return stats


def scan(kind: str = "hosts", target_id: int | None = None) -> JobRun:
    """kind 'hosts' = enabled targets (any kind) scheduled hourly, 'sweep' = enabled targets scheduled nightly."""
    if kind not in ("hosts", "sweep"):
        raise ValueError(f"unknown scan kind {kind!r}")
    with job_run(f"scan-{kind}") as run:
        q = Target.query.filter_by(enabled=True)
        if target_id is not None:
            q = q.filter_by(id=target_id)
        elif kind == "hosts":
            q = q.filter_by(schedule="hourly")
        else:
            q = q.filter_by(schedule="nightly")
        total = {"probed": 0, "open": 0, "tls": 0, "errors": 0, "new_endpoints": 0}
        for t in q.order_by(Target.id).all():
            try:
                s = scan_target(t, utcnow())
            except Exception as exc:  # noqa: BLE001 - one bad target must not stop the run
                db.session.rollback()
                log.warning("scanner: target %s failed: %s", t.id, type(exc).__name__)
                total["errors"] += 1
                continue
            for k in total:
                total[k] += s[k]
        run.stats = total
    return run


def seed_targets() -> int:
    """Insert the design seed list once; existing (kind, value) rows are left alone."""
    added = 0
    rows = [("cidr", v, None, "nightly", en, note) for v, en, note in SEED_CIDRS]
    rows += [("host", v, ports, "hourly", True, None) for v, ports in SEED_HOSTS]
    for kind, value, ports, schedule, enabled, note in rows:
        if Target.query.filter_by(kind=kind, value=value).first() is None:
            db.session.add(
                Target(kind=kind, value=value, ports=ports, schedule=schedule, enabled=enabled, note=note)
            )
            added += 1
    db.session.commit()
    return added
