"""Inventory writes shared by the step-ca sync, the scanner and imports."""
from datetime import datetime

from .certparse import CertInfo
from .extensions import db
from .models import Certificate, CertSource, utcnow


def upsert_certificate(
    info: CertInfo,
    source: str,
    *,
    provisioner: str | None = None,
    issued_by_app: bool | None = None,
    revoked_at: datetime | None = None,
    revoked_reason: str | None = None,
) -> Certificate:
    """Insert or update a certificate by sha256 and touch its source. The caller commits."""
    now = utcnow()
    cert = Certificate.query.filter_by(sha256=info.sha256).one_or_none()
    if cert is None:
        cert = Certificate(
            sha256=info.sha256,
            first_seen=now,
            serial_hex=info.serial_hex,
            subject_dn=info.subject_dn,
            common_name=info.common_name,
            sans=list(info.sans),
            issuer_dn=info.issuer_dn,
            aki=info.aki,
            ski=info.ski,
            not_before=info.not_before,
            not_after=info.not_after,
            key_type=info.key_type,
            sig_alg=info.sig_alg,
            is_ca=info.is_ca,
            eku=list(info.eku),
            pem=info.pem,
            issued_by_app=False,
        )
        db.session.add(cert)
    cert.last_seen = now
    if provisioner is not None:
        cert.stepca_provisioner = provisioner
    if issued_by_app:
        cert.issued_by_app = True
    if revoked_at is not None:
        cert.revoked_at = revoked_at
        cert.revoked_reason = revoked_reason
    db.session.flush()

    src = CertSource.query.filter_by(certificate_id=cert.id, source=source).one_or_none()
    if src is None:
        db.session.add(CertSource(certificate_id=cert.id, source=source, first_seen=now, last_seen=now))
    else:
        src.last_seen = now
    db.session.flush()
    return cert
