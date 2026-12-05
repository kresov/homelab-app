from datetime import date, datetime, timezone

from sqlalchemy import ForeignKey, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .extensions import db


def utcnow() -> datetime:
    """Naive UTC, the storage convention for every timestamp."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Certificate(db.Model):
    __tablename__ = "certificate"

    id: Mapped[int] = mapped_column(primary_key=True)
    sha256: Mapped[str] = mapped_column(db.String(64), unique=True)
    serial_hex: Mapped[str] = mapped_column(db.String(80))
    subject_dn: Mapped[str] = mapped_column(db.Text)
    common_name: Mapped[str | None] = mapped_column(db.String(255))
    sans: Mapped[list] = mapped_column(db.JSON, default=list)
    issuer_dn: Mapped[str] = mapped_column(db.Text)
    aki: Mapped[str | None] = mapped_column(db.String(80))
    ski: Mapped[str | None] = mapped_column(db.String(80))
    not_before: Mapped[datetime]
    not_after: Mapped[datetime]
    key_type: Mapped[str] = mapped_column(db.String(40))
    sig_alg: Mapped[str] = mapped_column(db.String(80))
    is_ca: Mapped[bool] = mapped_column(default=False)
    eku: Mapped[list] = mapped_column(db.JSON, default=list)
    pem: Mapped[str] = mapped_column(db.Text)
    watched_override: Mapped[bool | None]
    revoked_at: Mapped[datetime | None]
    revoked_reason: Mapped[str | None] = mapped_column(db.String(255))
    stepca_provisioner: Mapped[str | None] = mapped_column(db.String(120))
    issued_by_app: Mapped[bool] = mapped_column(default=False)
    first_seen: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(default=utcnow)

    sources: Mapped[list["CertSource"]] = relationship(back_populates="certificate", cascade="all, delete-orphan")


class CertSource(db.Model):
    __tablename__ = "cert_source"
    __table_args__ = (UniqueConstraint("certificate_id", "source"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    certificate_id: Mapped[int] = mapped_column(ForeignKey("certificate.id"))
    source: Mapped[str] = mapped_column(db.String(20))  # stepca / scan / import
    first_seen: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(default=utcnow)

    certificate: Mapped[Certificate] = relationship(back_populates="sources")


class Target(db.Model):
    __tablename__ = "target"

    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(db.String(10))  # cidr / host
    value: Mapped[str] = mapped_column(db.String(255))
    ports: Mapped[list | None] = mapped_column(db.JSON)  # null = defaults
    sni: Mapped[str | None] = mapped_column(db.String(255))
    schedule: Mapped[str] = mapped_column(db.String(10), default="nightly")  # hourly / nightly
    enabled: Mapped[bool] = mapped_column(default=True)
    note: Mapped[str | None] = mapped_column(db.Text)


class Endpoint(db.Model):
    __tablename__ = "endpoint"
    __table_args__ = (UniqueConstraint("ip", "port", "sni"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    host: Mapped[str | None] = mapped_column(db.String(255))
    ip: Mapped[str] = mapped_column(db.String(45))
    port: Mapped[int]
    sni: Mapped[str] = mapped_column(db.String(255), default="")  # "" = none, so the unique key works
    protocol: Mapped[str] = mapped_column(db.String(20), default="tls")
    target_id: Mapped[int | None] = mapped_column(ForeignKey("target.id"))
    first_seen: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(default=utcnow)
    last_error: Mapped[str | None] = mapped_column(db.Text)
    ignored: Mapped[bool] = mapped_column(default=False)
    ignored_note: Mapped[str | None] = mapped_column(db.Text)
    baseline: Mapped[bool] = mapped_column(default=False)


class Observation(db.Model):
    __tablename__ = "observation"

    id: Mapped[int] = mapped_column(primary_key=True)
    endpoint_id: Mapped[int] = mapped_column(ForeignKey("endpoint.id"))
    certificate_id: Mapped[int] = mapped_column(ForeignKey("certificate.id"))
    chain_sha256s: Mapped[list] = mapped_column(db.JSON, default=list)
    trusted: Mapped[bool] = mapped_column(default=False)
    trust_error: Mapped[str | None] = mapped_column(db.Text)
    first_seen: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(default=utcnow)


class TrustRoot(db.Model):
    __tablename__ = "trust_root"

    id: Mapped[int] = mapped_column(primary_key=True)
    certificate_id: Mapped[int] = mapped_column(ForeignKey("certificate.id"), unique=True)


class AlertLog(db.Model):
    __tablename__ = "alert_log"
    __table_args__ = (UniqueConstraint("certificate_id", "threshold"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    certificate_id: Mapped[int] = mapped_column(ForeignKey("certificate.id"))
    threshold: Mapped[str] = mapped_column(db.String(20))  # 30/14/7/1/expired/untrusted
    sent_on: Mapped[datetime] = mapped_column(default=utcnow)


class DigestRun(db.Model):
    __tablename__ = "digest_run"

    id: Mapped[int] = mapped_column(primary_key=True)
    date: Mapped[date] = mapped_column(db.Date, unique=True)
    sent: Mapped[bool] = mapped_column(default=False)
    items: Mapped[int] = mapped_column(default=0)


class JobRun(db.Model):
    __tablename__ = "job_run"

    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(db.String(40))
    started: Mapped[datetime] = mapped_column(default=utcnow)
    finished: Mapped[datetime | None]
    ok: Mapped[bool | None]
    message: Mapped[str | None] = mapped_column(db.Text)
    stats: Mapped[dict | None] = mapped_column(db.JSON)


class JobRequest(db.Model):
    __tablename__ = "job_request"

    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(db.String(40))
    args: Mapped[dict | None] = mapped_column(db.JSON)
    requested_at: Mapped[datetime] = mapped_column(default=utcnow)
    taken_at: Mapped[datetime | None]


class AuditEvent(db.Model):
    __tablename__ = "audit_event"

    id: Mapped[int] = mapped_column(primary_key=True)
    time: Mapped[datetime] = mapped_column(default=utcnow)
    action: Mapped[str] = mapped_column(db.String(40))
    certificate_id: Mapped[int | None] = mapped_column(ForeignKey("certificate.id"))
    detail: Mapped[dict | None] = mapped_column(db.JSON)
    client_ip: Mapped[str | None] = mapped_column(db.String(45))
    user_agent: Mapped[str | None] = mapped_column(db.String(255))


class FormNonce(db.Model):
    __tablename__ = "form_nonce"

    id: Mapped[int] = mapped_column(primary_key=True)
    nonce: Mapped[str] = mapped_column(db.String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    used_at: Mapped[datetime | None]
