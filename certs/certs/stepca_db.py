"""Read-only sync of what step-ca issued, from its PostgreSQL (nosql layout).

Every table has two bytea columns, `nkey` and `nvalue`:
  x509_certs          nkey = decimal serial (text), nvalue = DER certificate
  x509_certs_data     nkey = serial, nvalue = JSON of db.CertificateData
                      (smallstep/certificates v0.30.2 db/db.go):
                        {"provisioner": {"id", "name", "type"}, "ra": {...}}
  revoked_x509_certs  nkey = serial, nvalue = JSON of db.RevokedCertificateInfo,
                      which has no json tags, so keys are the Go field names:
                        Serial, ProvisionerID, ReasonCode (int), Reason,
                        RevokedAt (RFC 3339), ExpiresAt, TokenID, MTLS, ACME
Only x509_certs is required. Nothing here ever writes to step-ca's database.
"""
import json
import logging
from dataclasses import dataclass
from datetime import datetime, timezone

from cryptography import x509
from flask import current_app
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from .certparse import CertParseError, info_from_x509
from .extensions import db
from .inventory import upsert_certificate
from .jobs import job_run
from .models import Certificate, JobRun

log = logging.getLogger(__name__)


class StepcaNotConfigured(Exception):
    pass


@dataclass
class StepcaRow:
    serial: str
    der: bytes
    data: dict | None = None
    revoked: dict | None = None


def connect():
    import psycopg

    cfg = current_app.config
    if not cfg.get("STEPCA_DB_HOST") or not cfg.get("STEPCA_DB_PASSWORD"):
        raise StepcaNotConfigured("step-ca database host or password not configured")
    return psycopg.connect(
        host=cfg["STEPCA_DB_HOST"],
        dbname=cfg["STEPCA_DB_NAME"],
        user=cfg["STEPCA_DB_USER"],
        password=cfg["STEPCA_DB_PASSWORD"],
        sslmode="require",
        connect_timeout=5,
        # the step-ca cluster on `ca` is SQL_ASCII (C locale); without this psycopg returns text as bytes
        client_encoding="utf8",
    )


def _text(v) -> str:
    return bytes(v).decode("utf-8", "replace") if not isinstance(v, str) else v


def _json(v) -> dict | None:
    try:
        d = json.loads(bytes(v) if not isinstance(v, (str, dict)) else v)
    except (ValueError, TypeError):
        return None
    return d if isinstance(d, dict) else None


def _read(cur, table: str) -> list[tuple]:
    # table is one of three fixed names, never user input
    cur.execute(f"select nkey, nvalue from {table}")  # noqa: S608
    return cur.fetchall()


def fetch_rows(conn) -> list[StepcaRow]:
    with conn.cursor() as cur:
        cur.execute("select tablename from pg_tables where schemaname='public'")
        tables = {r[0] for r in cur.fetchall()}
        if "x509_certs" not in tables:
            raise RuntimeError("step-ca table x509_certs not found")
        certs = _read(cur, "x509_certs")
        data = {_text(k): _json(v) for k, v in _read(cur, "x509_certs_data")} if "x509_certs_data" in tables else {}
        rev = {_text(k): _json(v) for k, v in _read(cur, "revoked_x509_certs")} if "revoked_x509_certs" in tables else {}
    rows = []
    for k, v in certs:
        s = _text(k)
        rows.append(StepcaRow(s, bytes(v), data.get(s), rev.get(s)))
    return rows


def _parse_time(v) -> datetime | None:
    if not isinstance(v, str) or not v:
        return None
    s = v.strip().replace("Z", "+00:00")
    if "." in s:  # Go emits up to 9 fractional digits
        head, rest = s.split(".", 1)
        i = 0
        while i < len(rest) and rest[i].isdigit():
            i += 1
        s = f"{head}.{rest[:i][:6]}{rest[i:]}"
    try:
        d = datetime.fromisoformat(s)
    except ValueError:
        return None
    if d.tzinfo is not None:
        d = d.astimezone(timezone.utc).replace(tzinfo=None)
    return d


def _reason(rev: dict) -> str | None:
    r = rev.get("Reason")
    if r:
        return str(r)
    code = rev.get("ReasonCode")
    return str(code) if code not in (None, "") else None


def _upsert_once(info, provisioner, revoked_at, reason):
    own = bool(provisioner) and provisioner == current_app.config.get("STEPCA_PROVISIONER")
    # issued_by_app is only ever set here, never cleared: a cert this app issued stays marked
    upsert_certificate(info, "stepca", provisioner=provisioner, revoked_at=revoked_at, revoked_reason=reason,
                       issued_by_app=True if own else None)


def apply_rows(rows: list[StepcaRow]) -> dict:
    stats = {"rows": 0, "new": 0, "revoked": 0, "bad": 0}
    for row in rows:
        stats["rows"] += 1
        try:
            info = info_from_x509(x509.load_der_x509_certificate(row.der))
        except (CertParseError, ValueError):
            stats["bad"] += 1
            continue
        prov = (row.data or {}).get("provisioner")
        provisioner = prov.get("name") if isinstance(prov, dict) else None
        revoked_at = reason = None
        if row.revoked:
            revoked_at = _parse_time(row.revoked.get("RevokedAt"))
            reason = _reason(row.revoked)
            stats["revoked"] += 1
        existed = Certificate.query.filter_by(sha256=info.sha256).first() is not None
        try:
            try:
                with db.session.begin_nested():
                    _upsert_once(info, provisioner, revoked_at, reason)
            except IntegrityError:
                # the scanner inserted the same sha256 concurrently; it exists now, so update
                existed = True
                with db.session.begin_nested():
                    _upsert_once(info, provisioner, revoked_at, reason)
        except SQLAlchemyError as exc:
            # savepoint already rolled back; skip this row, keep the others
            log.warning("step-ca sync: skipping serial %s: %s", row.serial, type(exc).__name__)
            stats["bad"] += 1
            continue
        if not existed:
            stats["new"] += 1
    db.session.commit()
    return stats


def sync(connect_fn=connect) -> JobRun:
    with job_run("stepca-sync") as run:
        conn = connect_fn()
        try:
            rows = fetch_rows(conn)
        finally:
            conn.close()
        run.stats = apply_rows(rows)
    return run
