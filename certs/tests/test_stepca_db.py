import json

import pytest
from sqlalchemy.exc import IntegrityError

from certs import stepca_db
from certs.extensions import db
from certs.jobs import last_run
from certs.models import Certificate, JobRun
from certs.stepca_db import StepcaRow, apply_rows, fetch_rows, sync
from tests import pki


class FakeCursor:
    def __init__(self, tables):
        self.tables = tables
        self.last = None

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql):
        self.last = sql

    def fetchall(self):
        if "pg_tables" in self.last:
            return [(t,) for t in self.tables]
        name = self.last.split("from")[1].strip()
        return self.tables[name]


class FakeConn:
    def __init__(self, tables):
        self.tables = tables
        self.closed = False

    def cursor(self):
        return FakeCursor(self.tables)

    def close(self):
        self.closed = True


def _certs(n=2):
    ca = pki.make_ca("CA")
    return [pki.make_leaf(ca, f"h{i}", [f"h{i}.example"])[1] for i in range(n)]


def _tables(certs, data=True, rev=True):
    t = {"x509_certs": [(str(c.serial_number).encode(), pki.der(c)) for c in certs]}
    if data:
        t["x509_certs_data"] = [
            (str(c.serial_number).encode(), json.dumps({"provisioner": {"id": "i", "name": "acme", "type": "ACME"}}).encode())
            for c in certs
        ]
    if rev:
        t["revoked_x509_certs"] = [
            (
                str(certs[0].serial_number).encode(),
                json.dumps({"Serial": "1", "ReasonCode": 1, "Reason": "key compromise", "RevokedAt": "2026-12-01T10:00:00.123456789Z"}).encode(),
            )
        ]
    return t


def test_apply_rows_maps_provisioner_and_revocation(app):
    rows = fetch_rows(FakeConn(_tables(_certs())))
    stats = apply_rows(rows)
    assert stats == {"rows": 2, "new": 2, "revoked": 1, "bad": 0}
    revoked = Certificate.query.filter(Certificate.revoked_at.isnot(None)).one()
    assert revoked.revoked_reason == "key compromise"
    assert revoked.revoked_at.year == 2026 and revoked.revoked_at.tzinfo is None
    assert {c.stepca_provisioner for c in Certificate.query} == {"acme"}


def test_bad_der_is_counted_not_fatal(app):
    good = _certs(1)[0]
    rows = [StepcaRow("1", b"garbage", None, None), StepcaRow("2", pki.der(good), None, None)]
    stats = apply_rows(rows)
    assert stats["bad"] == 1 and stats["new"] == 1
    assert Certificate.query.count() == 1


def test_missing_optional_tables(app):
    rows = fetch_rows(FakeConn(_tables(_certs(), data=False, rev=False)))
    assert all(r.data is None and r.revoked is None for r in rows)
    apply_rows(rows)
    assert Certificate.query.count() == 2
    assert all(c.stepca_provisioner is None for c in Certificate.query)


def test_missing_x509_certs_fails_job(app):
    run = sync(lambda: FakeConn({"other": []}))
    assert run.ok is False and "x509_certs" in run.message
    assert last_run("stepca-sync").ok is False


def test_not_configured_records_failed_run(app):
    app.config["STEPCA_DB_HOST"] = ""
    run = sync()
    assert run.ok is False and "not configured" in run.message
    assert JobRun.query.count() == 1


def test_sync_success_records_stats(app):
    conn = FakeConn(_tables(_certs()))
    run = sync(lambda: conn)
    assert run.ok is True and run.stats["new"] == 2 and conn.closed
    assert last_run("stepca-sync", ok_only=True).id == run.id


def test_resync_idempotent(app):
    rows = fetch_rows(FakeConn(_tables(_certs())))
    assert apply_rows(rows)["new"] == 2
    assert apply_rows(rows)["new"] == 0
    assert Certificate.query.count() == 2


def test_insert_race_retries_as_update(app, monkeypatch):
    rows = fetch_rows(FakeConn(_tables(_certs(1), rev=False)))
    real = stepca_db.upsert_certificate
    calls = []

    def racy(info, source, **kw):
        calls.append(1)
        if len(calls) == 1:
            raise IntegrityError("insert", {}, Exception("unique sha256"))
        return real(info, source, **kw)

    monkeypatch.setattr(stepca_db, "upsert_certificate", racy)
    stats = apply_rows(rows)
    assert len(calls) == 2
    assert stats["new"] == 0 and Certificate.query.count() == 1


def test_poisoned_row_is_skipped_others_committed(app, monkeypatch):
    from sqlalchemy.exc import DataError

    certs = _certs(3)
    rows = fetch_rows(FakeConn(_tables(certs, rev=False)))
    real = stepca_db.upsert_certificate
    bad_serial = certs[1].serial_number

    def poisoned(info, source, **kw):
        if int(info.serial_hex, 16) == bad_serial:
            raise DataError("insert", {}, Exception("value too long"))
        return real(info, source, **kw)

    monkeypatch.setattr(stepca_db, "upsert_certificate", poisoned)
    run = sync(lambda: FakeConn(_tables(certs, rev=False)))
    assert run.ok is True
    assert run.stats["bad"] == 1 and run.stats["new"] == 2
    assert Certificate.query.count() == 2


def test_issued_by_app_set_from_own_provisioner_never_cleared(app):
    app.config["STEPCA_PROVISIONER"] = "certs-app"
    ca = pki.make_ca("CA")
    mine, other = (pki.make_leaf(ca, n, [n + ".example"])[1] for n in ("mine", "other"))

    def rows(prov_mine):
        return [
            StepcaRow(str(mine.serial_number), pki.der(mine), {"provisioner": {"name": prov_mine}}, None),
            StepcaRow(str(other.serial_number), pki.der(other), {"provisioner": {"name": "acme"}}, None),
        ]

    apply_rows(rows("certs-app"))
    flags = {c.common_name: c.issued_by_app for c in Certificate.query}
    assert flags == {"mine": True, "other": False}
    apply_rows(rows("acme"))  # a later row with another provisioner never clears it
    assert Certificate.query.filter_by(common_name="mine").one().issued_by_app is True


def test_connect_requests_utf8_client_encoding(app, monkeypatch):
    # step-ca's cluster is SQL_ASCII: psycopg returns str only with an explicit client encoding
    import psycopg
    seen = {}
    monkeypatch.setattr(psycopg, "connect", lambda **kw: seen.update(kw) or "conn")
    app.config.update(STEPCA_DB_HOST="10.0.100.21", STEPCA_DB_PASSWORD="x")
    with app.app_context():
        assert stepca_db.connect() == "conn"
    assert seen["client_encoding"] == "utf8"
    assert seen["sslmode"] == "require"
