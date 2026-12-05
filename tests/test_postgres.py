"""Postgres-only behaviour (design section 12). Skipped unless CERTS_TEST_PG_URL points at a throwaway
database, e.g. postgresql+psycopg://certs:pw@127.0.0.1:55432/certs_test (see certs/README.md).
The fixture DROPS and recreates the public schema, so the database name must contain "test"."""
import os
import threading

import pytest
from sqlalchemy import make_url, text

from certs import create_app
from certs.certparse import info_from_x509
from certs.extensions import db
from certs.inventory import upsert_certificate
from certs.models import Certificate, FormNonce
from certs.views import issue
from certs.worker import advisory_lock
from tests import pki

PG_URL = os.environ.get("CERTS_TEST_PG_URL")

pytestmark = [
    pytest.mark.postgres,
    pytest.mark.skipif(not PG_URL, reason="CERTS_TEST_PG_URL not set"),
]


@pytest.fixture
def pg_app():
    assert "test" in (make_url(PG_URL).database or ""), "CERTS_TEST_PG_URL must name a throwaway *test* database"
    app = create_app({"TESTING": True, "SQLALCHEMY_DATABASE_URI": PG_URL, "WTF_CSRF_ENABLED": False,
                      "SECRET_KEY": "test"})
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text("DROP SCHEMA public CASCADE"))
            conn.execute(text("CREATE SCHEMA public"))
        from flask_migrate import upgrade

        upgrade()
        yield app
        db.session.remove()
        db.engine.dispose()


def test_migration_upgrade_on_empty_db_then_models_work(pg_app):
    with db.engine.connect() as conn:
        tables = {r[0] for r in conn.execute(text("SELECT tablename FROM pg_tables WHERE schemaname='public'"))}
    assert {"certificate", "endpoint", "observation", "alert_log", "digest_run", "job_run", "form_nonce"} <= tables
    ca = pki.make_ca("PG CA")
    _, leaf = pki.make_leaf(ca, "pg.example", ["pg.example"])
    c = upsert_certificate(info_from_x509(leaf), "import")
    db.session.commit()
    assert Certificate.query.filter_by(id=c.id).one().sans == ["dns:pg.example"]


def test_advisory_lock_excludes_second_connection(pg_app):
    with advisory_lock("pg-test-kind") as first:
        assert first is True
        with advisory_lock("pg-test-kind") as second:
            assert second is False
        with advisory_lock("pg-test-other") as other:
            assert other is True
    with advisory_lock("pg-test-kind") as again:  # released on exit
        assert again is True


def test_nonce_consumed_by_exactly_one_of_two_concurrent_requests(pg_app):
    db.session.add(FormNonce(nonce="n-1"))
    db.session.commit()
    results, barrier = [], threading.Barrier(2)

    def consume():
        with pg_app.app_context():
            barrier.wait()
            results.append(issue._consume_nonce("n-1"))
            db.session.remove()

    threads = [threading.Thread(target=consume) for _ in range(2)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(results, key=lambda r: r is not None) == [None, "used"]
