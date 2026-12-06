import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

from certs import create_app
from certs.extensions import db


@pytest.fixture(autouse=True)
def _fresh_provisioner_key_cache():
    from certs import issuer

    issuer._KEY_CACHE.clear()
    yield
    issuer._KEY_CACHE.clear()


@pytest.fixture
def app():
    app = create_app({"TESTING": True, "SQLALCHEMY_DATABASE_URI": "sqlite://", "WTF_CSRF_ENABLED": False})
    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()
