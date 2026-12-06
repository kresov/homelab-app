import pytest

from ipam import create_app


def test_healthz_ok(client):
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.data == b"ok"


def test_overview_renders_shell(client):
    r = client.get("/")
    assert r.status_code == 200
    body = r.get_data(as_text=True)
    assert "Prefixes" in body
    assert "Not in docs yet" in body


def test_production_requires_secret_key(monkeypatch):
    monkeypatch.setenv("IPAM_ENV", "production")
    monkeypatch.delenv("SECRET_KEY", raising=False)
    monkeypatch.delenv("SECRET_KEY_FILE", raising=False)
    monkeypatch.setenv("DATABASE_URL", "sqlite://")
    with pytest.raises(RuntimeError):
        create_app()


def test_unset_secret_placeholder(tmp_path, monkeypatch):
    from ipam import _secret

    f = tmp_path / "s"
    f.write_text("unset\n")
    monkeypatch.setenv("X_FILE", str(f))
    assert _secret("X") is None
    f.write_text("real\n")
    assert _secret("X") == "real"


def test_pool_survives_dropped_idle_connections(app):
    # Swarm's VIP silently drops idle connections: pooled ones must be checked before use
    opts = app.config["SQLALCHEMY_ENGINE_OPTIONS"]
    assert opts["pool_pre_ping"] is True and opts["pool_recycle"] <= 600
