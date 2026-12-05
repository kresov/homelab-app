def test_healthz(client):
    r = client.get("/healthz")
    assert r.status_code == 200 and r.data == b"ok"


def test_overview_renders_shell(client):
    html = client.get("/").get_data(as_text=True)
    for label in ["Overview", "Certificates", "Installations", "Discovery", "Issue", "Import", "Activity", "Settings"]:
        assert label in html


def test_secret_reads_file(tmp_path, monkeypatch):
    from certs import _secret
    p = tmp_path / "s"; p.write_text("hunter2\n")
    monkeypatch.setenv("X_FILE", str(p))
    assert _secret("X") == "hunter2"


def test_production_requires_secret_key(monkeypatch):
    import pytest; from certs import create_app
    monkeypatch.delenv("SECRET_KEY", raising=False); monkeypatch.delenv("SECRET_KEY_FILE", raising=False)
    monkeypatch.setenv("CERTS_ENV", "production"); monkeypatch.setenv("DATABASE_URL", "sqlite://")
    with pytest.raises(RuntimeError):
        create_app()
