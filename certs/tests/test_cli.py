from certs.models import Certificate, Target
from tests import pki


def test_seed_targets_cli(app):
    runner = app.test_cli_runner()
    first = runner.invoke(args=["seed-targets"])
    assert first.exit_code == 0
    n = Target.query.count()
    assert n > 0 and str(n) in first.output
    second = runner.invoke(args=["seed-targets"])
    assert second.exit_code == 0
    assert "0 new" in second.output
    assert Target.query.count() == n


def test_send_digest_dry_run_cli(app):
    from datetime import timedelta

    from certs.certparse import parse_certs
    from certs.extensions import db
    from certs.inventory import upsert_certificate
    from certs.models import DigestRun, utcnow

    ca = pki.make_ca("Test CA")
    _key, leaf = pki.make_leaf(ca, "digest.example", ["digest.example"], days=30)
    cert = upsert_certificate(parse_certs(pki.pem(leaf))[0], "import")
    cert.not_before = utcnow() - timedelta(days=28)
    cert.not_after = utcnow() + timedelta(days=2)
    db.session.commit()
    app.config["DIGEST_HOUR"] = 25  # always "before the digest hour"
    result = app.test_cli_runner().invoke(args=["send-digest", "--dry-run"])
    assert result.exit_code == 0, result.output
    assert "dry run" in result.output
    assert "digest.example" in result.output
    assert DigestRun.query.count() == 0


def test_sync_stepca_unconfigured_exits_nonzero(app):
    result = app.test_cli_runner().invoke(args=["sync-stepca"])
    assert result.exit_code != 0
    assert "failed" in result.output


def test_import_cert_cli(app, tmp_path):
    ca = pki.make_ca("Test CA")
    _key, leaf = pki.make_leaf(ca, "cli.example", ["cli.example"])
    f = tmp_path / "leaf.pem"
    f.write_bytes(pki.pem(leaf))
    result = app.test_cli_runner().invoke(args=["import-cert", str(f)])
    assert result.exit_code == 0, result.output
    assert Certificate.query.count() == 1


def test_import_cert_cli_garbage_exits_nonzero(app, tmp_path):
    f = tmp_path / "junk.pem"
    f.write_bytes(b"not a certificate")
    result = app.test_cli_runner().invoke(args=["import-cert", str(f)])
    assert result.exit_code != 0
    assert Certificate.query.count() == 0


def test_scan_host_bad_input_exits_2(app):
    runner = app.test_cli_runner()
    assert runner.invoke(args=["scan", "--host", ""]).exit_code == 2
    assert runner.invoke(args=["scan", "--host", "localhost:abc"]).exit_code == 2
    assert runner.invoke(args=["scan", "--host", ":443"]).exit_code == 2


def test_scan_host_closed_port_completes(app):
    import socket

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    result = app.test_cli_runner().invoke(args=["scan", "--host", f"127.0.0.1:{port}"])
    assert result.exit_code == 0, result.output
    assert result.exception is None
    assert "'open': 0" in result.output


def test_scan_unknown_target_exits_1(app):
    result = app.test_cli_runner().invoke(args=["scan", "--target", "99999"])
    assert result.exit_code == 1
    assert "no target with id 99999" in result.output
