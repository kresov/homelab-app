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
    result = app.test_cli_runner().invoke(args=["send-digest", "--dry-run"])
    assert result.exit_code == 0
    assert "dry run" in result.output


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
