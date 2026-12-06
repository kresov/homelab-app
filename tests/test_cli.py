from ipam.models import IpAddress, Prefix


def test_sync_docs_from_file(app):
    from pathlib import Path

    fixture = str(Path(__file__).resolve().parent / "fixtures" / "assets.md")
    r = app.test_cli_runner().invoke(args=["sync-docs", "--file", fixture])
    assert r.exit_code == 0, r.output
    assert "docs-sync: ok" in r.output
    assert Prefix.query.count() >= 12


def test_seed_idempotent(app):
    from pathlib import Path

    runner = app.test_cli_runner()
    runner.invoke(args=["sync-docs", "--file", str(Path(__file__).resolve().parent / "fixtures" / "assets.md")])
    runner.invoke(args=["seed"])
    r = runner.invoke(args=["seed"])
    assert "0 VIP" in r.output
    vips = IpAddress.query.filter_by(host="10.0.100.40").all()
    assert len(vips) == 3 and all(v.role == "vip" for v in vips)


def test_collect_not_configured_exits_0(app):
    r = app.test_cli_runner().invoke(args=["collect", "proxmox"])
    assert r.exit_code == 0 and "not configured" in r.output
