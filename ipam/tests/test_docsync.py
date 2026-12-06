import pytest

from ipam import docsync
from ipam.changelog import record, snapshot
from ipam.docsparse import parse
from ipam.extensions import db
from ipam.models import (ChangeLog, Device, DocImport, Interface, IpAddress, JobRun, Prefix, Tag, TagLink,
                         VirtualMachine)

SMALL = """## VLAN 100 — Servers (10.0.100.0/23)

| Name | Host | IP | VMID | Description |
| --- | --- | --- | ---: | --- |
| gw-3600-VLAN100 | physical | 10.0.100.1 | | gw-3600 |
| claude | proxmox-01 | 10.0.100.92 | 100092 | VM |
{extra}
"""


def small(extra=""):
    return parse(SMALL.format(extra=extra))


def _ip(host, owner=None):
    rows = [a for a in IpAddress.query.filter_by(host=host).all() if owner is None or a.owner_name == owner]
    return rows


def test_full_fixture_imports(app, assets_text):
    docsync.reconcile(parse(assets_text))
    assert Prefix.query.count() >= 12
    gw = Device.query.filter_by(name="gw-3600").one()
    assert len(gw.interfaces) == 8
    a = _ip("10.0.100.92")[0]
    assert a.source == "docs"
    assert a.address == "10.0.100.92/23"
    assert a.interface.vm.name == "claude"
    assert VirtualMachine.query.filter_by(name="claude").one().vmid == 100092
    assert TagLink.query.join(Tag).filter(Tag.name == "2-ai").count() >= 4
    assert len(_ip("10.0.10.13")) == 2


def test_reimport_is_idempotent(app, assets_text):
    docsync.reconcile(parse(assets_text))
    n = ChangeLog.query.count()
    stats = docsync.reconcile(parse(assets_text))
    assert stats == {}
    assert ChangeLog.query.count() == n


def test_row_changed_updates(app):
    docsync.reconcile(small())
    docsync.reconcile(parse(SMALL.format(extra="").replace("| VM |", "| Claude Code VM |")))
    assert _ip("10.0.100.92")[0].description == "Claude Code VM"
    assert ChangeLog.query.filter_by(action="update", object_type="ip_address").count() == 1


def test_row_removed_deletes_doc_object(app):
    docsync.reconcile(small("| mail | proxmox-01 | 10.0.100.25 | 100025 | Mail |"))
    assert _ip("10.0.100.25")
    docsync.reconcile(small())
    assert not _ip("10.0.100.25")
    assert VirtualMachine.query.filter_by(name="mail").first() is None
    assert ChangeLog.query.filter_by(action="delete", object_type="ip_address", actor="import").count() == 1


def test_app_objects_untouched(app):
    docsync.reconcile(small())
    a = IpAddress(address="10.0.100.150/23", host="10.0.100.150", host_int=0, status="reserved", source="app")
    db.session.add(a)
    db.session.commit()
    docsync.reconcile(small())
    assert _ip("10.0.100.150")[0].source == "app"


def _app_vm_with_ip(name, host, tag=None):
    vm = VirtualMachine(name=name, source="app")
    db.session.add(vm)
    db.session.flush()
    iface = Interface(vm_id=vm.id, name="vlan100", source="app")
    db.session.add(iface)
    db.session.flush()
    a = IpAddress(address=f"{host}/23", host=host, host_int=0, status="reserved", source="app",
                  assigned_interface_id=iface.id, dns_name=f"{name}.home.vinscak.net")
    db.session.add(a)
    db.session.flush()
    if tag:
        t = Tag(name=tag)
        db.session.add(t)
        db.session.flush()
        db.session.add(TagLink(tag_id=t.id, object_type="ip_address", object_id=a.id, source="app"))
    db.session.commit()
    return a


def test_merge_same_host_and_name(app):
    docsync.reconcile(small())
    a = _app_vm_with_ip("newbox", "10.0.100.150", tag="mine")
    docsync.reconcile(small("| newbox | proxmox-01 | 10.0.100.150 | 100150 | New box |"))
    rows = _ip("10.0.100.150")
    assert len(rows) == 1
    assert rows[0].id == a.id
    assert rows[0].source == "docs"
    assert rows[0].dns_name == "newbox.home.vinscak.net"
    assert rows[0].status == "active"
    assert TagLink.query.filter_by(object_type="ip_address", object_id=a.id).count() == 1
    assert ChangeLog.query.filter_by(action="merge", object_type="ip_address").count() == 1
    assert VirtualMachine.query.filter_by(name="newbox").one().source == "docs"


def test_no_merge_when_name_differs(app):
    docsync.reconcile(small())
    _app_vm_with_ip("newbox", "10.0.100.150")
    docsync.reconcile(small("| otherbox | proxmox-01 | 10.0.100.150 | 100150 | Other |"))
    rows = _ip("10.0.100.150")
    assert sorted(r.source for r in rows) == ["app", "docs"]


def test_sync_skips_same_sha(app, monkeypatch):
    app.config["GITHUB_TOKEN"] = "x"
    monkeypatch.setattr(docsync, "fetch_assets", lambda cfg: (SMALL.format(extra=""), "abc123"))
    docsync.sync()
    docsync.sync()
    rows = DocImport.query.order_by(DocImport.id).all()
    assert len(rows) == 2
    assert rows[1].stats == {"unchanged": True}
    assert docsync.sync(force=True).ok
    assert DocImport.query.order_by(DocImport.id.desc()).first().stats != {"unchanged": True}


def test_sync_github_down(app, monkeypatch):
    docsync.reconcile(small())
    app.config["GITHUB_TOKEN"] = "x"

    def boom(cfg):
        raise RuntimeError("GitHub returned 401")

    monkeypatch.setattr(docsync, "fetch_assets", boom)
    run = docsync.sync()
    assert run.ok is False
    assert "401" in run.message
    assert _ip("10.0.100.92")
    assert DocImport.query.one().ok is False


def test_sync_not_configured(app):
    run = docsync.sync()
    assert run.ok is True
    assert run.stats == {"skipped": "not configured"}


def test_warnings_stored(app):
    docsync.sync(text=SMALL.format(extra="| bad | physical | 10.0.100.x | | nope |"))
    imp = DocImport.query.one()
    assert imp.ok
    assert len(imp.warnings) == 1


def test_fetch_assets_decodes(monkeypatch):
    import base64

    class R:
        status_code = 200

        def json(self):
            return {"content": base64.b64encode("hello".encode()).decode(), "sha": "s1"}

    monkeypatch.setattr(docsync.requests, "get", lambda *a, **k: R())
    cfg = {"GITHUB_REPO": "o/r", "GITHUB_PATH": "a.md", "GITHUB_REF": "main", "GITHUB_TOKEN": "t"}
    assert docsync.fetch_assets(cfg) == ("hello", "s1")


# ---------------------------------------------------------------- review fixes (2026-12-06)
def _one(host):
    return IpAddress.query.filter_by(host=host).one()


def test_case_variant_app_vm_does_not_hijack_doc_vm(app):
    from ipam import reserve

    docsync.reconcile(small())
    doc = VirtualMachine.query.filter_by(name="claude").one()
    app_vm = VirtualMachine(name="Claude", source="app")
    db.session.add(app_vm)
    db.session.commit()
    reserve.reserve("10.0.100.150", owner=app_vm)
    docsync.reconcile(small())
    assert db.session.get(VirtualMachine, doc.id).source == "docs"
    assert db.session.get(VirtualMachine, app_vm.id).source == "app"
    assert _one("10.0.100.92").owner.id == doc.id
    assert _one("10.0.100.150").owner.id == app_vm.id


def test_vlan_removed_while_app_rows_point_at_it(app):
    from ipam import reserve

    two = SMALL.format(extra="") + """
## VLAN 50 — Endpoints (10.0.50.0/24)

| Name | Host | IP | VMID | Description |
| --- | --- | --- | ---: | --- |
| gw-3600-VLAN50 | physical | 10.0.50.1 | | gw-3600 |
"""
    docsync.reconcile(parse(two))
    vm = VirtualMachine(name="box", source="app")
    db.session.add(vm)
    db.session.commit()
    reserve.reserve("10.0.50.20", owner=vm)  # app interface on the doc VLAN 50
    stats = docsync.reconcile(small())  # VLAN 50 gone from the file
    assert stats["vlan"]["deleted"] == 1
    assert Interface.query.filter_by(vm_id=vm.id).one().vlan_id is None
    assert _one("10.0.50.20").source == "app"


def test_unreadable_heading_holds_deletions(app):
    docsync.reconcile(small())
    claude = VirtualMachine.query.filter_by(name="claude").one()
    claude.notes = "keep me"
    db.session.commit()
    broken = parse(SMALL.format(extra="").replace("(10.0.100.0/23)", "(10.0.100.0/23"))
    assert docsync.skipped_warnings(broken)
    stats = docsync.reconcile(broken)
    assert stats["held"]["count"] >= 1
    assert db.session.get(VirtualMachine, claude.id).notes == "keep me"
    stats = docsync.reconcile(broken, allow_deletes=True)
    assert "held" not in stats and db.session.get(VirtualMachine, claude.id) is None


def test_mass_deletion_held_without_warnings(app):
    rows = "\n".join(f"| vm-{i} | proxmox-01 | 10.0.100.{100 + i} | | x |" for i in range(12))
    docsync.reconcile(small(rows))
    stats = docsync.reconcile(small())
    assert stats["held"]["count"] == 36  # 12 IPs, 12 interfaces and 12 VMs
    assert VirtualMachine.query.filter(VirtualMachine.name.like("vm-%")).count() == 12


def test_sync_records_held_and_cli_flag(app):
    docsync.reconcile(small())
    broken = SMALL.format(extra="").replace("(10.0.100.0/23)", "(10.0.100.0/23")
    run = docsync.sync(text=broken)
    assert run.stats["held"] >= 1
    assert DocImport.query.order_by(DocImport.id.desc()).first().stats["held"]["count"] >= 1
    r = app.test_cli_runner().invoke(args=["sync-docs", "--allow-deletes", "--file", __file__])  # any text: no tables
    assert r.exit_code == 0 and VirtualMachine.query.count() == 0
