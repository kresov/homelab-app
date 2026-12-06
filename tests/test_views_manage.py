import pytest

from helpers import claim, seen, vlan

from ipam import create_app, docsync
from ipam.docsparse import parse
from ipam.extensions import db
from ipam.models import (ChangeLog, Device, Interface, IpAddress, IpRange, JobRequest, Prefix, Tag, TagLink, Triage,
                         VirtualMachine)


@pytest.fixture
def seeded(app, assets_text):
    docsync.reconcile(parse(assets_text))
    return app


def ok(r):
    assert r.status_code in (200, 302), (r.status_code, r.get_data(as_text=True)[:500])
    return r.get_data(as_text=True)


def test_reserve_form_proposes_next_free(client, app):
    p = vlan(50, "10.0.50.0/24")
    claim("10.0.50.1", "10.0.50.0/24", owner="gw-3600")
    b = ok(client.get(f"/reserve?prefix={p.id}"))
    assert 'value="10.0.50.2"' in b
    assert "VMID 50002" in b


def test_reserve_post_creates_and_logs(client, app):
    p = vlan(100, "10.0.100.0/23")
    r = client.post("/reserve", data={"prefix": p.id, "address": "10.0.100.150", "description": "new box",
                                      "owner_kind": "new-vm", "new_name": "newbox", "new_node": "proxmox-01",
                                      "use_vmid": "1", "mac": "BC:24:11:00:01:50"})
    assert r.status_code == 302
    a = IpAddress.query.filter_by(host="10.0.100.150").one()
    assert a.source == "app" and a.owner_name == "newbox"
    vm = VirtualMachine.query.filter_by(name="newbox").one()
    assert vm.vmid == 100150
    assert a.interface.mac == "bc:24:11:00:01:50"
    assert ChangeLog.query.filter_by(actor="ui", object_type="ip_address").count() == 1


@pytest.mark.parametrize("address,word", [
    ("10.0.51.5", "outside"), ("10.0.50.0", "network"), ("10.0.50.255", "broadcast"),
    ("10.0.50.1", "already"), ("junk", "valid"),
])
def test_reserve_bad_input_rerenders(client, app, address, word):
    p = vlan(50, "10.0.50.0/24")
    claim("10.0.50.1", "10.0.50.0/24", owner="gw-3600")
    r = client.post("/reserve", data={"prefix": p.id, "address": address, "owner_kind": "none"})
    assert r.status_code == 400
    assert word in r.get_data(as_text=True)
    assert IpAddress.query.count() == 1


def test_reserve_from_queue_prefills_ptr_and_mac(client, app):
    vlan(20, "10.0.20.0/24")
    seen("10.0.20.99", source="arp", mac="00:50:56:aa:bb:cc", detail={"vendor": "VMware, Inc."})
    seen("10.0.20.99", source="sweep", detail={"ptr": "phone.home.vinscak.net"})
    b = ok(client.get("/reserve?from=10.0.20.99"))
    assert 'value="phone.home.vinscak.net"' in b
    assert 'value="00:50:56:aa:bb:cc"' in b
    assert 'value="10.0.20.99"' in b


def test_activate(client, app):
    vlan(50, "10.0.50.0/24")
    a = claim("10.0.50.7", "10.0.50.0/24", source="app")
    ok(client.post(f"/ip-addresses/{a.id}/activate"))
    assert db.session.get(IpAddress, a.id).status == "active"


def test_triage_ignore_moves_item(client, app):
    vlan(20, "10.0.20.0/24")
    seen("10.0.20.99")
    assert "10.0.20.99" in ok(client.get("/queue?tab=seen"))
    ok(client.post("/queue/10.0.20.99/triage", data={"state": "ignored", "note": "a phone"}))
    assert Triage.query.one().note == "a phone"
    assert 'href="/addr/10.0.20.99"' not in ok(client.get("/queue?tab=seen"))
    assert 'href="/addr/10.0.20.99"' in ok(client.get("/queue?tab=ignored"))
    ok(client.post("/queue/10.0.20.99/clear"))
    assert Triage.query.count() == 0


def test_pasterow_and_not_in_docs(client, seeded):
    p = Prefix.query.filter_by(prefix="10.0.100.0/23").one()
    client.post("/reserve", data={"prefix": p.id, "address": "10.0.100.150", "description": "new box",
                                  "owner_kind": "new-vm", "new_name": "newbox", "new_node": "proxmox-01", "use_vmid": "1"})
    b = ok(client.get("/not-in-docs"))
    assert "| newbox | proxmox-01 | 10.0.100.150 | 100150 | new box |" in b


def test_pasterow_vlan20_has_ip_type(client, seeded):
    from ipam import pasterow, reserve

    a = reserve.reserve("10.0.20.140", description="tablet")
    assert pasterow.row(a) == "| ? | physical | 10.0.20.140 |  | DHCP (reserved) | tablet |"


def test_sources_not_configured_banner(client, seeded):
    b = ok(client.get("/sources"))
    assert "ipam_proxmox_token" in b and "ipam_github_token" in b and "ipam_gaia_password" in b


def test_job_button_queues_request(client, app):
    ok(client.post("/jobs/docs-sync", data={"force": "1"}))
    r = JobRequest.query.one()
    assert (r.kind, r.args) == ("docs-sync", {"force": True})
    assert client.post("/jobs/rm-rf").status_code == 404


def test_toggle_sweep(client, app):
    p = vlan(90, "10.0.90.0/24")
    ok(client.post(f"/prefixes/{p.id}/sweep"))
    assert db.session.get(Prefix, p.id).sweep_enabled is False


def test_doc_object_locked_fields_ignored(client, seeded):
    d = Device.query.filter_by(name="gw-3600").one()
    ok(client.post(f"/edit/device/{d.id}", data={"name": "renamed", "notes": "core firewall", "tags": "core"}))
    d = Device.query.filter_by(id=d.id).one()
    assert d.name == "gw-3600" and d.notes == "core firewall"
    assert TagLink.query.join(Tag).filter(Tag.name == "core", TagLink.object_id == d.id).count() == 1
    assert client.get(f"/delete/device/{d.id}").status_code == 302
    assert db.session.get(Device, d.id) is not None


def test_create_edit_delete_app_range(client, app):
    vlan(20, "10.0.20.0/24")
    r = client.post("/new/ip_range", data={"start": "10.0.20.150", "end": "10.0.20.199", "role": "dhcp", "description": "pool"})
    assert r.status_code == 302
    rng = IpRange.query.one()
    assert (rng.start_int, rng.end_int) != (0, 0)
    bad = client.post(f"/edit/ip_range/{rng.id}", data={"start": "10.0.20.200", "end": "10.0.20.150", "role": "dhcp"})
    assert bad.status_code == 400 and "Start must not be after End" in bad.get_data(as_text=True)
    ok(client.post(f"/delete/ip_range/{rng.id}"))
    assert IpRange.query.count() == 0
    assert ChangeLog.query.filter_by(object_type="ip_range").count() == 2


def test_create_vlan_validation(client, app):
    r = client.post("/new/vlan", data={"vid": "9999", "name": "x"})
    assert r.status_code == 400 and "1–4094" in r.get_data(as_text=True)


def test_edit_interface_mac(client, seeded):
    i = Interface.query.join(Device).filter(Device.name == "gw-3600", Interface.name == "VLAN10").one()
    ok(client.post(f"/edit/interface/{i.id}", data={"mac": "00-1C-7F-00-00-10"}))
    assert db.session.get(Interface, i.id).mac == "00:1c:7f:00:00:10"


def test_pages_render(client, seeded):
    for path in ("/queue", "/not-in-docs", "/sources", "/imports", "/activity", "/activity?actor=import",
                 "/reserve", "/new/prefix", "/new/device", "/new/virtual_machine"):
        ok(client.get(path))


def test_csrf_enforced():
    app = create_app({"TESTING": True, "SQLALCHEMY_DATABASE_URI": "sqlite://", "WTF_CSRF_ENABLED": True})
    with app.app_context():
        db.create_all()
        r = app.test_client().post("/jobs/docs-sync")
        assert r.status_code == 400
        assert JobRequest.query.count() == 0
