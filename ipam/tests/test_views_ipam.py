import pytest

from helpers import seen

from ipam import docsync
from ipam.docsparse import parse
from ipam.extensions import db
from ipam.models import Device, IpAddress, Prefix, VirtualMachine


@pytest.fixture
def seeded(app, assets_text):
    docsync.reconcile(parse(assets_text))
    return app


def body(r):
    assert r.status_code == 200, r.status_code
    return r.get_data(as_text=True)


def test_overview_tiles(client, seeded):
    seen("10.0.20.99")
    b = body(client.get("/"))
    assert "In use" in b and "Conflicts" in b
    assert "10.0.10.13" in b  # the conflict is listed under Needs attention
    assert "Servers" in b


def test_prefix_map_slash23_cells(client, seeded):
    p = Prefix.query.filter_by(prefix="10.0.100.0/23").one()
    b = body(client.get(f"/prefixes/{p.id}"))
    assert b.count('data-host="') == 512
    assert b.count("disabled") >= 2  # network + broadcast


def test_conflict_cell_class(client, seeded):
    p = Prefix.query.filter_by(prefix="10.0.10.0/24").one()
    b = body(client.get(f"/prefixes/{p.id}"))
    assert 'class="cell st-conflict unv" data-host="10.0.10.13"' in b  # unv: nothing watches VLAN 10 here


def test_vlan_page_and_addresses_tab(client, seeded):
    p = Prefix.query.filter_by(prefix="10.0.50.0/24").one()
    b = body(client.get(f"/vlans/{p.vlan_id}?tab=addresses"))
    assert "VLAN 50" in b and "available" in b and "endpoint-01" in b


def test_list_search_and_csv(client, seeded):
    b = body(client.get("/ip-addresses?q=claude"))
    assert "10.0.100.92/23" in b and "10.0.100.21/23" not in b
    r = client.get("/ip-addresses?q=claude&format=csv")
    assert r.mimetype == "text/csv"
    lines = r.get_data(as_text=True).strip().splitlines()
    assert lines[0].startswith("Address,State")
    assert len(lines) == 2


def test_list_filter_chip_and_pages(client, seeded):
    b = body(client.get("/ip-addresses?vlan=20"))
    assert "VLAN: 20 PCs" in b
    assert "10.0.100.92" not in b
    for path in ("/aggregates", "/prefixes", "/vlans", "/ip-ranges", "/devices", "/vms", "/vms?kind=template"):
        body(client.get(path))


def test_device_detail_changelog(client, seeded):
    d = Device.query.filter_by(name="gw-3600").one()
    b = body(client.get(f"/devices/{d.id}"))
    assert "eth3.110" in b and "from docs" in b
    b = body(client.get(f"/devices/{d.id}?tab=changelog"))
    assert "import" in b and "create" in b


def test_vm_mismatch_chip(client, seeded):
    from ipam.observe import upsert
    from ipam.models import utcnow

    upsert("10.0.100.92", "proxmox", mac=None, detail={"vmid": 100093, "node": "proxmox-01", "name": "claude"}, now=utcnow())
    db.session.commit()
    v = VirtualMachine.query.filter_by(name="claude").one()
    b = body(client.get(f"/vms/{v.id}"))
    assert "VMID 100093" in b


def test_doc_object_has_no_delete(client, seeded):
    d = Device.query.filter_by(name="gw-3600").one()
    assert ">Delete<" not in body(client.get(f"/devices/{d.id}"))


def test_addr_card_fragment(client, seeded):
    seen("10.0.20.99", source="arp", mac="00:50:56:aa:bb:cc", detail={"vendor": "VMware, Inc."})
    b = body(client.get("/addr/10.0.20.99?fragment=1"))
    assert "<html" not in b and "VMware" in b and "seen, unknown" in b
    b = body(client.get("/addr/10.0.100.92"))
    assert "<html" in b and "claude" in b
    assert client.get("/addr/not-an-ip").status_code == 404


def test_address_detail(client, seeded):
    a = IpAddress.query.filter_by(host="10.0.100.92").one()
    b = body(client.get(f"/ip-addresses/{a.id}"))
    assert "Seen on the network" in b
