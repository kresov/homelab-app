from ipam.docsparse import parse


def _addrs(doc, host):
    return [a for a in doc.addresses if a.host == host]


def test_vlans(assets_text):
    doc = parse(assets_text)
    assert [v.vid for v in doc.vlans] == [10, 15, 20, 30, 50, 90, 100, 110, 190, 200]
    by = {v.vid: v for v in doc.vlans}
    assert by[100].prefix == "10.0.100.0/23"
    assert by[110].prefix == "10.0.110.0/24"
    assert by[10].name == "Management"
    assert "Management services" in by[10].description


def test_gw3600_is_one_device_with_legs(assets_text):
    doc = parse(assets_text)
    assert doc.objects["gw-3600"].kind == "device"
    gw = [a for a in doc.addresses if a.owner == "gw-3600"]
    by = {a.host: a for a in gw}
    assert by["10.0.10.1"].interface == "VLAN10"
    assert by["10.0.10.1"].role == "gateway"
    assert by["10.0.110.1"].interface == "eth3.110"
    assert len(gw) == 8  # 10, 15, 20, 50, 90, 100, 110, 200 (VLAN 30 has no table)


def test_multi_vlan_objects(assets_text):
    doc = parse(assets_text)
    island = {a.host for a in doc.addresses if a.owner == "THEISLAND"}
    assert {"10.0.20.100", "10.0.90.100", "10.0.200.100"} <= island
    nas = {a.host for a in doc.addresses if a.owner == "NAS"}
    assert nas == {"10.0.100.200", "10.0.190.200"}
    assert doc.objects["nas"].kind == "device"


def test_vm_fields(assets_text):
    doc = parse(assets_text)
    c = doc.objects["claude"]
    assert (c.kind, c.cluster, c.host_node, c.vmid) == ("vm", "proxmox", "proxmox-01", 100092)
    assert doc.objects["proxmox-03"].cluster == "theisland"
    assert doc.objects["proxmox-01"].kind == "device"


def test_dhcp_reserved(assets_text):
    doc = parse(assets_text)
    a = _addrs(doc, "10.0.20.111")[0]
    assert a.status == "reserved"
    assert "dhcp-reservation" in a.tags
    assert _addrs(doc, "10.0.20.50")[0].status == "active"


def test_wan_and_mac(assets_text):
    doc = parse(assets_text)
    assert "192.168.1.0/24" in doc.extra_prefixes
    assert "192.168.242.0/24" in doc.extra_prefixes
    assert _addrs(doc, "192.168.242.1")[0].mac == "04:f0:21:c2:cb:31"
    assert _addrs(doc, "192.168.1.1")[0].interface == "wan"


def test_templates_and_tags(assets_text):
    doc = parse(assets_text)
    t = doc.objects["ubuntu-24.04"]
    assert (t.vm_kind, t.vmid) == ("template", 9901)
    assert "endpoint-03" in doc.tags["5-endpoints-windows"]
    assert "claude" in doc.tags["2-ai"]


def test_duplicate_ip_kept(assets_text):
    doc = parse(assets_text)
    assert {a.owner for a in _addrs(doc, "10.0.10.13")} == {"proxmox-03", "esxi-03"}


def test_bad_row_warns(assets_text):
    broken = assets_text.replace("| 10.0.20.112 |", "| 10.0.20.x |", 1)
    good = parse(assets_text)
    doc = parse(broken)
    assert len(doc.warnings) == len(good.warnings) + 1
    assert any("10.0.20.x" in w for w in doc.warnings)
    assert len(doc.addresses) == len(good.addresses) - 1


def test_section_without_table(assets_text):
    doc = parse(assets_text)
    assert any(v.vid == 30 for v in doc.vlans)
    assert not [a for a in doc.addresses if a.host.startswith("10.0.30.")]
    assert not doc.warnings


def test_extra_column_and_heading_without_cidr():
    text = """## VLAN 60 — Lab

| Name | Host | IP | VMID | Color | Description |
| --- | --- | --- | ---: | --- | --- |
| x | physical | 10.0.60.5 | | red | nothing |

## VLAN 61 — Lab2 (10.0.61.0/24)

| Name | Host | IP | VMID | Color | Description |
| --- | --- | --- | ---: | --- | --- |
| y | physical | 10.0.61.5 | | blue | thing |
"""
    doc = parse(text)
    assert [v.vid for v in doc.vlans] == [61]
    assert len(doc.warnings) == 1
    assert [a.host for a in doc.addresses] == ["10.0.61.5"]
    assert doc.addresses[0].description == "thing"
