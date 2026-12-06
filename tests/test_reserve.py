import pytest
from datetime import timedelta

from helpers import claim, iprange, seen, vlan

from ipam import reserve
from ipam.models import ChangeLog, Interface, IpAddress, VirtualMachine
from ipam.extensions import db


def test_next_free_skips_claims_ranges_and_live(app):
    vlan(50, "10.0.50.0/24")
    for h in ("10.0.50.1", "10.0.50.2", "10.0.50.3"):
        claim(h, "10.0.50.0/24")
    iprange("10.0.50.4", "10.0.50.9")
    seen("10.0.50.10")
    seen("10.0.50.12", ago=timedelta(days=3))
    assert reserve.next_free("10.0.50.0/24", limit=2) == ["10.0.50.11", "10.0.50.12"]


def test_next_free_slash23_crosses_boundary(app):
    vlan(100, "10.0.100.0/23")
    for i in range(1, 256):
        claim(f"10.0.100.{i}", "10.0.100.0/23")
    assert reserve.next_free("10.0.100.0/23") == ["10.0.101.0"]


@pytest.mark.parametrize("host,word", [
    ("10.0.51.5", "outside"), ("10.0.50.0", "network"), ("10.0.50.255", "broadcast"),
    ("10.0.50.1", "already"), ("junk", "valid"),
])
def test_reserve_rejects(app, host, word):
    vlan(50, "10.0.50.0/24")
    claim("10.0.50.1", "10.0.50.0/24", owner="gw-3600")
    with pytest.raises(reserve.ReserveError) as e:
        reserve.reserve(host, prefix="10.0.50.0/24")
    assert word in str(e.value)


def test_reserve_unknown_prefix(app):
    with pytest.raises(reserve.ReserveError) as e:
        reserve.reserve("172.20.0.5")
    assert "outside" in str(e.value)


def test_reserve_creates_and_logs(app):
    vlan(100, "10.0.100.0/23")
    a = reserve.reserve("10.0.100.150", description="new box", dns_name="newbox.home.vinscak.net", actor="api")
    assert (a.source, a.status, a.address) == ("app", "reserved", "10.0.100.150/23")
    assert ChangeLog.query.filter_by(object_type="ip_address", actor="api", action="create").count() == 1


def test_reserve_next_twice_distinct(app):
    vlan(50, "10.0.50.0/24")
    a = reserve.reserve_next("10.0.50.0/24")
    b = reserve.reserve_next("10.0.50.0/24")
    assert (a.host, b.host) == ("10.0.50.1", "10.0.50.2")


def test_reserve_with_owner_creates_interface(app):
    vlan(100, "10.0.100.0/23")
    vm = VirtualMachine(name="newbox", source="app")
    db.session.add(vm)
    db.session.commit()
    a = reserve.reserve("10.0.100.150", owner=vm)
    iface = db.session.get(Interface, a.assigned_interface_id)
    assert iface.vm_id == vm.id
    assert iface.name == "vlan100"
    b = reserve.reserve("10.0.100.151", owner=vm)
    assert b.assigned_interface_id == iface.id


def test_vip_may_share(app):
    vlan(100, "10.0.100.0/23")
    reserve.reserve("10.0.100.40", role="vip")
    reserve.reserve("10.0.100.40", role="vip")
    assert IpAddress.query.filter_by(host="10.0.100.40").count() == 2
