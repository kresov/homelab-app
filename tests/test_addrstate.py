from datetime import timedelta

from helpers import claim, seen, vlan

from ipam import addrstate
from ipam.extensions import db
from ipam.models import Triage, utcnow


def _now():
    return utcnow()


def test_documented_and_reserved_labels(app):
    vlan(100, "10.0.100.0/23")
    claim("10.0.100.92", "10.0.100.0/23", owner="claude")
    claim("10.0.100.150", "10.0.100.0/23", source="app", age=timedelta(0))
    seen("10.0.100.92")
    m = addrstate.prefix_map("10.0.100.0/23", _now())
    assert m["10.0.100.92"].state == "documented"
    assert m["10.0.100.150"].state == "reserved"


def test_vip_shared_is_not_conflict(app):
    vlan(100, "10.0.100.0/23")
    for n in ("docker-01", "docker-02", "docker-03"):
        claim("10.0.100.40", "10.0.100.0/23", owner=n, role="vip", source="app")
    seen("10.0.100.40")
    assert addrstate.info("10.0.100.40", _now()).state == "reserved"


def test_duplicate_claim_conflict(app):
    vlan(10, "10.0.10.0/24")
    claim("10.0.10.13", "10.0.10.0/24", owner="proxmox-03")
    claim("10.0.10.13", "10.0.10.0/24", owner="esxi-03")
    i = addrstate.info("10.0.10.13", _now())
    assert i.state == "conflict"
    assert "proxmox-03" in i.reasons[0] and "esxi-03" in i.reasons[0]


def test_mac_mismatch_conflict(app):
    vlan(100, "10.0.100.0/23")
    claim("10.0.100.25", "10.0.100.0/23", owner="mail", mac="aa:bb:cc:dd:ee:01")
    seen("10.0.100.25", source="arp", mac="aa:bb:cc:dd:ee:02")
    i = addrstate.info("10.0.100.25", _now())
    assert i.state == "conflict"
    assert "aa:bb:cc:dd:ee:02" in i.reasons[0]


def test_not_stale_where_nothing_watches(app):
    # VLAN 90: gw-3600 blocks the sweep and ARP isn't set up, so silence proves nothing
    vlan(90, "10.0.90.0/24")
    claim("10.0.90.10", "10.0.90.0/24", owner="sandbox")
    i = addrstate.info("10.0.90.10", _now())
    assert i.state == "documented" and i.verifiable is False
    seen("10.0.90.1", source="arp", ago=timedelta(hours=1))  # now ARP covers the VLAN
    assert addrstate.info("10.0.90.10", _now()).state == "stale"


def test_old_observations_outside_prefixes_ignored(app):
    from ipam.models import Observation

    vlan(100, "10.0.100.0/23")
    db.session.add(Observation(address="172.17.0.1", source="proxmox", first_seen=_now(), last_seen=_now()))
    db.session.commit()
    assert [i.host for i in addrstate.all_infos(_now())] == []


def test_two_macs_conflict(app):
    vlan(20, "10.0.20.0/24")
    seen("10.0.20.77", source="arp", mac="aa:bb:cc:dd:ee:01")
    seen("10.0.20.77", source="proxmox", mac="aa:bb:cc:dd:ee:02")
    assert addrstate.info("10.0.20.77", _now()).state == "conflict"


def test_stale_after_7_days(app):
    vlan(100, "10.0.100.0/23")
    claim("10.0.100.81", "10.0.100.0/23", owner="winsrv-01")
    seen("10.0.100.1", ago=timedelta(hours=2))  # the sweep reaches this prefix
    assert addrstate.info("10.0.100.81", _now()).state == "stale"
    seen("10.0.100.81", ago=timedelta(days=6))
    assert addrstate.info("10.0.100.81", _now()).state == "documented"
    seen("10.0.100.81", ago=timedelta(days=8))
    assert addrstate.info("10.0.100.81", _now()).state == "stale"


def test_new_claim_not_stale(app):
    vlan(100, "10.0.100.0/23")
    claim("10.0.100.150", "10.0.100.0/23", source="app", age=timedelta(days=1))
    assert addrstate.info("10.0.100.150", _now()).state == "reserved"


def test_not_stale_when_unverifiable(app):
    vlan(190, "10.0.190.0/24")
    claim("10.0.190.10", "10.0.190.0/24", owner="proxmox-01")
    i = addrstate.info("10.0.190.10", _now())
    assert i.state == "documented"
    assert i.verifiable is False


def test_sweep_disabled_prefix_unverifiable_unless_arp(app):
    p = vlan(90, "10.0.90.0/24")
    p.sweep_enabled = False
    db.session.commit()
    claim("10.0.90.13", "10.0.90.0/24", owner="endpoint-03")
    assert addrstate.info("10.0.90.13", _now()).state == "documented"
    seen("10.0.90.13", source="arp", ago=timedelta(days=9))
    assert addrstate.info("10.0.90.13", _now()).state == "stale"


def test_seen_unknown(app):
    vlan(20, "10.0.20.0/24")
    seen("10.0.20.99")
    assert addrstate.info("10.0.20.99", _now()).state == "seen"
    seen("10.0.20.98", ago=timedelta(days=3))
    assert addrstate.info("10.0.20.98", _now()).state == "free"


def test_ignored_triage_moves_to_ignored(app):
    vlan(20, "10.0.20.0/24")
    seen("10.0.20.99")
    seen("10.0.20.98")
    seen("10.0.20.97")
    db.session.add(Triage(address="10.0.20.99", state="ignored", note="phone"))
    db.session.add(Triage(address="10.0.20.98", state="dhcp-expected"))
    db.session.add(Triage(address="10.0.20.97", state="ignored", until=(utcnow() - timedelta(days=2)).date()))
    db.session.commit()
    q = addrstate.queue(_now())
    assert [i.host for i in q["ignored"]] == ["10.0.20.99"]
    assert [i.host for i in q["seen"]] == ["10.0.20.97"]


def test_expired_hold_goes_stale_unless_in_use(app):
    from datetime import date

    vlan(50, "10.0.50.0/24")
    a = claim("10.0.50.40", "10.0.50.0/24", source="app", age=timedelta(days=1))
    a.hold_until = date(2026, 1, 1)
    db.session.commit()
    i = addrstate.info("10.0.50.40", _now())
    assert i.state == "stale" and "hold expired on 01.01.2026" in i.reasons[0]  # even where nothing watches
    seen("10.0.50.40")
    assert addrstate.info("10.0.50.40", _now()).state == "reserved"
