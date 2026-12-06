import socket
from datetime import timedelta

from helpers import vlan

from ipam import collect_sweep, observe
from ipam.extensions import db
from ipam.models import Observation, utcnow


def test_probe_open_port():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    try:
        r = collect_sweep.probe("127.0.0.1", [port], 1)
    finally:
        srv.close()
    assert r is not None and port in r["ports"]


def test_probe_refused_counts_alive():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    r = collect_sweep.probe("127.0.0.1", [port], 5)  # Windows takes ~2 s to report a refused localhost port
    assert r is not None and r["ports"] == []


def test_probe_silent_returns_none(monkeypatch):
    def timeout(*a, **k):
        raise TimeoutError()

    monkeypatch.setattr(collect_sweep.socket, "create_connection", timeout)
    monkeypatch.setattr(collect_sweep, "_icmp", lambda h, t: None)
    monkeypatch.setattr(collect_sweep, "_ptr", lambda h: None)
    assert collect_sweep.probe("10.0.50.5", [22, 443], 0.1) is None


def test_sweep_records_observations(app, monkeypatch):
    vlan(50, "10.0.50.0/24")
    monkeypatch.setattr(collect_sweep, "probe",
                        lambda h, p, t: {"ports": [22], "icmp": None, "ptr": "x"} if h == "10.0.50.5" else None)
    run = collect_sweep.sweep("all")
    assert run.ok and run.stats["hosts"] == 254 and run.stats["alive"] == 1
    o = Observation.query.one()
    assert (o.address, o.source, o.mac) == ("10.0.50.5", "sweep", None)


def test_sweep_servers_scope_and_child_prefix(app, monkeypatch):
    p = vlan(100, "10.0.100.0/23")
    from ipam.models import Prefix
    db.session.add(Prefix(prefix="10.0.101.0/24", vlan_id=p.vlan_id))
    db.session.commit()
    vlan(50, "10.0.50.0/24")
    hosts = collect_sweep.targets("servers")
    assert len(hosts) == 510


def test_upsert_skips_hosts_outside_prefixes(app):
    vlan(50, "10.0.50.0/24")
    assert observe.upsert("172.17.0.1", "proxmox", mac=None, detail={}, now=utcnow()) is None
    assert observe.upsert("10.0.50.9", "proxmox", mac=None, detail={}, now=utcnow()) is not None


def test_vlan_190_never_swept(app):
    vlan(190, "10.0.190.0/24")
    vlan(50, "10.0.50.0/24")
    hosts = collect_sweep.targets("all")
    assert "10.0.50.1" in hosts and not any(h.startswith("10.0.190.") for h in hosts)


def test_upsert_keeps_first_seen(app):
    vlan(50, "10.0.50.0/24")
    t0 = utcnow() - timedelta(days=2)
    observe.upsert("10.0.50.5", "arp", mac="AA-BB-CC-DD-EE-FF", detail={}, now=t0)
    db.session.commit()
    observe.upsert("10.0.50.5", "arp", mac="aa:bb:cc:dd:ee:ff", detail={"x": 1}, now=utcnow())
    db.session.commit()
    o = Observation.query.one()
    assert o.first_seen == t0
    assert o.mac == "aa:bb:cc:dd:ee:ff"
    assert o.last_seen > t0
