import pytest
import requests

from helpers import vlan

from ipam import collect_proxmox
from ipam.extensions import db
from ipam.models import Interface, IpAddress, Observation, VirtualMachine

RESOURCES = [
    {"vmid": 100092, "name": "claude", "node": "proxmox-01", "type": "qemu", "status": "running"},
    {"vmid": 100021, "name": "ca", "node": "proxmox-01", "type": "lxc", "status": "running"},
    {"vmid": 100081, "name": "winsrv-01", "node": "proxmox-02", "type": "qemu", "status": "running"},
    {"vmid": 110002, "name": "router-01", "node": "proxmox-01", "type": "qemu", "status": "stopped"},
    {"vmid": 9901, "name": "Ubuntu-24.04", "node": "proxmox-01", "type": "qemu", "status": "stopped", "template": 1},
]
ROUTES = {
    "/cluster/resources?type=vm": RESOURCES,
    "/nodes/proxmox-01/qemu/100092/config": {"net0": "virtio=BC:24:11:00:00:92,bridge=vmbr0,tag=100"},
    "/nodes/proxmox-01/qemu/100092/agent/network-get-interfaces": {"result": [
        {"name": "lo", "hardware-address": "00:00:00:00:00:00",
         "ip-addresses": [{"ip-address": "127.0.0.1", "ip-address-type": "ipv4"}]},
        {"name": "eth0", "hardware-address": "bc:24:11:00:00:92",
         "ip-addresses": [{"ip-address": "10.0.100.92", "ip-address-type": "ipv4"},
                          {"ip-address": "fe80::1", "ip-address-type": "ipv6"}]}]},
    "/nodes/proxmox-01/lxc/100021/config": {"net0": "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:21,ip=10.0.100.21/23,tag=100"},
    "/nodes/proxmox-01/lxc/100021/interfaces": [
        {"name": "lo", "hwaddr": "00:00:00:00:00:00", "inet": "127.0.0.1/8"},
        {"name": "eth0", "hwaddr": "bc:24:11:00:00:21", "inet": "10.0.100.21/23"}],
    "/nodes/proxmox-02/qemu/100081/config": {"net0": "e1000=BC:24:11:00:00:81,bridge=vmbr0,tag=100"},
    "/nodes/proxmox-01/qemu/110002/config": {"net0": "virtio=BC:24:11:00:01:02,bridge=vmbr5"},
}


class Resp:
    def __init__(self, status, data=None):
        self.status_code, self._data = status, data

    def json(self):
        return {"data": self._data}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"{self.status_code}")


@pytest.fixture
def pve(app, monkeypatch):
    app.config["PROXMOX_TOKEN"] = "secret"
    vlan(100, "10.0.100.0/23")
    routes = dict(ROUTES)

    def get(url, **kw):
        path = url.split("/api2/json", 1)[1]
        if path == "/nodes/proxmox-02/qemu/100081/agent/network-get-interfaces":
            return Resp(500)  # QEMU guest agent is not running
        if path in routes:
            return Resp(200, routes[path])
        return Resp(404)

    monkeypatch.setattr(collect_proxmox.requests, "get", get)
    return routes


def _obs(host):
    return Observation.query.filter_by(address=host, source="proxmox").first()


def test_qemu_agent_ips_observed(pve):
    run = collect_proxmox.collect()
    assert run.ok
    o = _obs("10.0.100.92")
    assert o.mac == "bc:24:11:00:00:92"
    assert o.detail["vmid"] == 100092 and o.detail["vlan"] == 100
    assert _obs("127.0.0.1") is None


def test_lxc_interfaces_observed(pve):
    collect_proxmox.collect()
    assert _obs("10.0.100.21").detail["type"] == "lxc"


def test_agent_500_counted_not_fatal(pve):
    run = collect_proxmox.collect()
    assert run.ok
    assert run.stats["guest_errors"] == 1
    assert run.stats["no_ip"] == 1  # router-01 is stopped


def test_not_configured_skips(app):
    run = collect_proxmox.collect()
    assert run.ok and run.stats == {"skipped": "not configured"}


def test_401_fails_job(app, monkeypatch):
    app.config["PROXMOX_TOKEN"] = "bad"
    monkeypatch.setattr(collect_proxmox.requests, "get", lambda url, **kw: Resp(401))
    run = collect_proxmox.collect()
    assert run.ok is False
    assert "401" in run.message


def test_vlan_from_tag_and_bridge():
    assert collect_proxmox.parse_net("virtio=BC:24:11:AA:BB:CC,bridge=vmbr0,tag=20")["vlan"] == 20
    assert collect_proxmox.parse_net("virtio=BC:24:11:AA:BB:CC,bridge=vmbr5")["vlan"] == 110


def test_mismatch_vmid(pve):
    collect_proxmox.collect()
    vm = VirtualMachine(name="claude", vmid=100093, host_node="proxmox-01", source="docs")
    db.session.add(vm)
    db.session.flush()
    i = Interface(vm_id=vm.id, name="vlan100")
    db.session.add(i)
    db.session.flush()
    db.session.add(IpAddress(address="10.0.100.92/23", host="10.0.100.92", host_int=1, assigned_interface_id=i.id))
    db.session.commit()
    m = collect_proxmox.mismatches(vm)
    assert len(m) == 1 and "100092" in m[0]
