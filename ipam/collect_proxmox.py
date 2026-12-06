"""Proxmox collector (design §6.5): every guest, its NICs (MAC, bridge, VLAN) and, where the
guest agent or LXC runtime reports them, its IPv4 addresses. Read-only API token."""
import re

import requests
import urllib3
from flask import current_app

from . import jobs, net, observe
from .extensions import db
from .models import Observation, VirtualMachine, utcnow

BRIDGE_VLAN = {"vmbr5": 110, "vmbr6": 190}
NET_KEY = re.compile(r"^net\d+$")


class ProxmoxAuthError(RuntimeError):
    pass


def parse_net(value: str) -> dict:
    """'virtio=BC:24:11:AA:BB:CC,bridge=vmbr0,tag=20,firewall=1' (qemu) or
    'name=eth0,bridge=vmbr0,hwaddr=BC:24:...,ip=10.0.100.21/23,tag=100' (lxc)."""
    out = {"mac": None, "bridge": None, "vlan": None, "ip": None, "name": None}
    for part in value.split(","):
        k, _, v = part.partition("=")
        k = k.strip()
        if k in ("virtio", "e1000", "e1000e", "rtl8139", "vmxnet3", "hwaddr"):
            out["mac"] = net.normalise_mac(v)
        elif k == "bridge":
            out["bridge"] = v
        elif k == "tag" and v.isdigit():
            out["vlan"] = int(v)
        elif k == "ip" and v not in ("dhcp", "manual"):
            out["ip"] = v.split("/")[0]
        elif k == "name":
            out["name"] = v
    if out["vlan"] is None and out["bridge"] in BRIDGE_VLAN:
        out["vlan"] = BRIDGE_VLAN[out["bridge"]]
    return out


class _Client:
    def __init__(self, cfg):
        self.base = cfg["PROXMOX_URL"].rstrip("/") + "/api2/json"
        self.verify = cfg["PROXMOX_VERIFY_TLS"]
        self.headers = {"Authorization": f"PVEAPIToken={cfg['PROXMOX_TOKEN_ID']}={cfg['PROXMOX_TOKEN']}"}
        if not self.verify:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def get(self, path: str):
        r = requests.get(self.base + path, headers=self.headers, verify=self.verify, timeout=10)
        if r.status_code in (401, 403) and path.startswith("/cluster"):
            raise ProxmoxAuthError(f"Proxmox refused the token ({r.status_code})")
        r.raise_for_status()
        return r.json()["data"]


def _ipv4s_from_agent(data) -> list[tuple[str, str | None]]:
    out = []
    for iface in (data or {}).get("result", []):
        mac = iface.get("hardware-address")
        for a in iface.get("ip-addresses", []) or []:
            ip = a.get("ip-address", "")
            if a.get("ip-address-type") == "ipv4" and not ip.startswith("127."):
                out.append((ip, mac))
    return out


def _ipv4s_from_lxc(data) -> list[tuple[str, str | None]]:
    out = []
    for iface in data or []:
        mac = iface.get("hwaddr")
        inet = iface.get("inet")
        addrs = []
        if inet:
            addrs.append(inet)
        for a in iface.get("ip-addresses", []) or []:
            if a.get("ip-address-type") == "inet":
                addrs.append(a.get("ip-address", ""))
        for ip in addrs:
            ip = ip.split("/")[0]
            if ip and not ip.startswith("127."):
                out.append((ip, mac))
    return out


def collect():
    cfg = current_app.config
    with jobs.job_run("proxmox") as run:
        if not cfg.get("PROXMOX_TOKEN"):
            run.stats = {"skipped": "not configured"}
            return run
        c = _Client(cfg)
        guests = c.get("/cluster/resources?type=vm")
        now = utcnow()
        stats = {"guests": len(guests), "addresses": 0, "guest_errors": 0, "no_ip": 0}
        for g in guests:
            node, vmid, kind = g.get("node"), g.get("vmid"), g.get("type")
            if g.get("template"):
                continue
            try:
                conf = c.get(f"/nodes/{node}/{kind}/{vmid}/config")
                nics = [parse_net(v) for k, v in conf.items() if NET_KEY.match(k)]
                by_mac = {n["mac"]: n for n in nics if n["mac"]}
                found = []
                if g.get("status") == "running":
                    if kind == "qemu":
                        found = _ipv4s_from_agent(c.get(f"/nodes/{node}/qemu/{vmid}/agent/network-get-interfaces"))
                    else:
                        found = _ipv4s_from_lxc(c.get(f"/nodes/{node}/lxc/{vmid}/interfaces"))
                if not found:
                    found = [(n["ip"], n["mac"]) for n in nics if n["ip"]]  # LXC static config
            except ProxmoxAuthError:
                raise
            except (requests.RequestException, ValueError, KeyError):
                stats["guest_errors"] += 1
                continue
            if not found:
                stats["no_ip"] += 1
            for ip, mac in found:
                try:
                    net.parse_host(ip)
                except ValueError:
                    continue
                nic = by_mac.get(net.normalise_mac(mac)) or (nics[0] if len(nics) == 1 else {})
                observe.upsert(ip, "proxmox", mac=mac or nic.get("mac"), now=now, detail={
                    "vmid": vmid, "name": g.get("name"), "node": node, "type": kind,
                    "bridge": nic.get("bridge"), "vlan": nic.get("vlan"), "status": g.get("status"),
                })
                stats["addresses"] += 1
        db.session.commit()
        run.stats = stats
    return run


def mismatches(vm: VirtualMachine) -> list[str]:
    """Where Proxmox disagrees with the inventory about this VM (shown as chips on its page)."""
    hosts = [a.host for i in vm.interfaces for a in i.addresses]
    if not hosts:
        return []
    out = []
    for o in Observation.query.filter(Observation.source == "proxmox", Observation.address.in_(hosts)).all():
        d = o.detail or {}
        if vm.vmid is not None and d.get("vmid") is not None and int(d["vmid"]) != vm.vmid:
            out.append(f"Proxmox has {o.address} on VMID {d['vmid']}, not {vm.vmid}")
        if vm.host_node and d.get("node") and d["node"].lower() != vm.host_node.lower():
            out.append(f"Proxmox runs it on {d['node']}, not {vm.host_node}")
        if d.get("name") and d["name"].lower() != vm.name.lower():
            out.append(f"Proxmox calls {o.address}'s guest {d['name']!r}")
    return list(dict.fromkeys(out))
