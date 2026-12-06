"""Sweep collector (design §6.5): TCP connects to a few ports, ICMP when the container may send it,
and a PTR lookup. It runs from a Swarm overlay, so it never sees MAC addresses."""
import errno
import os
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor

from flask import current_app

from . import jobs, net, observe
from .extensions import db
from .addrstate import UNROUTED_VIDS
from .models import Prefix, Vlan, utcnow

SERVERS_VID = 100
_icmp_state = {"available": None}


def _tcp(host: str, port: int, timeout: float) -> bool | None:
    """True = open, False = refused (the host answered), None = nothing."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except ConnectionRefusedError:
        return False
    except OSError as exc:
        if getattr(exc, "errno", None) == errno.ECONNREFUSED:
            return False
        return None


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def _icmp(host: str, timeout: float) -> bool | None:
    """Unprivileged ICMP echo (needs net.ipv4.ping_group_range); None when not allowed here."""
    if _icmp_state["available"] is False:
        return None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
    except (PermissionError, OSError):
        _icmp_state["available"] = False
        return None
    _icmp_state["available"] = True
    try:
        s.settimeout(timeout)
        payload = b"ipam" + struct.pack("!d", time.time())
        header = struct.pack("!BBHHH", 8, 0, 0, 0, 1)
        packet = struct.pack("!BBHHH", 8, 0, _checksum(header + payload), 0, 1) + payload
        s.sendto(packet, (host, 0))
        data, _ = s.recvfrom(1024)
        return bool(data) and data[0] == 0
    except OSError:
        return False
    finally:
        s.close()


def _ptr(host: str) -> str | None:
    try:
        name = socket.gethostbyaddr(host)[0]
    except (OSError, UnicodeError):
        return None
    return name if name and name != host else None


def probe(host: str, ports: list[int], timeout: float) -> dict | None:
    """What answered at `host`, or None when nothing did."""
    open_ports, alive = [], False
    for p in ports:
        r = _tcp(host, p, timeout)
        if r is True:
            open_ports.append(p)
            alive = True
        elif r is False:
            alive = True
    icmp = _icmp(host, timeout)
    if icmp:
        alive = True
    if not alive:
        return None
    return {"ports": open_ports, "icmp": icmp, "ptr": _ptr(host)}


def targets(scope: str) -> list[str]:
    q = Prefix.query.outerjoin(Vlan).filter(Prefix.status == "active", Prefix.sweep_enabled.is_(True))
    rows = [p for p in q.all() if not (p.vlan and p.vlan.vid in UNROUTED_VIDS)]  # VLAN 190: no route, never swept
    if scope == "servers":
        rows = [p for p in rows if p.vlan and p.vlan.vid == SERVERS_VID]
    hosts = []
    # a child prefix (10.0.101.0/24 inside the /23) must not be swept twice
    for p in rows:
        if any(o.prefix != p.prefix and net.network(p.prefix).subnet_of(net.network(o.prefix)) for o in rows):
            continue
        if net.network(p.prefix).prefixlen < 16:
            continue  # never sweep anything bigger than a /16 by accident
        hosts.extend(str(h) for h in net.usable_hosts(p.prefix))
    return hosts


def sweep(scope: str = "servers"):
    kind = "sweep-servers" if scope == "servers" else "sweep-all"
    cfg = current_app.config
    with jobs.job_run(kind) as run:
        hosts = targets(scope)
        ports, timeout = cfg["SWEEP_PORTS"], cfg["SWEEP_TIMEOUT"]
        with ThreadPoolExecutor(max_workers=cfg["SWEEP_CONCURRENCY"]) as pool:
            results = list(pool.map(lambda h: (h, probe(h, ports, timeout)), hosts))
        now = utcnow()
        alive = 0
        for h, r in results:
            if r is None:
                continue
            alive += 1
            observe.upsert(h, "sweep", mac=None, detail=r, now=now)
        db.session.commit()
        run.stats = {"hosts": len(hosts), "alive": alive,
                     "icmp": "unavailable" if _icmp_state["available"] is False else "ok"}
    return run
