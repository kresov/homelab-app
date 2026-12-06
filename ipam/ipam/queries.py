"""Read models for pages: overview numbers, utilisation, job status."""
from datetime import datetime

from flask import has_request_context, request

from . import addrstate, jobs, net
from .extensions import db
from .models import Device, Interface, IpAddress, Observation, Prefix, VirtualMachine, Vlan, utcnow

SOURCE_KINDS = [
    ("docs-sync", "assets.md"), ("arp", "gw-3600 ARP"), ("proxmox", "Proxmox"),
    ("sweep-servers", "Sweep VLAN 100"), ("sweep-all", "Sweep all"), ("backup", "Backup"), ("digest", "Digest"),
]


def request_now() -> datetime:
    """One 'now' per request, so every number on a page agrees."""
    if not has_request_context():
        return utcnow()
    return request.environ.setdefault("ipam.now", utcnow())


def request_infos(now: datetime) -> list:
    """All address infos, computed once per request (the sidebar and the page share them).
    Kept on the request, not on `g`: an app context can outlive a request (CLI, tests)."""
    if not has_request_context():
        return addrstate.all_infos(now)
    if "ipam.infos" not in request.environ:
        request.environ["ipam.infos"] = addrstate.all_infos(now)
    return request.environ["ipam.infos"]


def in_use_hosts(infos) -> set[str]:
    return {i.host for i in infos if i.claims or i.state == "seen"}


def prefix_usage(prefix: str, used_hosts: set[str]) -> dict:
    n = net.network(prefix)
    lo, hi = int(n.network_address), int(n.broadcast_address)
    used = sum(1 for h in used_hosts if lo <= net.host_int(h) <= hi)
    total = net.usable_count(prefix)
    return {"used": used, "total": total, "pct": net.utilisation(used, prefix)}


def not_in_docs_count() -> int:
    return (IpAddress.query.filter_by(source="app").count() + Device.query.filter_by(source="app").count()
            + VirtualMachine.query.filter_by(source="app").count())


def job_strip() -> list[dict]:
    out = []
    for kind, label in SOURCE_KINDS:
        r = jobs.last_run(kind)
        out.append({"kind": kind, "label": label, "run": r,
                    "skipped": bool(r and r.stats and r.stats.get("skipped"))})
    return out


def overview(now: datetime) -> dict:
    infos = request_infos(now)
    q = addrstate.queue(now, infos)
    used = in_use_hosts(infos)
    vlans = []
    for v in Vlan.query.order_by(Vlan.vid).all():
        for p in sorted(v.prefixes, key=lambda p: net.network(p.prefix).prefixlen):
            if any(net.network(p.prefix).subnet_of(net.network(o.prefix)) and o.prefix != p.prefix for o in v.prefixes):
                continue  # child prefix: counted in its parent
            vlans.append({"vlan": v, "prefix": p, **prefix_usage(p.prefix, used)})
    others = [p for p in Prefix.query.filter(Prefix.vlan_id.is_(None)).order_by(Prefix.prefix).all()]
    return {
        "tiles": {
            "in_use": len(used),
            "not_in_docs": IpAddress.query.filter_by(source="app").count(),
            "seen": len(q["seen"]), "conflicts": len(q["conflict"]), "stale": len(q["stale"]),
            "observations": Observation.query.count(),
        },
        "vlans": vlans,
        "others": [{"prefix": p, **prefix_usage(p.prefix, used)} for p in others],
        "jobs": job_strip(),
        "attention": (q["conflict"] + q["seen"])[:8],
    }


def find_hosts(q: str, partial: bool = False) -> list[str]:
    """Addresses matching an IP, a MAC, a device/VM name or a DNS name (exact, ignoring case).
    `partial` also matches names and DNS names that contain `q` (the UI's quick-find)."""
    q = (q or "").strip()
    if not q:
        return []
    hosts: list[str] = []
    try:
        hosts = [str(net.parse_host(q.split("/")[0]))]
    except ValueError:
        mac = net.normalise_mac(q) if len(q) >= 12 else None
        if mac:
            hosts += [o.address for o in Observation.query.filter_by(mac=mac).all()]
            hosts += [a.host for i in Interface.query.filter_by(mac=mac).all() for a in i.addresses]
        else:
            low = q.lower()
            like = f"%{low.replace('%', '').replace('_', '')}%"
            for model in (Device, VirtualMachine):
                cond = db.func.lower(model.name).like(like) if partial else db.func.lower(model.name) == low
                for o in model.query.filter(cond).all():
                    hosts += [a.host for i in o.interfaces for a in i.addresses]
            cond = db.func.lower(IpAddress.dns_name).like(like) if partial else db.func.lower(IpAddress.dns_name) == low
            hosts += [a.host for a in IpAddress.query.filter(IpAddress.dns_name != "", cond).all()]
            if partial:
                hosts += [o.address for o in Observation.query.all()
                          if low in str((o.detail or {}).get("ptr", "")).lower()]
    return sorted(dict.fromkeys(hosts), key=net.host_int)
