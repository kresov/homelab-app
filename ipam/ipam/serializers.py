"""JSON shapes for the API: NetBox-like field names, flat and predictable."""
from datetime import datetime

from .models import Aggregate, Device, Interface, IpAddress, IpRange, Observation, Prefix, TagLink, VirtualMachine, Vlan


def _t(dt: datetime | None) -> str | None:
    return dt.isoformat(timespec="seconds") + "Z" if dt else None


def _tags(otype: str, oid: int) -> list[str]:
    return sorted(l.tag.name for l in TagLink.query.filter_by(object_type=otype, object_id=oid).all())


def _brief_vlan(v: Vlan | None):
    return {"id": v.id, "vid": v.vid, "name": v.name} if v else None


def owner_ref(o):
    if o is None:
        return None
    return {"type": "device" if isinstance(o, Device) else "vm", "id": o.id, "name": o.name}


def aggregate(a: Aggregate) -> dict:
    return {"id": a.id, "prefix": a.prefix, "description": a.description, "source": a.source}


def vlan(v: Vlan) -> dict:
    return {"id": v.id, "vid": v.vid, "name": v.name, "description": v.description, "source": v.source,
            "prefixes": [p.prefix for p in v.prefixes], "tags": _tags("vlan", v.id)}


def prefix(p: Prefix) -> dict:
    return {"id": p.id, "prefix": p.prefix, "vlan": _brief_vlan(p.vlan), "status": p.status, "is_pool": p.is_pool,
            "sweep_enabled": p.sweep_enabled, "description": p.description, "source": p.source,
            "tags": _tags("prefix", p.id)}


def ip_range(r: IpRange) -> dict:
    return {"id": r.id, "start_address": r.start, "end_address": r.end, "size": r.end_int - r.start_int + 1,
            "role": r.role, "description": r.description, "source": r.source}


def ip_address(a: IpAddress, state: str | None = None) -> dict:
    i = a.interface
    out = {"id": a.id, "address": a.address, "host": a.host, "status": a.status, "role": a.role,
           "dns_name": a.dns_name, "description": a.description, "source": a.source,
           "assigned_object": owner_ref(a.owner), "interface": i.name if i else None,
           "vlan": _brief_vlan(i.vlan) if i else None, "created": _t(a.created), "tags": _tags("ip_address", a.id),
           "hold_until": a.hold_until.isoformat() if a.hold_until else None}
    if state is not None:
        out["state"] = state
    return out


def interface(i: Interface) -> dict:
    return {"id": i.id, "name": i.name, "mac_address": i.mac, "vlan": _brief_vlan(i.vlan), "source": i.source,
            "owner": owner_ref(i.owner), "addresses": [a.address for a in i.addresses]}


def device(d: Device) -> dict:
    return {"id": d.id, "name": d.name, "role": d.role, "device_type": d.device_type, "serial": d.serial,
            "description": d.description, "source": d.source, "tags": _tags("device", d.id),
            "interfaces": [{"name": i.name, "mac_address": i.mac, "addresses": [a.address for a in i.addresses]}
                           for i in d.interfaces]}


def virtual_machine(v: VirtualMachine) -> dict:
    return {"id": v.id, "name": v.name, "vmid": v.vmid, "cluster": v.cluster.name if v.cluster else None,
            "node": v.host_node, "kind": v.kind, "description": v.description, "source": v.source,
            "tags": _tags("virtual_machine", v.id),
            "interfaces": [{"name": i.name, "mac_address": i.mac, "addresses": [a.address for a in i.addresses]}
                           for i in v.interfaces]}


def observation(o: Observation) -> dict:
    return {"source": o.source, "mac_address": o.mac, "first_seen": _t(o.first_seen), "last_seen": _t(o.last_seen),
            "detail": o.detail or {}}


def addr_info(i) -> dict:
    return {"host": i.host, "state": i.state, "reasons": i.reasons, "verifiable": i.verifiable,
            "owner": i.owner_name or None, "mac_address": i.mac, "vendor": i.vendor, "ptr": i.ptr,
            "last_seen": _t(i.last_seen), "claims": [ip_address(c) for c in i.claims],
            "observations": [observation(o) for o in i.observations],
            "triage": {"state": i.triage.state, "note": i.triage.note} if i.triage else None}
