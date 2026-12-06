"""Reservations (design §6.2): next free address and creating `source="app"` claims."""
from datetime import date, datetime

from sqlalchemy import text

from . import net
from .addrstate import RECENT
from .changelog import record, snapshot
from .extensions import db
from .models import Device, Interface, IpAddress, IpRange, Observation, Prefix, VirtualMachine, utcnow


class ReserveError(ValueError):
    pass


def owner_named(name: str, exclude=None):
    """The device or VM with this name, ignoring case (the import matches names that way)."""
    low = (name or "").strip().lower()
    for model in (VirtualMachine, Device):
        for o in model.query.filter(db.func.lower(model.name) == low).all():
            if o is not exclude:
                return o
    return None


def _serialise() -> None:
    """Hold a transaction-scoped lock so two reservations can't pick the same address (Postgres only)."""
    if db.engine.dialect.name == "postgresql":
        db.session.execute(text("SELECT pg_advisory_xact_lock(hashtext('reserve'))"))


def next_free(prefix: str, now: datetime | None = None, limit: int = 1) -> list[str]:
    """The lowest usable hosts with no claim, outside every IP range, and not seen in the last 24 h."""
    now = now or utcnow()
    n = net.network(prefix)
    lo, hi = int(n.network_address), int(n.broadcast_address)
    taken = {a.host_int for a in IpAddress.query.filter(IpAddress.host_int >= lo, IpAddress.host_int <= hi)}
    ranges = [(r.start_int, r.end_int) for r in IpRange.query.filter(IpRange.end_int >= lo, IpRange.start_int <= hi)]
    live = {net.host_int(o.address) for o in Observation.query.filter(Observation.last_seen >= now - RECENT)}
    out = []
    for ip in net.usable_hosts(prefix):
        i = int(ip)
        if i in taken or i in live or any(a <= i <= b for a, b in ranges):
            continue
        out.append(str(ip))
        if len(out) >= limit:
            break
    return out


def _prefix_for(host: str, prefix: str | None) -> str:
    if prefix:
        try:
            p = str(net.network(prefix))
        except ValueError as exc:
            raise ReserveError(f"{prefix!r} is not a valid prefix") from exc
        if not net.contains(p, host):
            raise ReserveError(f"{host} is outside {p}")
        return p
    found = net.containing_prefix(host, [p.prefix for p in Prefix.query.all()])
    if found is None:
        raise ReserveError(f"{host} is outside every known prefix: add the prefix first")
    return found


def _interface_for(owner, prefix: str, actor: str) -> Interface:
    p = Prefix.query.filter_by(prefix=prefix).first()
    vlan = p.vlan if p else None
    for i in owner.interfaces:
        if vlan is not None and i.vlan_id == vlan.id:
            return i
    name = f"vlan{vlan.vid}" if vlan else "eth0"
    taken = {i.name for i in owner.interfaces}
    base, k = name, 1
    while name in taken:
        k += 1
        name = f"{base}-{k}"
    iface = Interface(name=name, vlan_id=vlan.id if vlan else None, source="app",
                      **({"device_id": owner.id} if isinstance(owner, Device) else {"vm_id": owner.id}))
    db.session.add(iface)
    db.session.flush()
    record(actor, iface, "create", None, snapshot(iface))
    return iface


def reserve(host: str, *, prefix: str | None = None, description: str = "", dns_name: str = "",
            owner: Device | VirtualMachine | None = None, actor: str = "ui", role: str | None = None,
            status: str = "reserved", commit: bool = True, hold_until: date | None = None) -> IpAddress:
    _serialise()  # the claim check below and the insert must not interleave with another reservation
    try:
        h = str(net.parse_host(host))
    except ValueError as exc:
        raise ReserveError(f"{host!r} is not a valid IPv4 address") from exc
    if hold_until is not None and hold_until < utcnow().date():
        raise ReserveError(f"hold until {hold_until.isoformat()} is in the past")
    p = _prefix_for(h, prefix)
    n = net.network(p)
    if n.prefixlen < 31:
        if h == str(n.network_address):
            raise ReserveError(f"{h} is the network address of {p}")
        if h == str(n.broadcast_address):
            raise ReserveError(f"{h} is the broadcast address of {p}")
    existing = IpAddress.query.filter_by(host=h).all()
    if existing and not (role == "vip" and all(e.role == "vip" for e in existing)):
        who = ", ".join(e.owner_name or e.description or e.source for e in existing)
        raise ReserveError(f"{h} is already claimed ({who})")
    a = IpAddress(address=net.with_length(h, p), host=h, host_int=net.host_int(h), status=status, role=role,
                  dns_name=(dns_name or "").strip(), description=(description or "").strip(), source="app",
                  hold_until=hold_until if status == "reserved" else None)
    if owner is not None:
        a.assigned_interface_id = _interface_for(owner, p, actor).id
    db.session.add(a)
    db.session.flush()
    record(actor, a, "create", None, snapshot(a))
    if commit:
        db.session.commit()
    return a


def reserve_next(prefix: str, **kw) -> IpAddress:
    """Pick and reserve the next free address in one serialised step."""
    _serialise()
    free = next_free(prefix)
    if not free:
        db.session.rollback()
        raise ReserveError(f"no free address left in {prefix}")
    return reserve(free[0], prefix=prefix, **kw)
