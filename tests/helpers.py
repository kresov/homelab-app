"""Small builders shared by the tests."""
from datetime import timedelta

from ipam import net
from ipam.extensions import db
from ipam.models import Device, Interface, IpAddress, IpRange, Observation, Prefix, VirtualMachine, Vlan, utcnow

OLD = timedelta(days=30)


def vlan(vid, prefix, name=None):
    v = Vlan(vid=vid, name=name or f"VLAN{vid}", source="docs")
    db.session.add(v)
    db.session.flush()
    p = Prefix(prefix=prefix, vlan_id=v.id, source="docs")
    db.session.add(p)
    db.session.commit()
    return p


def claim(host, prefix, owner=None, source="docs", role=None, mac=None, age=OLD, kind="device"):
    o = None
    if owner:
        model = Device if kind == "device" else VirtualMachine
        o = model.query.filter_by(name=owner).first() or model(name=owner, source=source)
        db.session.add(o)
        db.session.flush()
    iface = None
    if o is not None:
        iface = Interface(name=f"if{len(o.interfaces)}", mac=mac, source=source,
                          **({"device_id": o.id} if kind == "device" else {"vm_id": o.id}))
        db.session.add(iface)
        db.session.flush()
    a = IpAddress(address=net.with_length(host, prefix), host=host, host_int=net.host_int(host), source=source,
                  role=role, status="active" if source == "docs" else "reserved",
                  assigned_interface_id=iface.id if iface else None, created=utcnow() - age)
    db.session.add(a)
    db.session.commit()
    return a


def seen(host, source="sweep", mac=None, ago=timedelta(minutes=5), detail=None):
    now = utcnow()
    o = Observation.query.filter_by(address=host, source=source).first() or Observation(address=host, source=source)
    o.mac, o.detail, o.first_seen, o.last_seen = mac, detail or {}, now - ago, now - ago
    db.session.add(o)
    db.session.commit()
    return o


def iprange(start, end, role="dhcp"):
    r = IpRange(start=start, end=end, start_int=net.host_int(start), end_int=net.host_int(end), role=role)
    db.session.add(r)
    db.session.commit()
    return r
