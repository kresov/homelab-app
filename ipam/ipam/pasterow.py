"""Paste-ready assets.md rows for app objects (design §6.3), in the column order of the right VLAN table."""
from . import net
from .models import Device, IpAddress, Prefix, VirtualMachine

IP_TYPE_VIDS = {20}  # only VLAN 20's table has the IP Type column


def _cell(v) -> str:
    return "" if v is None else str(v).replace("|", "/").strip()


def vlan_of(ip: IpAddress) -> int | None:
    if ip.interface and ip.interface.vlan:
        return ip.interface.vlan.vid
    p = net.containing_prefix(ip.host, [x.prefix for x in Prefix.query.all()])
    pref = Prefix.query.filter_by(prefix=p).first() if p else None
    return pref.vlan.vid if pref and pref.vlan else None


def _name(ip: IpAddress) -> str:
    o = ip.owner
    return o.name if o else (ip.dns_name.split(".")[0] if ip.dns_name else "")


def missing(ip: IpAddress) -> list[str]:
    """What the row lacks before it can go into assets.md (the import would skip or misfile it)."""
    out = []
    if not _name(ip):
        out.append("a name (give it an owner or a DNS name)")
    if isinstance(ip.owner, VirtualMachine) and not ip.owner.host_node:
        out.append("the VM's node (Host column)")
    return out


def row(ip: IpAddress) -> str:
    o = ip.owner
    name = _name(ip)
    if isinstance(o, VirtualMachine):
        host, vmid = o.host_node or "", o.vmid
    else:
        host, vmid = "physical", None
    desc = ip.description or (o.description if o else "")
    cells = [name, host, ip.host, vmid]
    if vlan_of(ip) in IP_TYPE_VIDS:
        cells.append("DHCP (reserved)" if ip.status in ("reserved", "dhcp") and not isinstance(o, VirtualMachine) else "Static")
    cells.append(desc)
    return "| " + " | ".join(_cell(c) for c in cells) + " |"


def object_row(o: Device | VirtualMachine) -> str | None:
    """A Templates-table row for an app VM template. Anything else without an address has no assets.md row:
    every VLAN table row needs an IP, so reserve one for it first."""
    if isinstance(o, VirtualMachine) and o.kind == "template":
        return "| " + " | ".join(_cell(c) for c in [o.vmid, o.name, o.host_node, o.description]) + " |"
    return None
