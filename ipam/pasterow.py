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


def row(ip: IpAddress) -> str:
    o = ip.owner
    name = o.name if o else (ip.dns_name.split(".")[0] if ip.dns_name else "?")
    if isinstance(o, VirtualMachine):
        host, vmid = o.host_node or "proxmox-01", o.vmid
    else:
        host, vmid = "physical", None
    desc = ip.description or (o.description if o else "")
    cells = [name, host, ip.host, vmid]
    if vlan_of(ip) in IP_TYPE_VIDS:
        cells.append("DHCP (reserved)" if ip.status in ("reserved", "dhcp") and not isinstance(o, VirtualMachine) else "Static")
    cells.append(desc)
    return "| " + " | ".join(_cell(c) for c in cells) + " |"


def object_row(o: Device | VirtualMachine) -> str:
    """A row for an app device or VM that has no address yet (e.g. a template)."""
    if isinstance(o, VirtualMachine):
        return "| " + " | ".join(_cell(c) for c in [o.vmid, o.name, o.host_node, o.description]) + " |"
    return "| " + " | ".join(_cell(c) for c in [o.name, "physical", "", "", o.description]) + " |"
