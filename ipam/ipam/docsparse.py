"""Parse Homelab/Infrastructure/assets.md into plain dataclasses (design §6.1). No database.

The parser is forgiving: a row or heading it can't read becomes a line in `warnings`,
and everything else still comes through."""
import re
from dataclasses import dataclass, field
from typing import Literal

from . import net

VLAN_HEADING = re.compile(r"^##\s+VLAN\s+(\d+)\s+[—–-]\s+(.+?)\s*\(([^)]*)\)\s*$")
WAN_HEADING = re.compile(r"^##\s+WAN uplinks\b(.*)$", re.I)
CIDR = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\b")
MAC = re.compile(r"\b([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\b")
GROUPING = re.compile(r"^-\s+\*\*(.+?):\*\*\s*(.+)$")
RANGE_NAME = re.compile(r"^(.*?)(\d+)\.\.(\d+)$")
SUFFIX_VLAN = re.compile(r"^(?P<base>.+?)-(?P<iface>VLAN\d+)$", re.I)
SUFFIX_PAREN = re.compile(r"^(?P<base>.+?)\s+\((?P<iface>[^)]+)\)$")
PROXMOX_NODE = re.compile(r"^proxmox-\d+$", re.I)


@dataclass
class DocVlan:
    vid: int
    name: str
    prefix: str
    description: str = ""


@dataclass
class DocObject:
    name: str
    kind: Literal["device", "vm"]
    cluster: str | None = None
    host_node: str | None = None
    vmid: int | None = None
    vm_kind: str | None = None
    description: str = ""


@dataclass
class DocAddress:
    host: str
    prefix: str
    owner: str
    interface: str
    status: str = "active"
    role: str | None = None
    description: str = ""
    mac: str | None = None
    tags: list[str] = field(default_factory=list)


@dataclass
class ParsedDoc:
    vlans: list[DocVlan] = field(default_factory=list)
    extra_prefixes: list[str] = field(default_factory=list)
    objects: dict[str, DocObject] = field(default_factory=dict)  # key: lower-cased name
    addresses: list[DocAddress] = field(default_factory=list)
    tags: dict[str, list[str]] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


def _cells(line: str) -> list[str]:
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    return [c.strip() for c in s.split("|")]


def _is_separator(cells: list[str]) -> bool:
    return bool(cells) and all(re.fullmatch(r":?-{2,}:?", c.replace(" ", "")) for c in cells if c)


def _strip_md(text: str) -> str:
    return re.sub(r"[*`]", "", text).strip()


def _column(header: list[str], *names: str) -> int | None:
    low = [h.lower() for h in header]
    for n in names:
        for i, h in enumerate(low):
            if h == n or h.startswith(n + " "):
                return i
    return None


def split_owner(name: str, vid: int | None) -> tuple[str, str]:
    """'gw-3600-VLAN10' -> ('gw-3600', 'VLAN10'); 'gw-3600 (eth3.110)' -> ('gw-3600', 'eth3.110');
    anything else -> (name, 'vlan<vid>' or 'wan')."""
    m = SUFFIX_VLAN.match(name) or SUFFIX_PAREN.match(name)
    if m:
        return m.group("base").strip(), m.group("iface").strip()
    return name, f"vlan{vid}" if vid is not None else "wan"


def _expand_names(text: str) -> list[str]:
    out = []
    for part in text.split(","):
        p = part.strip().rstrip(".")
        if not p:
            continue
        m = RANGE_NAME.match(p)
        if m:
            stem, a, b = m.group(1), m.group(2), m.group(3)
            width = len(a)
            # 'endpoint-01..05' keeps the stem's own zero padding
            for i in range(int(a), int(b) + 1):
                out.append(f"{stem}{i:0{width}d}")
        else:
            out.append(p)
    return out


class _Parser:
    def __init__(self, text: str):
        self.lines = text.splitlines()
        self.doc = ParsedDoc()
        self.section: str | None = None  # "vlan" / "wan" / "templates" / "groupings" / None
        self.vlan: DocVlan | None = None
        self.header: list[str] | None = None
        self.desc_lines: list[str] = []
        self.seen_table = False

    def warn(self, lineno: int, msg: str) -> None:
        self.doc.warnings.append(f"line {lineno}: {msg}")

    # ---- objects -----------------------------------------------------------------------
    def obj(self, name: str, host: str, vmid: int | None, description: str, lineno: int) -> DocObject:
        key = name.lower()
        existing = self.doc.objects.get(key)
        host_l = host.lower()
        if host_l == key or (key == "nas" and host_l == "nas"):
            if existing:
                return existing
            host_l = "physical"  # only its self-hosted leg is listed: treat as a device
        if host_l == "physical":
            new = DocObject(name=name, kind="device", description=description)
        elif PROXMOX_NODE.match(host) or vmid is not None:
            new = DocObject(name=name, kind="vm", cluster="proxmox", host_node=host, vmid=vmid,
                            vm_kind="qemu", description=description)
        elif host_l == "theisland":
            new = DocObject(name=name, kind="vm", cluster="theisland", host_node="THEISLAND", vmid=vmid,
                            vm_kind="qemu", description=description)
        else:
            self.warn(lineno, f"unknown host {host!r} for {name!r}, imported as a device")
            new = DocObject(name=name, kind="device", description=description)
        if existing is None:
            self.doc.objects[key] = new
            return new
        # the same object again (another VLAN leg): keep the first, fill in what was missing
        if existing.kind == "device" and new.kind == "vm":
            self.doc.objects[key] = new
            new.description = new.description or existing.description
            return new
        if existing.vmid is None and new.vmid is not None:
            existing.vmid = new.vmid
        if not existing.description:
            existing.description = description
        return existing

    # ---- rows --------------------------------------------------------------------------
    def row(self, cells: list[str], lineno: int) -> None:
        h = self.header
        i_name = _column(h, "name")
        if i_name is None or len(cells) < len(h):
            self.warn(lineno, "table row with missing cells, skipped")
            return
        name = _strip_md(cells[i_name])
        i_host, i_ip, i_vmid = _column(h, "host"), _column(h, "ip"), _column(h, "vmid")
        i_type, i_desc = _column(h, "ip type"), _column(h, "description")
        host = _strip_md(cells[i_host]) if i_host is not None else ""
        desc = _strip_md(cells[i_desc]) if i_desc is not None else ""
        vmid_txt = cells[i_vmid].strip() if i_vmid is not None else ""
        vmid = int(vmid_txt) if vmid_txt.isdigit() else None
        if not name:
            self.warn(lineno, "row without a name, skipped")
            return

        if self.section == "templates":
            o = self.obj(name, host or "proxmox-01", vmid, desc, lineno)
            o.vm_kind = "template"
            return

        ip_txt = _strip_md(cells[i_ip]) if i_ip is not None else ""
        try:
            ip = str(net.parse_host(ip_txt))
        except ValueError:
            self.warn(lineno, f"bad IP {ip_txt!r} for {name!r}, skipped")
            return

        vid = self.vlan.vid if self.section == "vlan" and self.vlan else None
        prefix = self.vlan.prefix if vid is not None else None
        if prefix is None or not net.contains(prefix, ip):
            known = [v.prefix for v in self.doc.vlans] + self.doc.extra_prefixes
            prefix = net.containing_prefix(ip, known)
            if prefix is None:
                prefix = str(net.network(f"{ip}/24"))
                self.doc.extra_prefixes.append(prefix)

        owner, iface = split_owner(name, vid)
        o = self.obj(owner, host, vmid, desc, lineno)
        ip_type = cells[i_type].strip().lower() if i_type is not None else ""
        a = DocAddress(host=ip, prefix=prefix, owner=o.name, interface=iface, description=desc)
        if "dhcp" in ip_type and "reserved" in ip_type:
            a.status = "reserved"
            a.tags.append("dhcp-reservation")
        if o.name.lower() == "gw-3600" and ip.endswith(".1"):
            a.role = "gateway"
        m = MAC.search(desc)
        if m:
            a.mac = net.normalise_mac(m.group(1))
        self.doc.addresses.append(a)

    # ---- headings ----------------------------------------------------------------------
    def heading(self, line: str, lineno: int) -> None:
        self.header, self.desc_lines, self.seen_table = None, [], False
        self.vlan = None
        if not line.startswith("## "):
            return  # deeper headings keep the current section
        m = VLAN_HEADING.match(line)
        if m:
            vid, name, inside = int(m.group(1)), m.group(2).strip(), m.group(3)
            c = CIDR.search(inside)
            if not c:
                self.warn(lineno, f"VLAN {vid} heading without a subnet, skipped")
                self.section = None
                return
            try:
                prefix = str(net.network(c.group(1)))
            except ValueError:
                self.warn(lineno, f"VLAN {vid} has a bad subnet {c.group(1)!r}, skipped")
                self.section = None
                return
            self.vlan = DocVlan(vid=vid, name=name, prefix=prefix)
            self.doc.vlans.append(self.vlan)
            self.section = "vlan"
            return
        m = WAN_HEADING.match(line)
        if m:
            self.section = "wan"
            for c in CIDR.findall(m.group(1)):
                p = str(net.network(c))
                if p not in self.doc.extra_prefixes:
                    self.doc.extra_prefixes.append(p)
            return
        low = line.lower()
        if low.startswith("## templates"):
            self.section = "templates"
        elif low.startswith("## groupings"):
            self.section = "groupings"
        elif line.startswith("## VLAN"):
            self.warn(lineno, f"unreadable VLAN heading {line.strip()!r}, skipped")
            self.section = None
        else:
            self.section = None

    def run(self) -> ParsedDoc:
        for n, raw in enumerate(self.lines, start=1):
            line = raw.rstrip()
            if line.startswith("#"):
                self.heading(line, n)
                continue
            if self.section is None:
                continue
            if self.section == "groupings":
                m = GROUPING.match(line.strip())
                if m:
                    self.doc.tags[m.group(1).strip()] = _expand_names(m.group(2))
                continue
            if line.lstrip().startswith("|"):
                cells = _cells(line)
                if self.header is None:
                    self.header = [_strip_md(c) for c in cells]
                    self.seen_table = True
                elif _is_separator(cells):
                    continue
                else:
                    self.row(cells, n)
                continue
            # a non-table line ends the current table
            if self.header is not None and line.strip():
                self.header = None
            if self.section == "vlan" and not self.seen_table and line.strip() and self.vlan:
                self.desc_lines.append(line.strip())
                self.vlan.description = " ".join(self.desc_lines)
        return self.doc


def parse(text: str) -> ParsedDoc:
    return _Parser(text).run()
