"""Inventory pages: devices and virtual machines (what the IPs belong to)."""
from flask import Blueprint, render_template, request, url_for

from .. import addrstate, collect_proxmox, queries
from ..listing import Column, Filter, ListSpec, chip, link, render
from ..models import Cluster, Device, VirtualMachine
from .common import changes_of, edit_actions, get_or_404, maybe_url, tags_of

bp = Blueprint("inventory", __name__)
SOURCE_OPTS = [("docs", "from docs"), ("app", "app")]


def _source(o):
    return chip("from docs", "books") if o.source == "docs" else chip("app")


def _ips(o) -> str:
    return ", ".join(a.host for i in o.interfaces for a in i.addresses)


def _interface_section(o) -> dict:
    infos = {i.host: i for i in queries.request_infos(queries.request_now())}
    rows = []
    for i in sorted(o.interfaces, key=lambda i: i.name):
        addrs = i.addresses or [None]
        for a in addrs:
            st = infos.get(a.host).state if a and a.host in infos else None
            edit = maybe_url("manage.edit", otype="interface", oid=i.id)
            rows.append([
                link(i.name, edit) if edit else i.name, f"{i.vlan.vid} {i.vlan.name}" if i.vlan else None, i.mac,
                link(a.address, url_for("ipam.address", aid=a.id)) if a else None,
                chip(st, {"conflict": "due", "stale": "warn", "documented": "books"}.get(st, "")) if st else None,
                (chip("from docs", "books") if i.source == "docs" else chip("app")),
            ])
    return {"title": "Interfaces and addresses", "head": ["Interface", "VLAN", "MAC", "Address", "State", "Source"],
            "rows": rows, "empty": "No interfaces."}


@bp.get("/devices")
def devices():
    roles = sorted({d.role for d in Device.query.all() if d.role})
    return render(ListSpec(
        title="Devices", endpoint="inventory.devices", lede="Physical gear: firewalls, switches, APs, hosts, endpoints.",
        rows=lambda: Device.query.order_by(Device.name).all(),
        search=lambda d: f"{d.name} {d.device_type} {d.role} {d.description} {_ips(d)}",
        filters=[Filter("role", "Role", [(r, r) for r in roles], lambda d, v: d.role == v),
                 Filter("source", "Source", SOURCE_OPTS, lambda d, v: d.source == v)],
        columns=[
            Column("name", "Name", lambda d: d.name, html=lambda d: link(d.name, url_for("inventory.device", did=d.id))),
            Column("addresses", "Addresses", _ips),
            Column("interfaces", "Interfaces", lambda d: len(d.interfaces), num=True, optional=True),
            Column("role", "Role", lambda d: d.role, optional=True),
            Column("type", "Type", lambda d: d.device_type, optional=True),
            Column("description", "Description", lambda d: d.description),
            Column("source", "Source", lambda d: d.source, html=_source, optional=True),
        ],
    ))


@bp.get("/devices/<int:did>")
def device(did):
    d = get_or_404(Device, did)
    facts = [("Name", d.name), ("Role", d.role), ("Type", d.device_type), ("Serial", d.serial),
             ("Description", d.description), ("Created", d.created.strftime("%d.%m.%Y"))]
    return render_template(
        "object.html", obj=d, title=d.name, kind_label="Device", facts=facts, tab=request.args.get("tab", "details"),
        chips=[], lede=None, tags=tags_of(d), notes=d.notes, actions=edit_actions(d), changes=changes_of(d),
        sections=[_interface_section(d)],
    )


@bp.get("/vms")
def vms():
    clusters = [(c.name, c.name) for c in Cluster.query.order_by(Cluster.name)]
    nodes = sorted({v.host_node for v in VirtualMachine.query.all() if v.host_node})
    return render(ListSpec(
        title="Virtual machines", endpoint="inventory.vms", lede="Proxmox and THEISLAND guests, templates included.",
        rows=lambda: VirtualMachine.query.order_by(VirtualMachine.name).all(),
        search=lambda v: f"{v.name} {v.vmid or ''} {v.host_node} {v.description} {_ips(v)}",
        filters=[Filter("cluster", "Cluster", clusters, lambda v, x: bool(v.cluster) and v.cluster.name == x),
                 Filter("node", "Node", [(n, n) for n in nodes], lambda v, x: v.host_node == x),
                 Filter("kind", "Kind", [("qemu", "VM"), ("lxc", "LXC"), ("template", "template")], lambda v, x: v.kind == x),
                 Filter("source", "Source", SOURCE_OPTS, lambda v, x: v.source == x)],
        columns=[
            Column("name", "Name", lambda v: v.name, html=lambda v: link(v.name, url_for("inventory.vm", mid=v.id))),
            Column("vmid", "VMID", lambda v: v.vmid, num=True),
            Column("node", "Node", lambda v: v.host_node),
            Column("addresses", "Addresses", _ips),
            Column("kind", "Kind", lambda v: v.kind, optional=True),
            Column("cluster", "Cluster", lambda v: v.cluster.name if v.cluster else None, optional=True),
            Column("description", "Description", lambda v: v.description, optional=True),
            Column("source", "Source", lambda v: v.source, html=_source, optional=True),
        ],
    ))


@bp.get("/vms/<int:mid>")
def vm(mid):
    v = get_or_404(VirtualMachine, mid)
    facts = [("Name", v.name), ("VMID", v.vmid), ("Cluster", v.cluster.name if v.cluster else None),
             ("Node", v.host_node), ("Kind", v.kind), ("Description", v.description),
             ("Created", v.created.strftime("%d.%m.%Y"))]
    chips = [(m, "warn") for m in collect_proxmox.mismatches(v)]
    return render_template(
        "object.html", obj=v, title=v.name, kind_label="Virtual machine", facts=facts,
        tab=request.args.get("tab", "details"), chips=chips, lede=None, tags=tags_of(v), notes=v.notes,
        actions=edit_actions(v), changes=changes_of(v), sections=[_interface_section(v)],
    )
