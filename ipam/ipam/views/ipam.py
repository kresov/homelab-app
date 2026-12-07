"""IPAM pages: aggregates, prefixes (with the address map), VLANs, ranges, IP addresses."""
from flask import Blueprint, abort, redirect, render_template, request, url_for
from markupsafe import Markup, escape

from .. import addrstate, net, queries
from ..listing import Column, Filter, ListSpec, chip, link, render
from ..models import Aggregate, IpAddress, IpRange, Prefix, Vlan
from .common import changes_of, edit_actions, get_or_404, maybe_url, obj_url, tags_of

bp = Blueprint("ipam", __name__)

STATUS_OPTS = [("active", "active"), ("reserved", "reserved"), ("deprecated", "deprecated"), ("dhcp", "dhcp")]
SOURCE_OPTS = [("docs", "from docs"), ("app", "app")]
STATE_OPTS = [("documented", "documented"), ("reserved", "reserved"), ("seen", "seen, unknown"),
              ("stale", "stale"), ("conflict", "conflict")]


def _bar(u) -> Markup:
    return Markup(f'<div class="bar-row mini"><span class="num">{u["used"]} / {u["total"]}</span>'
                  f'<i style="--w:{u["pct"]}%"></i></div>')


def _source(o) -> Markup:
    return chip("from docs", "books") if o.source == "docs" else chip("app")


def _used():
    return queries.in_use_hosts(queries.request_infos(queries.request_now()))


def _infos_by_host() -> dict:
    return {i.host: i for i in queries.request_infos(queries.request_now())}


# ---------------------------------------------------------------- aggregates
@bp.get("/aggregates")
def aggregates():
    used = _used()
    prefixes = [p.prefix for p in Prefix.query.all()]
    return render(ListSpec(
        title="Aggregates", endpoint="ipam.aggregates", lede="The top of the address tree.",
        rows=lambda: Aggregate.query.order_by(Aggregate.prefix).all(),
        search=lambda a: f"{a.prefix} {a.description}",
        columns=[
            Column("prefix", "Aggregate", lambda a: a.prefix),
            Column("prefixes", "Prefixes", lambda a: sum(1 for p in prefixes if net.network(p).subnet_of(net.network(a.prefix))), num=True),
            Column("used", "Addresses in use", lambda a: queries.prefix_usage(a.prefix, used)["used"], num=True),
            Column("description", "Description", lambda a: a.description),
            Column("source", "Source", lambda a: a.source, html=_source, optional=True),
        ],
    ))


# ---------------------------------------------------------------- prefixes
def _prefix_rows():
    return sorted(Prefix.query.all(), key=lambda p: (int(net.network(p.prefix).network_address), net.network(p.prefix).prefixlen))


@bp.get("/prefixes")
def prefixes():
    used = _used()
    usage = {p.prefix: queries.prefix_usage(p.prefix, used) for p in Prefix.query.all()}
    vlan_opts = [(str(v.vid), f"{v.vid} {v.name}") for v in Vlan.query.order_by(Vlan.vid)]
    return render(ListSpec(
        title="Prefixes", endpoint="ipam.prefixes", lede="Every subnet, with how full it is.",
        rows=_prefix_rows,
        search=lambda p: f"{p.prefix} {p.description} {p.vlan.name if p.vlan else ''}",
        filters=[Filter("vlan", "VLAN", vlan_opts, lambda p, v: bool(p.vlan) and str(p.vlan.vid) == v),
                 Filter("source", "Source", SOURCE_OPTS, lambda p, v: p.source == v)],
        columns=[
            Column("prefix", "Prefix", lambda p: p.prefix, html=lambda p: link(p.prefix, url_for("ipam.prefix", pid=p.id))),
            Column("vlan", "VLAN", lambda p: p.vlan.vid if p.vlan else None,
                   html=lambda p: link(f"{p.vlan.vid} {p.vlan.name}", url_for("ipam.vlan", vid=p.vlan.id)) if p.vlan else None),
            Column("status", "Status", lambda p: p.status),
            Column("utilisation", "Utilisation", lambda p: usage[p.prefix]["pct"], html=lambda p: _bar(usage[p.prefix])),
            Column("description", "Description", lambda p: p.description, optional=True),
            Column("sweep", "Sweep", lambda p: "on" if p.sweep_enabled else "off", optional=True),
            Column("source", "Source", lambda p: p.source, html=_source, optional=True),
        ],
    ))


def _cells(prefix: str, infos: dict) -> list[list[dict]]:
    """The map: one block of up to 256 cells per /24 inside the prefix."""
    n = net.network(prefix)
    blocks = []
    for sub in (n.subnets(new_prefix=24) if n.prefixlen < 24 else [n]):
        cells = []
        for ip in sub:
            h = str(ip)
            usable = n.prefixlen >= 31 or ip not in (n.network_address, n.broadcast_address)
            i = infos.get(h)
            state = i.state if i else "free"
            cells.append({"host": h, "last": h.rsplit(".", 1)[1], "state": state if usable else "na",
                          "title": f"{h} · {state}" + (f" · {i.owner_name}" if i and i.owner_name else ""),
                          "vip": bool(i and any(c.role == "vip" for c in i.claims)),
                          "unverifiable": bool(i and i.claims and not i.verifiable)})
        blocks.append({"name": str(sub), "cells": cells})
    return blocks


def _prefix_page(p: Prefix, vlan: Vlan | None = None):
    now = queries.request_now()
    tab = request.args.get("tab", "map")
    infos = addrstate.prefix_map(p.prefix, now)
    used = queries.in_use_hosts(infos.values())
    usage = queries.prefix_usage(p.prefix, used)
    n = net.network(p.prefix)
    lo, hi = int(n.network_address), int(n.broadcast_address)
    ranges = IpRange.query.filter(IpRange.end_int >= lo, IpRange.start_int <= hi).order_by(IpRange.start_int).all()
    children = [c for c in _prefix_rows() if c.prefix != p.prefix and net.network(c.prefix).subnet_of(n)]
    parents = [c for c in _prefix_rows() if c.prefix != p.prefix and n.subnet_of(net.network(c.prefix))]
    gateway = next((i.host for i in infos.values() for c in i.claims if c.role == "gateway"), None)
    rows = []
    if tab == "addresses":
        # NetBox-style: claimed and seen addresses, with "N available" rows between them
        prev = lo
        for h, i in infos.items():
            gap = net.host_int(h) - prev - 1 if rows else net.host_int(h) - lo - 1
            if gap > 0:
                rows.append({"available": gap, "from": str(net.IPv4Address(net.host_int(h) - gap))})
            rows.append({"info": i})
            prev = net.host_int(h)
        tail = hi - prev - 1 if infos else hi - lo - 1
        if tail > 0:
            rows.append({"available": tail, "from": str(net.IPv4Address(hi - tail))})
    return render_template(
        "prefix.html", p=p, vlan=vlan or p.vlan, tab=tab, usage=usage, gateway=gateway,
        blocks=_cells(p.prefix, infos) if tab == "map" else [], rows=rows, ranges=ranges,
        children=children, parents=parents, changes=changes_of(p) if tab == "changelog" else [],
        reserve_url=maybe_url("manage.reserve", prefix=p.id), actions=edit_actions(p), tags=tags_of(p),
    )


@bp.get("/prefixes/<int:pid>")
def prefix(pid):
    return _prefix_page(get_or_404(Prefix, pid))


# ---------------------------------------------------------------- VLANs
@bp.get("/vlans")
def vlans():
    used = _used()

    def usage(v):
        tops = [p for p in v.prefixes if not any(o.prefix != p.prefix and net.network(p.prefix).subnet_of(net.network(o.prefix)) for o in v.prefixes)]
        us = [queries.prefix_usage(p.prefix, used) for p in tops]
        u, t = sum(x["used"] for x in us), sum(x["total"] for x in us)
        return {"used": u, "total": t, "pct": round(100 * u / t, 1) if t else 0}

    cache = {}

    def u(v):
        if v.id not in cache:
            cache[v.id] = usage(v)
        return cache[v.id]

    return render(ListSpec(
        title="VLANs", endpoint="ipam.vlans", lede="The VLANs on gw-3600 and the switches.",
        rows=lambda: Vlan.query.order_by(Vlan.vid).all(),
        search=lambda v: f"{v.vid} {v.name} {v.description}",
        columns=[
            Column("vid", "VID", lambda v: v.vid, html=lambda v: link(str(v.vid), url_for("ipam.vlan", vid=v.id)), num=True),
            Column("name", "Name", lambda v: v.name),
            Column("prefixes", "Prefixes", lambda v: ", ".join(p.prefix for p in v.prefixes)),
            Column("utilisation", "Utilisation", lambda v: u(v)["pct"], html=lambda v: _bar(u(v))),
            Column("description", "Description", lambda v: v.description, optional=True),
            Column("source", "Source", lambda v: v.source, html=_source, optional=True),
        ],
    ))


@bp.get("/vlans/<int:vid>")
def vlan(vid):
    v = get_or_404(Vlan, vid)
    tops = sorted(v.prefixes, key=lambda p: net.network(p.prefix).prefixlen)
    if not tops:
        abort(404)
    return _prefix_page(tops[0], vlan=v)


# ---------------------------------------------------------------- ranges
@bp.get("/ip-ranges")
def ranges():
    return render(ListSpec(
        title="IP ranges", endpoint="ipam.ranges", lede="Blocks set aside: DHCP pools and reserved blocks. Next free skips them.",
        rows=lambda: IpRange.query.order_by(IpRange.start_int).all(),
        search=lambda r: f"{r.start} {r.end} {r.role} {r.description}",
        actions=[("Add range", u)] if (u := maybe_url("manage.create", otype="ip_range")) else [],
        columns=[
            Column("start", "Start", lambda r: r.start),
            Column("end", "End", lambda r: r.end),
            Column("size", "Size", lambda r: r.end_int - r.start_int + 1, num=True),
            Column("role", "Role", lambda r: r.role),
            Column("description", "Description", lambda r: r.description),
            Column("source", "Source", lambda r: r.source, html=_source, optional=True),
        ],
    ))


# ---------------------------------------------------------------- IP addresses
def _owner_html(a):
    o = a.owner
    if not o:
        return None
    u = obj_url(o)
    return link(o.name, u) if u else o.name


@bp.get("/ip-addresses")
def addresses():
    infos = _infos_by_host()
    vlan_opts = [(str(v.vid), f"{v.vid} {v.name}") for v in Vlan.query.order_by(Vlan.vid)]

    def vid_of(a):
        return a.interface.vlan.vid if a.interface and a.interface.vlan else None

    def state(a):
        return infos[a.host].state if a.host in infos else "free"

    actions = [("Reserve IP", u)] if (u := maybe_url("manage.reserve")) else []
    return render(ListSpec(
        title="IP addresses", endpoint="ipam.addresses", lede="Every claimed address: from assets.md and reserved here.",
        rows=lambda: IpAddress.query.order_by(IpAddress.host_int).all(), actions=actions,
        # the address, who has it (device / VM name, DNS name) and the MAC; not the free-text description, so "25"
        # finds .25 and anything named *25*, not every row that mentions a date
        search=lambda a: f"{a.address} {a.owner_name} {a.dns_name} {(a.interface.mac or '') if a.interface else ''}",
        filters=[Filter("vlan", "VLAN", vlan_opts, lambda a, v: str(vid_of(a)) == v),
                 Filter("state", "State", STATE_OPTS, lambda a, v: state(a) == v),
                 Filter("status", "Status", STATUS_OPTS, lambda a, v: a.status == v),
                 Filter("source", "Source", SOURCE_OPTS, lambda a, v: a.source == v)],
        row_class=lambda a: {"conflict": "is-overdue", "stale": "is-review"}.get(state(a), ""),
        columns=[
            Column("address", "Address", lambda a: a.address, html=lambda a: link(a.address, url_for("ipam.address", aid=a.id))),
            Column("state", "State", state, html=lambda a: chip(*{
                "conflict": ("conflict", "due"), "stale": ("stale", "warn"), "documented": ("documented", "books"),
                "reserved": ("reserved", ""), "seen": ("seen", "warn"), "free": ("—", "")}[state(a)])),
            Column("owner", "Assigned to", lambda a: a.owner_name, html=_owner_html),
            Column("status", "Status", lambda a: a.status, optional=True),
            Column("role", "Role", lambda a: a.role, optional=True),
            Column("dns", "DNS name", lambda a: a.dns_name, optional=True),
            Column("mac", "MAC", lambda a: infos[a.host].mac if a.host in infos else None, optional=True),
            Column("seen", "Last seen", lambda a: infos[a.host].last_seen.isoformat(" ", "minutes") if a.host in infos and infos[a.host].last_seen else None, optional=True),
            Column("description", "Description", lambda a: a.description, optional=True),
            Column("source", "Source", lambda a: a.source, html=_source, optional=True),
        ],
    ))


@bp.get("/ip-addresses/<int:aid>")
def address(aid):
    a = get_or_404(IpAddress, aid)
    i = addrstate.info(a.host, queries.request_now())
    tab = request.args.get("tab", "details")
    iface = a.interface
    facts = [
        ("Address", a.address), ("State", i.state), ("Status", a.status), ("Role", a.role),
        ("Assigned to", _owner_html(a)), ("Interface", iface.name if iface else None),
        ("VLAN", f"{iface.vlan.vid} {iface.vlan.name}" if iface and iface.vlan else None),
        ("DNS name", a.dns_name), ("Description", a.description), ("Created", a.created.strftime("%d.%m.%Y")),
        ("Hold until", a.hold_until.strftime("%d.%m.%Y") if a.hold_until else None),
    ]
    actions = edit_actions(a)
    act = maybe_url("manage.activate", aid=a.id)
    chips = [(r, "due") for r in i.reasons]
    return render_template(
        "object.html", obj=a, title=a.host, kind_label="IP address", facts=facts, tab=tab, chips=chips,
        lede=None, tags=tags_of(a), notes=None, actions=actions, changes=changes_of(a),
        activate_url=act if (a.status == "reserved" and a.source == "app"
                             and i.seen_since(queries.request_now() - addrstate.RECENT)) else None,
        sections=[_evidence_section(i)],
    )


def _evidence_section(i) -> dict:
    rows = []
    for o in sorted(i.observations, key=lambda o: o.source):
        d = o.detail or {}
        extra = ", ".join(f"{k}: {v}" for k, v in d.items() if v not in (None, "", [], {}))
        rows.append([o.source, o.mac, o.first_seen.strftime("%d.%m.%Y %H:%M"), o.last_seen.strftime("%d.%m.%Y %H:%M"), extra])
    return {"title": "Seen on the network", "head": ["Source", "MAC", "First seen", "Last seen", "Detail"],
            "rows": rows, "empty": "No discovery source has seen this address."}


@bp.get("/find")
def find():
    """Top-bar quick-find: an IP, a name, a DNS name or a MAC. One hit opens it; several are listed."""
    q = (request.args.get("q") or "").strip()
    hosts = queries.find_hosts(q, partial=True) if q else []
    if len(hosts) == 1:
        return redirect(url_for("ipam.addr", host=hosts[0]))
    now = queries.request_now()
    return render_template("find.html", q=q, infos=[addrstate.info(h, now) for h in hosts[:200]])


@bp.get("/addr/<host>")
def addr(host):
    try:
        h = str(net.parse_host(host))
    except ValueError:
        abort(404)
    now = queries.request_now()
    i = addrstate.info(h, now)
    p = net.containing_prefix(h, [x.prefix for x in Prefix.query.all()])
    prefix = Prefix.query.filter_by(prefix=p).first() if p else None
    ctx = {"i": i, "prefix": prefix, "obj_url": obj_url,
           "reserve_url": maybe_url("manage.reserve", host=h, **({"prefix": prefix.id} if prefix else {})),
           "triage_url": maybe_url("manage.triage", host=h)}
    if request.args.get("fragment"):
        return render_template("_addr_card.html", **ctx)
    return render_template("addr.html", **ctx)
