"""REST API (design §6.6): NetBox-like paths, JSON only. Reads are open; writes need
`Authorization: Token <API_TOKEN>`. Doc objects can't be written: edit assets.md."""
import hmac
from functools import wraps

from flask import Blueprint, current_app, jsonify, request, url_for

from .. import addrstate, net, queries, serializers as S
from ..changelog import record, snapshot
from ..extensions import db
from ..models import (Aggregate, Device, Interface, IpAddress, IpRange, Observation, Prefix, VirtualMachine, Vlan,
                      utcnow)
from ..reserve import ReserveError, next_free, owner_named, reserve, reserve_next

bp = Blueprint("api", __name__, url_prefix="/api")


def _err(status, msg):
    r = jsonify({"error": msg})
    r.status_code = status
    return r


def token_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        want = current_app.config.get("API_TOKEN")
        if not want:
            return _err(503, "API writes not configured")
        got = request.headers.get("Authorization", "")
        if not got.startswith("Token ") or not hmac.compare_digest(got[6:].strip().encode(), want.encode()):
            return _err(401, "token required")
        return fn(*a, **kw)
    return wrapper


@bp.errorhandler(404)
def _404(_e):
    return _err(404, "not found")


@bp.errorhandler(405)
def _405(_e):
    return _err(405, "method not allowed")


def _page(items: list, ser):
    try:
        limit = min(max(int(request.args.get("limit", 50)), 1), 1000)
        offset = max(int(request.args.get("offset", 0)), 0)
    except ValueError:
        return _err(400, "limit and offset must be numbers")
    total = len(items)

    def link(off):
        args = {k: v for k, v in request.args.items() if k not in ("limit", "offset")}
        return url_for(request.endpoint, _external=True, limit=limit, offset=off, **(request.view_args or {}), **args)

    return jsonify({
        "count": total,
        "next": link(offset + limit) if offset + limit < total else None,
        "previous": link(max(offset - limit, 0)) if offset > 0 else None,
        "results": [ser(x) for x in items[offset:offset + limit]],
    })


def _q(text_of, items):
    q = (request.args.get("q") or "").strip().lower()
    return [x for x in items if q in text_of(x).lower()] if q else items


def _get(model, oid):
    obj = db.session.get(model, oid)
    if obj is None:
        from flask import abort
        abort(404)
    return obj


def _in_prefix(host: str) -> bool:
    p = request.args.get("prefix")
    if not p:
        return True
    try:
        return net.contains(p, host)
    except ValueError:
        return False


# ------------------------------------------------------------------ IPAM reads
@bp.get("/ipam/aggregates/")
def aggregates():
    return _page(_q(lambda a: f"{a.prefix} {a.description}", Aggregate.query.order_by(Aggregate.prefix).all()), S.aggregate)


@bp.get("/ipam/aggregates/<int:oid>/")
def aggregate(oid):
    return jsonify(S.aggregate(_get(Aggregate, oid)))


@bp.get("/ipam/vlans/")
def vlans():
    items = Vlan.query.order_by(Vlan.vid).all()
    if request.args.get("vid"):
        items = [v for v in items if str(v.vid) == request.args["vid"]]
    return _page(_q(lambda v: f"{v.vid} {v.name} {v.description}", items), S.vlan)


@bp.get("/ipam/vlans/<int:oid>/")
def vlan(oid):
    return jsonify(S.vlan(_get(Vlan, oid)))


@bp.get("/ipam/prefixes/")
def prefixes():
    items = sorted(Prefix.query.all(), key=lambda p: net.host_int(p.prefix.split("/")[0]))
    if request.args.get("vlan"):
        items = [p for p in items if p.vlan and str(p.vlan.vid) == request.args["vlan"]]
    if request.args.get("source"):
        items = [p for p in items if p.source == request.args["source"]]
    if request.args.get("contains"):
        try:
            items = [p for p in items if net.contains(p.prefix, request.args["contains"])]
        except ValueError:
            return _err(400, "contains must be an IPv4 address")
    return _page(_q(lambda p: f"{p.prefix} {p.description}", items), S.prefix)


@bp.get("/ipam/prefixes/<int:oid>/")
def prefix(oid):
    return jsonify(S.prefix(_get(Prefix, oid)))


@bp.get("/ipam/prefixes/<int:oid>/available-ips/")
def available_ips(oid):
    p = _get(Prefix, oid)
    try:
        limit = min(max(int(request.args.get("limit", 10)), 1), 256)
    except ValueError:
        return _err(400, "limit must be a number")
    return jsonify([{"address": net.with_length(h, p.prefix), "host": h, "vmid_hint": net.vmid_hint(h)}
                    for h in next_free(p.prefix, utcnow(), limit=limit)])


def _body() -> dict:
    body = request.get_json(silent=True)
    if body is None:
        return {}
    if not isinstance(body, dict):
        raise ReserveError("the body must be a JSON object")
    return body


def _text(body: dict, key: str, limit: int = 255) -> str:
    v = body.get(key, "")
    if v is None:
        return ""
    if not isinstance(v, str):
        raise ReserveError(f"{key} must be a string")
    if len(v) > limit:
        raise ReserveError(f"{key} is longer than {limit} characters")
    return v


ROLES = (None, "gateway", "vip")


def _date(body: dict, key: str):
    from datetime import date

    v = body.get(key)
    if v in (None, ""):
        return None
    if not isinstance(v, str):
        raise ReserveError(f"{key} must be a date like 2027-01-31")
    try:
        return date.fromisoformat(v)
    except ValueError:
        raise ReserveError(f"{key} must be a date like 2027-01-31")


def _owner_from(body):
    ref = body.get("owner") or body.get("assigned_object")
    if not ref:
        return None
    if (not isinstance(ref, dict) or ref.get("type") not in ("vm", "device")
            or not isinstance(ref.get("name"), str) or not ref["name"].strip()):
        raise ReserveError('owner must look like {"type": "vm" | "device", "name": "..."}')
    name = ref["name"].strip()
    if len(name) > 100:
        raise ReserveError("owner name is longer than 100 characters")
    model = VirtualMachine if ref["type"] == "vm" else Device
    o = owner_named(name)
    if o is not None and not isinstance(o, model):
        raise ReserveError(f"{o.name} is a {'VM' if isinstance(o, VirtualMachine) else 'device'}, not a {ref['type']}")
    if o is None:
        if not ref.get("create"):
            raise ReserveError(f"no {ref['type']} named {name!r} (send \"create\": true to add it)")
        o = model(name=name, source="app")
        if ref["type"] == "vm":
            node, vmid = ref.get("node") or "", ref.get("vmid")
            if not isinstance(node, str) or (vmid is not None and (not isinstance(vmid, int) or isinstance(vmid, bool))):
                raise ReserveError("owner node must be a string and vmid a number")
            o.host_node, o.vmid = node, vmid
        db.session.add(o)
        db.session.flush()
        record("api", o, "create", None, snapshot(o))
    return o


@bp.post("/ipam/prefixes/<int:oid>/available-ips/")
@token_required
def reserve_available(oid):
    p = _get(Prefix, oid)
    try:
        body = _body()
        a = reserve_next(p.prefix, description=_text(body, "description", 2000), dns_name=_text(body, "dns_name"),
                         owner=_owner_from(body), actor="api", hold_until=_date(body, "hold_until"))
    except ReserveError as exc:
        db.session.rollback()
        return _err(400, str(exc))
    return jsonify(S.ip_address(a, "reserved")), 201


@bp.get("/ipam/ip-ranges/")
def ranges():
    return _page(_q(lambda r: f"{r.start} {r.end} {r.role} {r.description}",
                    IpRange.query.order_by(IpRange.start_int).all()), S.ip_range)


@bp.get("/ipam/ip-ranges/<int:oid>/")
def ip_range(oid):
    return jsonify(S.ip_range(_get(IpRange, oid)))


@bp.get("/ipam/ip-addresses/")
def addresses():
    now = queries.request_now()
    infos = {i.host: i for i in addrstate.all_infos(now)}
    items = IpAddress.query.order_by(IpAddress.host_int).all()
    a = request.args
    if a.get("address"):
        items = [x for x in items if x.host == a["address"].split("/")[0]]
    if a.get("status"):
        items = [x for x in items if x.status == a["status"]]
    if a.get("source"):
        items = [x for x in items if x.source == a["source"]]
    if a.get("vlan"):
        items = [x for x in items if x.interface and x.interface.vlan and str(x.interface.vlan.vid) == a["vlan"]]
    if a.get("state"):
        items = [x for x in items if x.host in infos and infos[x.host].state == a["state"]]
    items = [x for x in items if _in_prefix(x.host)]
    items = _q(lambda x: f"{x.address} {x.owner_name} {x.dns_name} {x.description}", items)
    return _page(items, lambda x: S.ip_address(x, infos[x.host].state if x.host in infos else None))


@bp.get("/ipam/ip-addresses/<int:oid>/")
def address(oid):
    a = _get(IpAddress, oid)
    return jsonify(S.ip_address(a, addrstate.info(a.host, utcnow()).state))


@bp.post("/ipam/ip-addresses/")
@token_required
def create_address():
    try:
        body = _body()
        host = _text(body, "address", 18).split("/")[0]
        status = body.get("status", "reserved")
        if status not in ("active", "reserved", "deprecated", "dhcp"):
            return _err(400, "status must be active, reserved, deprecated or dhcp")
        role = body.get("role") or None
        if role not in ROLES:
            return _err(400, "role must be gateway, vip or empty")
        a = reserve(host, prefix=_text(body, "prefix", 18) or None, description=_text(body, "description", 2000),
                    dns_name=_text(body, "dns_name"), owner=_owner_from(body), actor="api",
                    role=role, status=status, hold_until=_date(body, "hold_until"))
    except ReserveError as exc:
        db.session.rollback()
        return _err(400, str(exc))
    return jsonify(S.ip_address(a)), 201


EDITABLE = {"status": ("active", "reserved", "deprecated", "dhcp"), "role": (None, "gateway", "vip"),
            "dns_name": None, "description": None, "hold_until": "date"}


@bp.patch("/ipam/ip-addresses/<int:oid>/")
@token_required
def patch_address(oid):
    a = _get(IpAddress, oid)
    try:
        body = _body()
    except ReserveError as exc:
        return _err(400, str(exc))
    if a.source == "docs":
        # only the app-only field may change on a doc row
        if set(body) - {"dns_name"}:
            return _err(409, "edit assets.md")
    before = snapshot(a)
    for k, v in body.items():
        if k not in EDITABLE:
            return _err(400, f"{k} can't be changed here")
        allowed = EDITABLE[k]
        if allowed == "date":
            try:
                v = _date(body, k)
            except ReserveError as exc:
                return _err(400, str(exc))
            a.hold_until = v
            continue
        if allowed is not None and v not in allowed:
            return _err(400, f"{k} must be one of {[x for x in allowed if x]}")
        limit = 255 if k == "dns_name" else 2000
        if allowed is None and v is not None and (not isinstance(v, str) or len(v) > limit):
            return _err(400, f"{k} must be a string of at most {limit} characters")
        setattr(a, k, v if v is not None or k == "role" else "")
    if a.status != "reserved":
        a.hold_until = None  # only a reservation is held
    record("api", a, "update", before, snapshot(a))
    db.session.commit()
    return jsonify(S.ip_address(a))


@bp.delete("/ipam/ip-addresses/<int:oid>/")
@token_required
def delete_address(oid):
    a = _get(IpAddress, oid)
    if a.source == "docs":
        return _err(409, "edit assets.md")
    record("api", a, "delete", snapshot(a), None)
    db.session.delete(a)
    db.session.commit()
    return "", 204


# ------------------------------------------------------------------ inventory reads
@bp.get("/dcim/devices/")
def devices():
    items = Device.query.order_by(Device.name).all()
    if request.args.get("role"):
        items = [d for d in items if d.role == request.args["role"]]
    return _page(_q(lambda d: f"{d.name} {d.role} {d.description}", items), S.device)


@bp.get("/dcim/devices/<int:oid>/")
def device(oid):
    return jsonify(S.device(_get(Device, oid)))


@bp.get("/dcim/interfaces/")
def interfaces():
    items = Interface.query.order_by(Interface.id).all()
    if request.args.get("mac_address"):
        m = net.normalise_mac(request.args["mac_address"])
        items = [i for i in items if i.mac == m]
    return _page(_q(lambda i: f"{i.name} {i.mac or ''} {i.owner.name if i.owner else ''}", items), S.interface)


@bp.get("/dcim/interfaces/<int:oid>/")
def interface(oid):
    return jsonify(S.interface(_get(Interface, oid)))


@bp.get("/virtualization/virtual-machines/")
def vms():
    items = VirtualMachine.query.order_by(VirtualMachine.name).all()
    a = request.args
    if a.get("node"):
        items = [v for v in items if v.host_node == a["node"]]
    if a.get("vmid"):
        items = [v for v in items if str(v.vmid) == a["vmid"]]
    return _page(_q(lambda v: f"{v.name} {v.vmid or ''} {v.description}", items), S.virtual_machine)


@bp.get("/virtualization/virtual-machines/<int:oid>/")
def vm(oid):
    return jsonify(S.virtual_machine(_get(VirtualMachine, oid)))


# ------------------------------------------------------------------ lookup
@bp.get("/lookup")
def lookup():
    q = (request.args.get("q") or "").strip()
    if not q:
        return _err(400, "q is required: an IP, a name or a MAC")
    now = utcnow()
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
            for model in (Device, VirtualMachine):
                for o in model.query.filter(db.func.lower(model.name) == low).all():
                    hosts += [a.host for i in o.interfaces for a in i.addresses]
            hosts += [a.host for a in IpAddress.query.filter(db.func.lower(IpAddress.dns_name) == low).all()]
    hosts = sorted(dict.fromkeys(hosts), key=net.host_int)
    return jsonify({"query": q, "matches": [S.addr_info(addrstate.info(h, now)) for h in hosts]})


# ------------------------------------------------------------------ schema
def _op(summary, params=(), body=None, auth=False):
    op = {"summary": summary, "parameters": [{"name": n, "in": "query", "schema": {"type": "string"}} for n in params],
          "responses": {"200": {"description": "OK"}}}
    if body:
        op["requestBody"] = {"content": {"application/json": {"schema": {"type": "object", "properties": {
            k: {"type": "string"} for k in body}}}}}
    if auth:
        op["security"] = [{"token": []}]
        op["responses"].update({"401": {"description": "token required"}, "409": {"description": "doc object"}})
    return op


@bp.get("/schema")
def schema():
    L = ("q", "limit", "offset")
    paths = {
        "/api/lookup": {"get": _op("Everything known about an IP, a name or a MAC", ["q"])},
        "/api/ipam/aggregates/": {"get": _op("List aggregates", L)},
        "/api/ipam/vlans/": {"get": _op("List VLANs", L + ("vid",))},
        "/api/ipam/prefixes/": {"get": _op("List prefixes", L + ("vlan", "source", "contains"))},
        "/api/ipam/prefixes/{id}/available-ips/": {
            "get": _op("Next free addresses (skips claims, ranges and anything seen in 24 h)", ["limit"]),
            "post": _op("Reserve the next free address", body=["description", "dns_name", "owner", "hold_until"], auth=True)},
        "/api/ipam/ip-ranges/": {"get": _op("List IP ranges", L)},
        "/api/ipam/ip-addresses/": {
            "get": _op("List claimed addresses", L + ("address", "prefix", "vlan", "status", "state", "source")),
            "post": _op("Reserve a specific address", body=["address", "prefix", "status", "role", "dns_name", "description", "owner", "hold_until"], auth=True)},
        "/api/ipam/ip-addresses/{id}/": {
            "get": _op("One address"),
            "patch": _op("Change status, role, DNS name or description (app rows; doc rows: dns_name only)",
                         body=list(EDITABLE), auth=True),
            "delete": _op("Delete an app reservation", auth=True)},
        "/api/dcim/devices/": {"get": _op("List devices", L + ("role",))},
        "/api/dcim/interfaces/": {"get": _op("List interfaces", L + ("mac_address",))},
        "/api/virtualization/virtual-machines/": {"get": _op("List VMs", L + ("node", "vmid"))},
    }
    for base in ("aggregates", "vlans", "prefixes", "ip-ranges"):
        paths.setdefault(f"/api/ipam/{base}/{{id}}/", {"get": _op("One object")})
    paths["/api/dcim/devices/{id}/"] = {"get": _op("One device")}
    paths["/api/dcim/interfaces/{id}/"] = {"get": _op("One interface")}
    paths["/api/virtualization/virtual-machines/{id}/"] = {"get": _op("One VM")}
    return jsonify({
        "openapi": "3.1.0",
        "info": {"title": "ipam (homelab)", "version": "1",
                 "description": "NetBox-like IPAM for the homelab. Reads are open; writes need 'Authorization: Token <token>'. "
                                "Owner objects look like {\"type\": \"vm\"|\"device\", \"name\": \"...\", \"create\": true}."},
        "components": {"securitySchemes": {"token": {"type": "apiKey", "in": "header", "name": "Authorization"}}},
        "paths": paths,
    })
