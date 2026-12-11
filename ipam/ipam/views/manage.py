"""Pages that change things: reserve, triage, edit app objects, plus queue, sources, imports, activity."""
from datetime import date, timedelta

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from urllib.parse import urlsplit

from markupsafe import Markup

from .. import addrstate, jobs, net, pasterow, queries
from ..changelog import record, snapshot
from ..extensions import db
from ..listing import Column, Filter, ListSpec, chip, render
from ..models import (Aggregate, ChangeLog, Cluster, Device, DocImport, Interface, IpAddress, IpRange, JobRun,
                      OBJECT_TYPES, Prefix, Tag, TagLink, Triage, VirtualMachine, Vlan, object_type)
from ..reserve import ReserveError, next_free, owner_named, reserve as do_reserve
from .common import get_or_404, obj_url

bp = Blueprint("manage", __name__)

JOB_KINDS = {"docs-sync", "arp", "proxmox", "sweep-servers", "sweep-all", "digest"}
SOURCES = [
    ("docs-sync", "assets.md from GitHub", "ipam_github_token",
     "A fine-grained GitHub token: repository kresov/homelab-skills only, Contents read-only."),
    ("arp", "gw-3600 ARP table", "ipam_gaia_password",
     "A read-only Gaia user on gw-3600 with the arp (REST API) feature, and a rule docker-internal (10.0.100.41-43) → 10.0.100.1 HTTPS."),
    ("proxmox", "Proxmox API", "ipam_proxmox_token",
     "API token for ipam@pve with a read-only role (VM.Audit, Sys.Audit, plus the guest-agent audit privilege)."),
    ("sweep-servers", "Sweep, VLAN 100 (hourly)", None, None),
    ("sweep-all", "Sweep, all VLANs (03:00)", None, None),
]

# ------------------------------------------------------------------ generic edit forms
# (field, label, kind, app_field). app_field = editable on docs objects too.
FIELDS = {
    "aggregate": [("prefix", "Prefix", "cidr", False), ("description", "Description", "textarea", False)],
    "vlan": [("vid", "VLAN ID", "int", False), ("name", "Name", "text", False), ("description", "Description", "textarea", False)],
    "prefix": [("prefix", "Prefix", "cidr", False), ("vlan_id", "VLAN", "vlan", False),
               ("status", "Status", ("active", "reserved", "deprecated"), False), ("description", "Description", "textarea", False)],
    "ip_range": [("start", "Start", "ip", False), ("end", "End", "ip", False), ("role", "Role", "text", False),
                 ("description", "Description", "textarea", False)],
    "ip_address": [("status", "Status", ("active", "reserved", "deprecated", "dhcp"), False),
                   ("role", "Role", ("", "gateway", "vip"), False), ("dns_name", "DNS name", "text", True),
                   ("hold_until", "Hold until", "date", False),
                   ("description", "Description", "textarea", False)],
    "device": [("name", "Name", "text", False), ("role", "Role", "text", True), ("device_type", "Type", "text", True),
               ("serial", "Serial", "text", True), ("description", "Description", "textarea", False),
               ("notes", "Notes", "textarea", True)],
    "virtual_machine": [("name", "Name", "text", False), ("vmid", "VMID", "int", False), ("host_node", "Node", "text", False),
                        ("kind", "Kind", ("qemu", "lxc", "template"), False), ("cluster_id", "Cluster", "cluster", False),
                        ("description", "Description", "textarea", False), ("notes", "Notes", "textarea", True)],
    "interface": [("name", "Name", "text", False), ("mac", "MAC", "mac", True), ("vlan_id", "VLAN", "vlan", False)],
    "tag": [("name", "Name", "text", False), ("colour", "Colour", "text", False)],
}
CREATABLE = {"aggregate", "vlan", "prefix", "ip_range", "device", "virtual_machine", "tag"}
TAGGABLE = {"aggregate", "vlan", "prefix", "ip_range", "ip_address", "device", "virtual_machine"}
LIST_ENDPOINT = {"aggregate": "ipam.aggregates", "vlan": "ipam.vlans", "prefix": "ipam.prefixes",
                 "ip_range": "ipam.ranges", "ip_address": "ipam.addresses", "device": "inventory.devices",
                 "virtual_machine": "inventory.vms", "interface": "inventory.devices", "tag": "manage.activity"}


class FormError(ValueError):
    pass


def clash_label(obj, col) -> str:
    return str(getattr(obj, col))


def _choices(kind):
    if kind == "vlan":
        return [("", "—")] + [(str(v.id), f"{v.vid} {v.name}") for v in Vlan.query.order_by(Vlan.vid)]
    if kind == "cluster":
        return [("", "—")] + [(str(c.id), c.name) for c in Cluster.query.order_by(Cluster.name)]
    if isinstance(kind, tuple):
        return [(k, k or "—") for k in kind]
    return None


def _parse(kind, raw: str, label: str):
    raw = (raw or "").strip()
    if kind in ("text", "textarea"):
        return raw
    if kind == "int":
        if not raw:
            return None
        if not raw.isdigit():
            raise FormError(f"{label} must be a number")
        return int(raw)
    if kind == "cidr":
        try:
            return str(net.network(raw))
        except ValueError:
            raise FormError(f"{label}: {raw!r} is not a valid prefix like 10.0.60.0/24")
    if kind == "ip":
        try:
            return str(net.parse_host(raw))
        except ValueError:
            raise FormError(f"{label}: {raw!r} is not a valid IPv4 address")
    if kind == "mac":
        if not raw:
            return None
        m = net.normalise_mac(raw)
        if not m:
            raise FormError(f"{label}: {raw!r} is not a MAC address")
        return m
    if kind in ("vlan", "cluster"):
        return int(raw) if raw.isdigit() else None
    if kind == "date":
        if not raw:
            return None
        try:
            return date.fromisoformat(raw)
        except ValueError:
            raise FormError(f"{label}: {raw!r} is not a date (YYYY-MM-DD)")
    if isinstance(kind, tuple):
        if raw not in kind:
            raise FormError(f"{label}: pick one of the options")
        return raw or None
    return raw


def _app_tags(obj) -> str:
    links = TagLink.query.filter_by(object_type=object_type(obj), object_id=obj.id, source="app").all()
    return ", ".join(sorted(l.tag.name for l in links))


def _set_tags(obj, text: str) -> None:
    want = {t.strip() for t in (text or "").split(",") if t.strip()}
    t = object_type(obj)
    have = {l.tag.name: l for l in TagLink.query.filter_by(object_type=t, object_id=obj.id, source="app").all()}
    for name in want - set(have):
        tag = Tag.query.filter_by(name=name).first() or Tag(name=name)
        db.session.add(tag)
        db.session.flush()
        if not TagLink.query.filter_by(tag_id=tag.id, object_type=t, object_id=obj.id).first():
            db.session.add(TagLink(tag_id=tag.id, object_type=t, object_id=obj.id, source="app"))
    for name, link in have.items():
        if name not in want:
            db.session.delete(link)


def _apply_form(obj, otype: str, form, creating: bool) -> None:
    locked = obj is not None and getattr(obj, "source", "app") == "docs"
    for field, label, kind, app_field in FIELDS[otype]:
        if locked and not app_field:
            continue  # doc-owned: edit assets.md instead
        if field not in form and kind != "int":
            continue
        setattr(obj, field, _parse(kind, form.get(field), label))
    # cross-field checks and derived columns
    if otype == "ip_address" and obj.status != "reserved":
        obj.hold_until = None  # only a reservation is held
    if otype == "ip_range":
        if net.host_int(obj.start) > net.host_int(obj.end):
            raise FormError("Start must not be after End")
        obj.start_int, obj.end_int = net.host_int(obj.start), net.host_int(obj.end)
    if otype == "vlan" and (obj.vid is None or not 1 <= obj.vid <= 4094):
        raise FormError("VLAN ID must be 1–4094")
    if otype in ("device", "virtual_machine", "tag", "interface") and not obj.name:
        raise FormError("Name is required")
    unique = {"vlan": ("vid", Vlan), "prefix": ("prefix", Prefix), "aggregate": ("prefix", Aggregate),
              "device": ("name", Device), "virtual_machine": ("name", VirtualMachine), "tag": ("name", Tag)}
    if otype in unique:
        col, model = unique[otype]
        value = getattr(obj, col)
        if col == "name":  # names match ignoring case, like the import does
            clash = model.query.filter(db.func.lower(model.name) == (value or "").lower()).first()
        else:
            clash = model.query.filter(getattr(model, col) == value).first()
        if clash is not None and clash is not obj:
            raise FormError(f"{clash_label(clash, col)} already exists")
    if otype in ("device", "virtual_machine"):
        other = owner_named(obj.name, exclude=obj)
        if other is not None:
            raise FormError(f"{other.name} already exists as a {'VM' if isinstance(other, VirtualMachine) else 'device'}")


def _form_ctx(otype, obj, values=None):
    locked = obj is not None and obj.source == "docs"
    fields = []
    for field, label, kind, app_field in FIELDS[otype]:
        v = values.get(field) if values is not None else (getattr(obj, field) if obj is not None else "")
        fields.append({"name": field, "label": label, "kind": kind if isinstance(kind, str) else "select",
                       "choices": _choices(kind), "value": "" if v is None else str(v),
                       "locked": locked and not app_field})
    tags = values.get("tags", "") if values is not None else (_app_tags(obj) if obj is not None else "")
    return {"otype": otype, "obj": obj, "fields": fields, "locked": locked, "tags": tags,
            "taggable": otype in TAGGABLE, "label": otype.replace("_", " ")}


def _back(otype, obj):
    return (obj_url(obj) if obj is not None and obj_url(obj) else None) or url_for(LIST_ENDPOINT[otype])


@bp.route("/new/<otype>", methods=["GET", "POST"])
def create(otype):
    if otype not in CREATABLE:
        abort(404)
    model = OBJECT_TYPES[otype]
    if request.method == "POST":
        obj = model(source="app") if hasattr(model, "source") else model()
        try:
            _apply_form(obj, otype, request.form, creating=True)
            db.session.add(obj)
            db.session.flush()
            if otype in TAGGABLE:
                _set_tags(obj, request.form.get("tags"))
            record("ui", obj, "create", None, snapshot(obj))
            db.session.commit()
        except FormError as exc:
            db.session.rollback()
            return render_template("edit.html", error=str(exc), **_form_ctx(otype, None, request.form)), 400
        flash(f"Created {otype.replace('_', ' ')}.", "ok")
        return redirect(_back(otype, obj))
    return render_template("edit.html", error=None, **_form_ctx(otype, None))


@bp.route("/edit/<otype>/<int:oid>", methods=["GET", "POST"])
def edit(otype, oid):
    if otype not in FIELDS:
        abort(404)
    obj = get_or_404(OBJECT_TYPES[otype], oid)
    if request.method == "POST":
        before = snapshot(obj)
        try:
            _apply_form(obj, otype, request.form, creating=False)
            if otype in TAGGABLE:
                _set_tags(obj, request.form.get("tags"))
            db.session.flush()
            after = snapshot(obj)
            if after != before:
                record("ui", obj, "update", before, after)
            db.session.commit()
        except FormError as exc:
            db.session.rollback()
            obj = get_or_404(OBJECT_TYPES[otype], oid)
            return render_template("edit.html", error=str(exc), **_form_ctx(otype, obj, request.form)), 400
        flash("Saved.", "ok")
        return redirect(_back(otype, obj))
    return render_template("edit.html", error=None, **_form_ctx(otype, obj))


@bp.route("/delete/<otype>/<int:oid>", methods=["GET", "POST"])
def delete(otype, oid):
    if otype not in FIELDS:
        abort(404)
    obj = get_or_404(OBJECT_TYPES[otype], oid)
    if getattr(obj, "source", "app") == "docs":
        flash("That comes from assets.md: remove it there and the next sync deletes it here.", "error")
        return redirect(_back(otype, obj))
    if request.method == "POST":
        back = url_for(LIST_ENDPOINT[otype])
        if isinstance(obj, (Device, VirtualMachine)):
            for i in obj.interfaces:
                for a in i.addresses:
                    a.assigned_interface_id = None
        if isinstance(obj, Interface):
            for a in obj.addresses:
                a.assigned_interface_id = None
        if isinstance(obj, Tag):
            TagLink.query.filter_by(tag_id=obj.id).delete()
        if isinstance(obj, Vlan):
            from ..docsync import detach_vlan

            detach_vlan(obj.id)
        TagLink.query.filter_by(object_type=otype, object_id=obj.id).delete()
        record("ui", obj, "delete", snapshot(obj), None)
        db.session.delete(obj)
        db.session.commit()
        flash("Deleted.", "ok")
        return redirect(back)
    return render_template("confirm.html", obj=obj, otype=otype, back=_back(otype, obj))


# ------------------------------------------------------------------ reserve
def _owner_options():
    return ([("device", d.id, d.name) for d in Device.query.order_by(Device.name)]
            + [("vm", v.id, v.name) for v in VirtualMachine.query.order_by(VirtualMachine.name)])


def _vmid_hint(host: str | None):
    if not host:
        return None
    try:
        hint = net.vmid_hint(host)
    except ValueError:
        return None
    taken = VirtualMachine.query.filter_by(vmid=hint).first()
    return {"vmid": hint, "taken_by": taken.name if taken else None}


@bp.route("/reserve", methods=["GET", "POST"])
def reserve():
    prefixes = sorted(Prefix.query.all(), key=lambda p: net.host_int(p.prefix.split("/")[0]))
    now = queries.request_now()
    if request.method == "POST":
        f = request.form
        pid = f.get("prefix", type=int)
        p = db.session.get(Prefix, pid) if pid else None
        owner, error = None, None
        try:
            kind = f.get("owner_kind", "none")
            if kind == "existing":
                ref = f.get("owner", "")
                k, _, oid = ref.partition(":")
                model = Device if k == "device" else VirtualMachine
                owner = db.session.get(model, int(oid)) if oid.isdigit() else None
                if owner is None:
                    raise ReserveError("pick the device or VM it belongs to")
            elif kind == "new-vm":
                name = (f.get("new_name") or "").strip()
                if not name:
                    raise ReserveError("give the new VM a name")
                clash = owner_named(name)
                if clash is not None:
                    raise ReserveError(f"{clash.name} already exists: pick it under 'existing'")
                hint = _vmid_hint(f.get("address"))
                owner = VirtualMachine(name=name, source="app", kind="qemu", host_node=(f.get("new_node") or "").strip(),
                                       vmid=hint["vmid"] if hint and f.get("use_vmid") and not hint["taken_by"] else None,
                                       cluster=Cluster.query.filter_by(name="proxmox").first())
                db.session.add(owner)
                db.session.flush()
                record("ui", owner, "create", None, snapshot(owner))
            hold = None
            if f.get("hold_until"):
                try:
                    hold = date.fromisoformat(f["hold_until"])
                except ValueError:
                    raise ReserveError(f"hold until {f['hold_until']!r} is not a date")
            a = do_reserve(f.get("address", ""), prefix=p.prefix if p else None, description=f.get("description", ""),
                           dns_name=f.get("dns_name", ""), owner=owner, actor="ui", commit=False, hold_until=hold)
            mac = net.normalise_mac(f.get("mac"))
            if mac and a.interface is not None and not a.interface.mac:
                a.interface.mac = mac
            db.session.commit()
        except ReserveError as exc:
            db.session.rollback()
            error = str(exc)
        if error:
            return render_template("reserve.html", error=error, prefixes=prefixes, form=f, owners=_owner_options(),
                                   hint=_vmid_hint(f.get("address")), selected=p), 400
        flash(f"Reserved {a.host}.", "ok")
        return redirect(url_for("ipam.address", aid=a.id))

    pid = request.args.get("prefix", type=int)
    host = request.args.get("host")
    src = request.args.get("from")
    p = db.session.get(Prefix, pid) if pid else None
    if p is None and (host or src):
        found = net.containing_prefix(host or src, [x.prefix for x in prefixes]) if _valid(host or src) else None
        p = next((x for x in prefixes if x.prefix == found), None)
    form = {"address": host or src or "", "description": "", "dns_name": "", "mac": ""}
    if src and _valid(src):
        i = addrstate.info(src, now)
        form["dns_name"] = i.ptr or ""
        form["mac"] = i.mac or ""
        form["description"] = f"Found by discovery ({i.vendor})" if i.vendor else "Found by discovery"
    if not form["address"] and p is not None:
        free = next_free(p.prefix, now)
        form["address"] = free[0] if free else ""
    return render_template("reserve.html", error=None, prefixes=prefixes, form=form, owners=_owner_options(),
                           hint=_vmid_hint(form["address"]), selected=p)


def _next(default: str) -> str:
    """The form's `next`, if it's a path inside this app; otherwise `default`."""
    target = request.form.get("next") or ""
    parts = urlsplit(target)
    if target.startswith("/") and not target.startswith("//") and not parts.scheme and not parts.netloc and "\\" not in target:
        return target
    return default


def _valid(host) -> bool:
    try:
        net.parse_host(host)
        return True
    except (ValueError, TypeError):
        return False


@bp.post("/ip-addresses/<int:aid>/activate")
def activate(aid):
    a = get_or_404(IpAddress, aid)
    now = queries.request_now()
    if not addrstate.info(a.host, now).seen_since(now - addrstate.RECENT):
        flash(f"{a.host} hasn't been seen on the network in the last 24 hours.", "error")
    elif a.source == "app" and a.status == "reserved":
        before = snapshot(a)
        a.status, a.hold_until = "active", None
        record("ui", a, "update", before, snapshot(a))
        db.session.commit()
        flash(f"{a.host} is active.", "ok")
    return redirect(url_for("ipam.address", aid=a.id))


@bp.post("/ip-addresses/<int:aid>/extend")
def extend(aid):
    """Push an app reservation's hold out by 30 days (from today if it already ran out)."""
    a = get_or_404(IpAddress, aid)
    if a.source == "app" and a.status == "reserved":
        before = snapshot(a)
        today = queries.request_now().date()
        a.hold_until = max(today, a.hold_until or today) + timedelta(days=30)
        record("ui", a, "update", before, snapshot(a))
        db.session.commit()
        flash(f"{a.host} is held until {a.hold_until.strftime('%d.%m.%Y')}.", "ok")
    return redirect(_next(url_for("ipam.address", aid=a.id)))


# ------------------------------------------------------------------ queue and triage
@bp.get("/queue")
def queue():
    now = queries.request_now()
    q = addrstate.queue(now, queries.request_infos(now))
    tab = request.args.get("tab") or next((k for k in ("conflict", "seen", "stale") if q[k]), "conflict")
    return render_template("queue.html", q=q, tab=tab, items=q.get(tab, []))


@bp.post("/queue/<host>/triage")
def triage(host):
    if not _valid(host):
        abort(404)
    state = request.form.get("state")
    if state not in ("ignored", "dhcp-expected", "shared"):
        abort(400)
    until = None
    if request.form.get("until"):
        try:
            until = date.fromisoformat(request.form["until"])
        except ValueError:
            until = None
    t = Triage.query.filter_by(address=host).first() or Triage(address=host)
    t.state, t.note, t.until = state, (request.form.get("note") or "").strip(), until
    db.session.add(t)
    db.session.commit()
    info = addrstate.info(host, queries.request_now())
    if info.state == "conflict":
        # say so, or the button looks like it did nothing: the row stays in the conflict tab
        flash(f"{host}: marked {state.replace('-', ' ')}, but it is still a conflict: {'; '.join(info.reasons)}.", "warn")
    else:
        flash(f"{host}: {state.replace('-', ' ')}.", "ok")
    return redirect(_next(url_for("manage.queue")))


@bp.post("/queue/<host>/clear")
def clear_triage(host):
    Triage.query.filter_by(address=host).delete()
    db.session.commit()
    return redirect(_next(url_for("manage.queue", tab="ignored")))


# ------------------------------------------------------------------ docs bridge
@bp.get("/not-in-docs")
def not_in_docs():
    groups = {}
    for a in IpAddress.query.filter_by(source="app").order_by(IpAddress.host_int).all():
        vid = pasterow.vlan_of(a)
        groups.setdefault(vid, []).append({"obj": a, "row": pasterow.row(a), "missing": pasterow.missing(a)})
    owners_with_ip = {a.owner.id for a in IpAddress.query.all() if a.owner is not None and isinstance(a.owner, Device)}
    vms_with_ip = {a.owner.id for a in IpAddress.query.all() if a.owner is not None and isinstance(a.owner, VirtualMachine)}
    loose = ([o for o in Device.query.filter_by(source="app") if o.id not in owners_with_ip]
             + [o for o in VirtualMachine.query.filter_by(source="app") if o.id not in vms_with_ip])
    vlans = {v.vid: v for v in Vlan.query.all()}
    return render_template("notindocs.html", groups=sorted(groups.items(), key=lambda kv: (kv[0] is None, kv[0] or 0)),
                           vlans=vlans, loose=[{"obj": o, "row": pasterow.object_row(o)} for o in loose], obj_url=obj_url)


# ------------------------------------------------------------------ sources, jobs, imports
@bp.get("/sources")
def sources():
    from flask import current_app

    cfg = current_app.config
    configured = {"docs-sync": bool(cfg.get("GITHUB_TOKEN")), "arp": bool(cfg.get("GAIA_PASSWORD")),
                  "proxmox": bool(cfg.get("PROXMOX_TOKEN")), "sweep-servers": True, "sweep-all": True}
    rows = []
    for kind, label, secret, how in SOURCES:
        runs = JobRun.query.filter_by(kind=kind).order_by(JobRun.id.desc()).limit(10).all()
        rows.append({"kind": kind, "label": label, "secret": secret, "how": how, "runs": runs,
                     "configured": configured[kind]})
    imp = DocImport.query.order_by(DocImport.id.desc()).first()
    held = imp.stats.get("held") if imp and imp.ok and imp.stats else None
    prefixes = sorted(Prefix.query.all(), key=lambda p: net.host_int(p.prefix.split("/")[0]))
    return render_template("sources.html", rows=rows, imp=imp, held=held, prefixes=prefixes, unrouted=addrstate.UNROUTED_VIDS)


@bp.post("/prefixes/<int:pid>/sweep")
def toggle_sweep(pid):
    p = get_or_404(Prefix, pid)
    before = snapshot(p)
    p.sweep_enabled = not p.sweep_enabled
    record("ui", p, "update", before, snapshot(p))
    db.session.commit()
    return redirect(url_for("manage.sources") + "#prefixes")


@bp.post("/jobs/<kind>")
def run_job(kind):
    if kind not in JOB_KINDS:
        abort(404)
    args = None
    if kind == "docs-sync":
        args = {k: True for k in ("force", "allow_deletes") if request.form.get(k)} or None
    jobs.request_job(kind, args)
    flash(f"Queued {kind}: the worker picks it up within a minute.", "ok")
    return redirect(request.referrer or url_for("manage.sources"))


@bp.get("/imports")
def imports():
    rows = DocImport.query.order_by(DocImport.id.desc()).limit(100).all()
    return render_template("imports.html", rows=rows)


@bp.get("/activity")
def activity():
    types = sorted({t for (t,) in db.session.query(ChangeLog.object_type).distinct()})
    return render(ListSpec(
        title="Activity", endpoint="manage.activity",
        lede="Every change, from the import, the UI and the API. Client IPs aren't real yet: Traefik replaces them (Homelab TODO 10007).",
        rows=lambda: ChangeLog.query.order_by(ChangeLog.id.desc()).limit(5000).all(),
        search=lambda c: f"{c.object_repr} {c.object_type} {c.action}",
        filters=[Filter("actor", "Actor", [("import", "import"), ("ui", "ui"), ("api", "api")], lambda c, v: c.actor == v),
                 Filter("type", "Object", [(t, t.replace("_", " ")) for t in types], lambda c, v: c.object_type == v),
                 Filter("action", "Action", [(a, a) for a in ("create", "update", "delete", "merge")], lambda c, v: c.action == v)],
        columns=[
            Column("time", "Time", lambda c: c.time.isoformat(" ", "seconds"), html=lambda c: c.time.strftime("%d.%m.%Y %H:%M")),
            Column("actor", "Actor", lambda c: c.actor),
            Column("action", "Action", lambda c: c.action,
                   html=lambda c: chip(c.action, {"delete": "due", "merge": "books"}.get(c.action, ""))),
            Column("object", "Object", lambda c: f"{c.object_type} {c.object_repr}"),
            Column("client", "Client IP", lambda c: c.client_ip, optional=True,
                   html=lambda c: Markup('<span class="muted" title="not the real client yet (Homelab TODO 10007)">{}</span>').format(c.client_ip or "—")),
        ],
    ))
