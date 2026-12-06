"""Docs sync (design §6.1): fetch assets.md from GitHub and reconcile it into `source="docs"` objects.

Reconcile = make the docs objects equal to the file: create what's new, update what changed,
delete what's gone. App objects are never touched, except by a **merge**: when the file gains
an object an app object already stands for (same identity key), the app object is adopted
(becomes `source="docs"`), so its app-only fields (tags, DNS name, notes) carry over."""
import base64
from dataclasses import dataclass

import requests
from flask import current_app

from . import jobs, net
from .changelog import record, snapshot
from .docsparse import ParsedDoc, parse
from .extensions import db
from .models import (APP, DOCS, Aggregate, Cluster, Device, DocImport, Interface, IpAddress, Prefix, Tag,
                     TagLink, VirtualMachine, Vlan, utcnow)

ACTOR = "import"
# More doc objects than this disappearing in one import is held for a human to confirm (design §6.1).
DELETE_LIMIT = 10
INTERNAL_AGGREGATE = "10.0.0.0/16"
CLUSTERS = {"proxmox": "Proxmox VE", "theisland": "THEISLAND (Hyper-V / Workstation)"}


def fetch_assets(cfg) -> tuple[str, str]:
    """(text, blob sha) of assets.md through the GitHub contents API. Raises on any failure."""
    url = f"https://api.github.com/repos/{cfg['GITHUB_REPO']}/contents/{cfg['GITHUB_PATH']}"
    r = requests.get(
        url, params={"ref": cfg["GITHUB_REF"]}, timeout=15,
        headers={"Authorization": f"Bearer {cfg['GITHUB_TOKEN']}", "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28"},
    )
    if r.status_code != 200:
        raise RuntimeError(f"GitHub returned {r.status_code}: {r.text[:200]}")
    body = r.json()
    return base64.b64decode(body["content"]).decode("utf-8"), body["sha"]


@dataclass
class _Stats:
    data: dict

    def bump(self, kind: str, action: str) -> None:
        self.data.setdefault(kind, {}).setdefault(action, 0)
        self.data[kind][action] += 1


def _apply(obj, fields: dict) -> bool:
    changed = False
    for k, v in fields.items():
        if getattr(obj, k) != v:
            setattr(obj, k, v)
            changed = True
    return changed


def _sync_set(model, kind: str, desired: dict, key_of, stats: _Stats, create_extra=None) -> tuple[dict, list]:
    """Reconcile one model. `desired` maps key -> doc fields. Returns key -> object (docs only).
    Also returns the docs objects that are gone from the file; the caller deletes them later, children first."""
    existing = {}
    for o in model.query.order_by(model.id).all():
        k = key_of(o)
        # Two rows can share a key (an app "Claude" next to the doc's "claude"): the doc row keeps it, so an app
        # row is only adopted when no doc row stands for that key.
        if k not in existing or (existing[k].source == APP and o.source == DOCS):
            existing[k] = o
    result = {}
    for key, fields in desired.items():
        obj = existing.get(key)
        if obj is None:
            obj = model(**fields, source=DOCS, **(create_extra(key) if create_extra else {}))
            db.session.add(obj)
            db.session.flush()
            record(ACTOR, obj, "create", None, snapshot(obj))
            stats.bump(kind, "created")
        elif obj.source == APP:
            before = snapshot(obj)
            _apply(obj, fields)
            obj.source = DOCS
            db.session.flush()
            record(ACTOR, obj, "merge", before, snapshot(obj))
            stats.bump(kind, "merged")
        else:
            before = snapshot(obj)
            if _apply(obj, fields):
                db.session.flush()
                record(ACTOR, obj, "update", before, snapshot(obj))
                stats.bump(kind, "updated")
        result[key] = obj
    gone = [o for k, o in existing.items() if o.source == DOCS and k not in desired]
    return result, gone


def detach_vlan(vlan_id: int) -> None:
    """Clear every reference to a VLAN that's about to go (app interfaces and prefixes may point at a doc VLAN)."""
    Interface.query.filter_by(vlan_id=vlan_id).update({"vlan_id": None}, synchronize_session="fetch")
    Prefix.query.filter_by(vlan_id=vlan_id).update({"vlan_id": None}, synchronize_session="fetch")


def _delete(objs, kind: str, stats: _Stats) -> None:
    for obj in objs:
        if isinstance(obj, Vlan):
            detach_vlan(obj.id)
        if isinstance(obj, Interface):
            for a in list(obj.addresses):
                a.assigned_interface_id = None
        if isinstance(obj, (Device, VirtualMachine)):
            for i in list(obj.interfaces):
                for a in list(i.addresses):
                    a.assigned_interface_id = None
        record(ACTOR, obj, "delete", snapshot(obj), None)
        db.session.delete(obj)
        stats.bump(kind, "deleted")
    db.session.flush()


def _owner_key(obj) -> tuple[str, str]:
    """('device'|'vm', lower name) for an Interface's owner."""
    return ("device", obj.device.name.lower()) if obj.device_id else ("vm", obj.vm.name.lower())


def skipped_warnings(parsed: ParsedDoc) -> list[str]:
    """Warnings that mean part of the file wasn't read: anything it held would otherwise look deleted."""
    return [w for w in parsed.warnings if "skipped" in w]


def reconcile(parsed: ParsedDoc, sha: str | None = None, allow_deletes: bool = False) -> dict:
    """Make the doc objects match the file. Deletions are held (nothing deleted, `held` in the stats) when
    the parser skipped part of the file, or when more than DELETE_LIMIT objects would go, unless allow_deletes."""
    stats = _Stats({})

    # --- aggregates, VLANs, prefixes -------------------------------------------------
    agg = {INTERNAL_AGGREGATE: {"description": "Homelab internal range, VLAN number = third octet"}}
    for p in parsed.extra_prefixes:
        top = str(net.network(f"{p.split('/')[0]}/16"))
        if not net.contains(INTERNAL_AGGREGATE, p.split("/")[0]):
            agg.setdefault(top, {"description": "WAN-side LANs (gw-1595 / gw-1575)"})
    aggs, gone_aggs = _sync_set(Aggregate, "aggregate", agg, lambda o: o.prefix, stats,
                                create_extra=lambda k: {"prefix": k})

    vl = {v.vid: {"name": v.name, "description": v.description} for v in parsed.vlans}
    vlans, gone_vlans = _sync_set(Vlan, "vlan", vl, lambda o: o.vid, stats, create_extra=lambda k: {"vid": k})

    pf = {}
    for v in parsed.vlans:
        pf[v.prefix] = {"vlan_id": vlans[v.vid].id, "description": f"VLAN {v.vid} — {v.name}"}
    for p in parsed.extra_prefixes:
        pf.setdefault(p, {"vlan_id": None, "description": "From assets.md (outside the VLAN tables)"})
    prefixes, gone_prefixes = _sync_set(Prefix, "prefix", pf, lambda o: o.prefix, stats,
                                        create_extra=lambda k: {"prefix": k})

    # --- clusters (no history: they're fixed) ----------------------------------------
    clusters = {c.name: c for c in Cluster.query.all()}
    for o in parsed.objects.values():
        if o.kind == "vm" and o.cluster not in clusters:
            clusters[o.cluster] = Cluster(name=o.cluster, type=CLUSTERS.get(o.cluster, ""))
            db.session.add(clusters[o.cluster])
    db.session.flush()

    # --- devices and VMs -------------------------------------------------------------
    dev_desired, vm_desired, names = {}, {}, {}
    for key, o in parsed.objects.items():
        names[key] = o.name
        if o.kind == "device":
            dev_desired[key] = {"description": o.description}
        else:
            vm_desired[key] = {
                "cluster_id": clusters[o.cluster].id, "host_node": o.host_node or "", "vmid": o.vmid,
                "kind": o.vm_kind or "qemu", "description": o.description,
            }
    devices, gone_devices = _sync_set(Device, "device", dev_desired, lambda o: o.name.lower(), stats,
                                      create_extra=lambda k: {"name": names[k]})
    vms, gone_vms = _sync_set(VirtualMachine, "virtual_machine", vm_desired, lambda o: o.name.lower(), stats,
                              create_extra=lambda k: {"name": names[k]})

    # --- interfaces ------------------------------------------------------------------
    vid_of_prefix = {v.prefix: v.vid for v in parsed.vlans}
    if_desired, if_owner = {}, {}
    for a in parsed.addresses:
        okey = a.owner.lower()
        kind = "device" if okey in devices else "vm"
        key = (kind, okey, a.interface)
        vid = vid_of_prefix.get(a.prefix)
        fields = {"vlan_id": vlans[vid].id if vid is not None else None}
        if a.mac:
            fields["mac"] = a.mac
        if_desired[key] = fields
        if_owner[key] = devices[okey] if kind == "device" else vms[okey]

    def _if_extra(key):
        owner = if_owner[key]
        return {"name": key[2], "device_id" if key[0] == "device" else "vm_id": owner.id}

    interfaces, gone_ifaces = _sync_set(
        Interface, "interface", if_desired, lambda o: (*_owner_key(o), o.name), stats, create_extra=_if_extra)

    # --- IP addresses ----------------------------------------------------------------
    ip_desired = {}
    for a in parsed.addresses:
        okey = a.owner.lower()
        kind = "device" if okey in devices else "vm"
        iface = interfaces[(kind, okey, a.interface)]
        ip_desired[(a.host, okey)] = {
            "address": net.with_length(a.host, a.prefix), "host_int": net.host_int(a.host), "status": a.status,
            "role": a.role, "description": a.description, "assigned_interface_id": iface.id,
            "hold_until": None,  # adopted app reservations stop expiring: the doc owns them now
        }
    ips, gone_ips = _sync_set(
        IpAddress, "ip_address", ip_desired, lambda o: (o.host, o.owner_name.lower()), stats,
        create_extra=lambda k: {"host": k[0]})

    # --- tags (doc-owned links only; app links are left alone) -------------------------
    want_links = set()
    for tag, members in parsed.tags.items():
        for n in members:
            k = n.lower()
            if k in devices:
                want_links.add((tag, "device", devices[k].id))
            elif k in vms:
                want_links.add((tag, "virtual_machine", vms[k].id))
    for a in parsed.addresses:
        for tag in a.tags:
            want_links.add((tag, "ip_address", ips[(a.host, a.owner.lower())].id))
    tags = {t.name: t for t in Tag.query.all()}
    for tag, _, _ in want_links:
        if tag not in tags:
            tags[tag] = Tag(name=tag)
            db.session.add(tags[tag])
    db.session.flush()
    have = {(l.tag.name, l.object_type, l.object_id): l for l in TagLink.query.all()}
    for key in want_links - set(have):
        db.session.add(TagLink(tag_id=tags[key[0]].id, object_type=key[1], object_id=key[2], source=DOCS))
        stats.bump("tag_link", "created")
    for key, link in have.items():
        if link.source == DOCS and key not in want_links:
            db.session.delete(link)
            stats.bump("tag_link", "deleted")

    # --- deletions, children first ---------------------------------------------------
    gone = [("ip_address", gone_ips), ("interface", gone_ifaces), ("virtual_machine", gone_vms),
            ("device", gone_devices), ("prefix", gone_prefixes), ("vlan", gone_vlans), ("aggregate", gone_aggs)]
    total = sum(len(objs) for _, objs in gone)
    skipped = skipped_warnings(parsed)
    if total and not allow_deletes and (skipped or total > DELETE_LIMIT):
        why = (f"the file had {len(skipped)} unreadable part(s)" if skipped
               else f"{total} objects would be deleted (more than {DELETE_LIMIT})")
        stats.data["held"] = {"count": total, "reason": why,
                              "objects": [f"{kind} {_label(o)}" for kind, objs in gone for o in objs][:50]}
    else:
        for kind, objs in gone:
            _delete(objs, kind, stats)
    db.session.commit()
    return stats.data


def _label(obj) -> str:
    for attr in ("name", "address", "prefix", "vid"):
        v = getattr(obj, attr, None)
        if v is not None:
            return str(v)
    return f"#{obj.id}"


def sync(force: bool = False, text: str | None = None, allow_deletes: bool = False):
    """The `docs-sync` job. `text` (a local file's content) skips GitHub: first run and tests."""
    cfg = current_app.config
    with jobs.job_run("docs-sync") as run:
        if text is None and not cfg.get("GITHUB_TOKEN"):
            run.stats = {"skipped": "not configured"}
            return run
        imp = DocImport(run_at=utcnow())
        try:
            if text is None:
                text, sha = fetch_assets(cfg)
            else:
                sha = "local"
            imp.git_sha = sha
            last = DocImport.query.filter_by(ok=True).order_by(DocImport.id.desc()).first()
            if not force and not allow_deletes and sha != "local" and last is not None and last.git_sha == sha:
                imp.ok, imp.stats, imp.warnings = True, {"unchanged": True}, last.warnings
                run.stats = imp.stats
            else:
                parsed = parse(text)
                imp.stats = reconcile(parsed, sha, allow_deletes=allow_deletes)
                imp.warnings = parsed.warnings
                imp.ok = True
                summary = {"sha": sha[:12], "warnings": len(parsed.warnings), **{
                    k: sum(v.values()) for k, v in imp.stats.items() if k != "held"}}
                if "held" in imp.stats:
                    summary["held"] = imp.stats["held"]["count"]
                run.stats = summary  # assigned whole: a JSON column doesn't see in-place changes
        except Exception as exc:
            db.session.rollback()
            imp = DocImport(run_at=imp.run_at, git_sha=imp.git_sha, ok=False, message=f"{type(exc).__name__}: {exc}"[:2000])
            db.session.add(imp)
            db.session.commit()
            raise
        db.session.add(imp)
        db.session.commit()
    return run
