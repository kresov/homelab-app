"""Management pages: Installations, Discovery, Import, Activity, Settings."""
import ipaddress
import re
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, url_for

from .. import audit, jobs, queries, rules, scanner
from ..certparse import CertParseError, parse_certs
from ..extensions import db
from ..inventory import upsert_certificate
from ..models import AuditEvent, Certificate, Endpoint, JobRun, Observation, Target, TrustRoot, utcnow

bp = Blueprint("manage", __name__)

INSTALL_VIEWS = {"untrusted": "Untrusted", "errors": "Errors", "new": "New", "ignored": "Ignored", "all": "All"}
MAX_IMPORT_CERTS = 100
MAX_CIDR_HOSTS_PREFIX = 22
_HOST = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")


def _clean(name: str, limit: int = 255) -> str:
    return (request.form.get(name) or "").replace("\x00", "").strip()[:limit]


# ---------------------------------------------------------------- installations

def _endpoint_rows(now):
    """Every endpoint with its newest observation and that observation's certificate."""
    endpoints = db.session.scalars(db.select(Endpoint).order_by(Endpoint.host, Endpoint.ip, Endpoint.port)).all()
    newest = {}
    for o, c in db.session.execute(
        db.select(Observation, Certificate).join(Certificate, Observation.certificate_id == Certificate.id)
    ):
        cur = newest.get(o.endpoint_id)
        if cur is None or (o.last_seen, o.id) > (cur[0].last_seen, cur[0].id):
            newest[o.endpoint_id] = (o, c)
    return [(e, *newest.get(e.id, (None, None))) for e in endpoints]


def _in_install_view(view, e, o):
    if view == "ignored":
        return e.ignored
    if view == "all":
        return True
    if e.ignored:
        return False
    if view == "untrusted":
        return o is not None and not o.trusted
    if view == "errors":
        return bool(e.last_error)
    if view == "new":
        return not e.baseline
    return False


@bp.get("/installations")
def installations():
    now = queries.request_now()
    view = request.args.get("view", "untrusted")
    if view not in INSTALL_VIEWS:
        view = "untrusted"
    all_rows = _endpoint_rows(now)
    counts = {v: sum(1 for e, o, _ in all_rows if _in_install_view(v, e, o)) for v in INSTALL_VIEWS}
    rows = [r for r in all_rows if _in_install_view(view, r[0], r[1])]
    return render_template("installations.html", rows=rows, view=view, views=INSTALL_VIEWS, counts=counts, now=now)


@bp.get("/endpoints/<int:eid>")
def endpoint(eid: int):
    e = db.session.get(Endpoint, eid) or abort(404)
    obs = db.session.execute(
        db.select(Observation, Certificate).join(Certificate, Observation.certificate_id == Certificate.id)
        .where(Observation.endpoint_id == e.id).order_by(Observation.last_seen.desc(), Observation.id.desc())
    ).all()
    target = db.session.get(Target, e.target_id) if e.target_id else None
    return render_template("endpoint.html", e=e, observations=obs, target=target)


@bp.post("/endpoints/<int:eid>/ignore")
def toggle_ignore(eid: int):
    e = db.session.get(Endpoint, eid) or abort(404)
    e.ignored = not e.ignored
    e.ignored_note = (_clean("note", 500) or None) if e.ignored else None
    audit.record("endpoint.ignore" if e.ignored else "endpoint.unignore", None,
                 {"endpoint": f"{e.host or e.ip}:{e.port}", "id": e.id, "note": e.ignored_note})
    db.session.commit()
    flash(f"{'Ignoring' if e.ignored else 'No longer ignoring'} {e.host or e.ip}:{e.port}.", "ok")
    nxt = request.form.get("next", "")
    parts = urlparse(nxt)
    if nxt.startswith("/") and "\\" not in nxt and not nxt.startswith("//") and not parts.netloc and not parts.scheme:
        return redirect(nxt)
    return redirect(url_for("manage.installations", view="ignored" if e.ignored else "untrusted"))


# ---------------------------------------------------------------- discovery

def _discovery(form=None, errors=None, status=200):
    targets = db.session.scalars(db.select(Target).order_by(Target.kind, Target.value)).all()
    last = dict(db.session.execute(
        db.select(Endpoint.target_id, db.func.max(Endpoint.last_seen)).where(Endpoint.target_id.isnot(None)).group_by(Endpoint.target_id)
    ).all())
    runs = db.session.scalars(
        db.select(JobRun).where(JobRun.kind.in_(["scan-hosts", "scan-sweep"])).order_by(JobRun.id.desc()).limit(15)
    ).all()
    return render_template("discovery.html", targets=targets, last=last, runs=runs, form=form or {}, errors=errors or [],
                           default_ports=scanner.DEFAULT_PORTS), status


def _parse_target():
    """Validate the target form. Returns (values, errors)."""
    errors = []
    kind = _clean("kind", 10)
    value = _clean("value")
    # a host is checked often, a network swept at night, unless the form says otherwise
    schedule = _clean("schedule", 10) or ("nightly" if kind == "cidr" else "hourly")
    if kind not in ("cidr", "host"):
        errors.append("Kind must be cidr or host.")
    if schedule not in ("hourly", "nightly"):
        errors.append("Schedule must be hourly or nightly.")
    if kind == "cidr":
        try:
            net = ipaddress.ip_network(value, strict=False)
            if net.version != 4:
                errors.append("Only IPv4 networks can be swept.")
            elif net.prefixlen < MAX_CIDR_HOSTS_PREFIX:
                errors.append(f"{value} is too large: the biggest network allowed is a /{MAX_CIDR_HOSTS_PREFIX} (1022 hosts).")
            else:
                value = str(net)
        except ValueError:
            errors.append(f"'{value}' is not a valid IPv4 network (like 10.0.100.0/24).")
    elif kind == "host":
        try:
            ipaddress.IPv4Address(value)
        except ValueError:
            if not _HOST.match(value):
                errors.append(f"'{value}' is not a valid host name or IPv4 address.")
    ports = None
    raw = _clean("ports", 200)
    if raw:
        ports = []
        for p in raw.replace(";", ",").split(","):
            p = p.strip()
            if not p:
                continue
            if not p.isdigit() or not 1 <= int(p) <= 65535:
                errors.append(f"'{p[:20]}' is not a port from 1 to 65535.")
                break
            if int(p) not in ports:
                ports.append(int(p))
        ports = ports or None
    sni = _clean("sni")
    if sni and not _HOST.match(sni):
        errors.append("SNI must be a host name.")
    values = {"kind": kind, "value": value, "ports": ports, "sni": sni or None, "schedule": schedule,
              "enabled": request.form.get("enabled") in ("on", "1", "true"), "note": _clean("note", 500) or None}
    return values, errors


@bp.get("/discovery")
def discovery():
    return _discovery()


@bp.post("/targets")
def target_save():
    values, errors = _parse_target()
    tid = request.form.get("id", type=int)
    target = None
    if tid is not None:
        target = db.session.get(Target, tid) or abort(404)
    if not errors:
        dup = Target.query.filter_by(kind=values["kind"], value=values["value"]).first()
        if dup is not None and (target is None or dup.id != target.id):
            errors.append("That target already exists.")
    if errors:
        return _discovery({**request.form.to_dict(), "id": tid}, errors)
    new = target is None
    if new:
        target = Target()
        db.session.add(target)
    for k, v in values.items():
        setattr(target, k, v)
    db.session.flush()
    audit.record("target.add" if new else "target.edit", None, {"id": target.id, "kind": target.kind, "value": target.value})
    db.session.commit()
    flash(f"Target {target.value} {'added' if new else 'saved'}.", "ok")
    return redirect(url_for("manage.discovery"))


@bp.post("/targets/<int:tid>/delete")
def target_delete(tid: int):
    t = db.session.get(Target, tid) or abort(404)
    detail = {"id": t.id, "kind": t.kind, "value": t.value}
    Endpoint.query.filter_by(target_id=t.id).update({"target_id": None})
    db.session.delete(t)
    audit.record("target.delete", None, detail)
    db.session.commit()
    flash(f"Target {detail['value']} deleted. Endpoints it found are kept.", "ok")
    return redirect(url_for("manage.discovery"))


@bp.post("/targets/<int:tid>/scan")
def target_scan(tid: int):
    t = db.session.get(Target, tid) or abort(404)
    jobs.request_job("scan-sweep" if t.kind == "cidr" else "scan-hosts", {"target_id": t.id})
    audit.record("target.scan", None, {"id": t.id, "value": t.value})
    db.session.commit()
    flash(f"Scan of {t.value} queued. The worker picks it up within a minute.", "ok")
    return redirect(url_for("manage.discovery"))


# ---------------------------------------------------------------- import

def _read_upload():
    """(data, password) from the form: an uploaded file wins over pasted text."""
    f = request.files.get("file")
    data = f.read() if f and f.filename else b""
    if not data:
        data = (request.form.get("pem") or "").encode("utf-8", "replace")
    password = (request.form.get("password") or "").encode("utf-8") or None
    return data, password


def _import_page(error=None, preview=None, payload=None, status=200):
    return render_template("import.html", error=error, preview=preview, payload=payload), status


@bp.route("/import", methods=["GET", "POST"])
def import_cert():
    if request.method == "GET":
        return _import_page()
    if request.form.get("step") == "save":
        return _import_save()
    data, password = _read_upload()
    if not data.strip():
        return _import_page("Paste a certificate or choose a file first.")
    if b"PRIVATE KEY-----" in data and b"BEGIN CERTIFICATE-----" not in data:
        return _import_page("That is a private key. Private keys are never stored; import the certificate only.")
    try:
        infos = parse_certs(data, password)
    except CertParseError as exc:
        return _import_page(str(exc))
    if len(infos) > MAX_IMPORT_CERTS:
        return _import_page(f"Too many certificates in one import (the limit is {MAX_IMPORT_CERTS}).")
    existing = {c.sha256 for c in Certificate.query.filter(Certificate.sha256.in_([i.sha256 for i in infos]))}
    payload = "".join(i.pem if i.pem.endswith("\n") else i.pem + "\n" for i in infos)  # public parts only
    return _import_page(preview=[(i, i.sha256 in existing) for i in infos], payload=payload)


def _import_save():
    try:
        infos = parse_certs((request.form.get("payload") or "").encode("utf-8", "replace"))
    except CertParseError:
        return _import_page("Could not read the certificates to save. Start the import again.")
    if len(infos) > MAX_IMPORT_CERTS:
        return _import_page("Too many certificates in one import.")
    saved, trusted = [], []
    for info in infos:
        cert = upsert_certificate(info, "import")
        saved.append(cert)
        if info.is_ca and request.form.get(f"trust_{info.sha256}"):
            if TrustRoot.query.filter_by(certificate_id=cert.id).first() is None:
                db.session.add(TrustRoot(certificate_id=cert.id))
            trusted.append(info.sha256[:16])
    audit.record("import", saved[0] if len(saved) == 1 else None,
                 {"count": len(saved), "sha256": [c.sha256[:16] for c in saved], "trusted_roots": trusted})
    db.session.commit()
    flash(f"Imported {len(saved)} certificate{'s' if len(saved) != 1 else ''}" + (f", trusting {len(trusted)} as a root." if trusted else "."), "ok")
    if len(saved) == 1:
        return redirect(url_for("inventory.certificate", cid=saved[0].id))
    return redirect(url_for("inventory.certificates", view="all"))


# ---------------------------------------------------------------- activity

@bp.get("/activity")
def activity():
    actions = [a for (a,) in db.session.execute(db.select(AuditEvent.action).distinct().order_by(AuditEvent.action))]
    action = request.args.get("action", "")
    if action not in actions:
        action = ""
    q = db.select(AuditEvent).order_by(AuditEvent.id.desc()).limit(200)
    if action:
        q = q.where(AuditEvent.action == action)
    events = db.session.scalars(q).all()
    return render_template("activity.html", events=events, actions=actions, action=action)


# ---------------------------------------------------------------- settings

def _root_fingerprint() -> str | None:
    try:
        cert = x509.load_pem_x509_certificate(Path(current_app.config["STEPCA_ROOT"]).read_bytes())
        return cert.fingerprint(hashes.SHA256()).hex()
    except (OSError, ValueError):
        return None


@bp.get("/settings")
def settings():
    cfg = current_app.config
    roots = db.session.execute(
        db.select(Certificate).join(TrustRoot, TrustRoot.certificate_id == Certificate.id).order_by(Certificate.common_name)
    ).scalars().all()
    return render_template(
        "settings.html", cfg=cfg, thresholds=rules.THRESHOLDS, ports=scanner.DEFAULT_PORTS,
        starttls=scanner.STARTTLS_SMTP_PORTS, fingerprint=_root_fingerprint(), roots=roots,
    )
