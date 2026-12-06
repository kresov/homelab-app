import csv
import io
import re
from datetime import date, datetime, timedelta

from flask import Blueprint, Response, abort, flash, redirect, render_template, request, url_for

from .. import audit, jobs, queries
from ..extensions import db
from ..models import AlertLog, AuditEvent, Certificate, Endpoint, Observation
from ..rules import annotate

bp = Blueprint("inventory", __name__)

PER_PAGE = 50
TABS = [("overview", "Overview"), ("installations", "Installations"), ("chain", "Chain"), ("history", "History"), ("pem", "PEM")]
CSV_COLUMNS = ["common_name", "sans", "issuer", "algorithm", "renews", "sources", "not_before", "not_after", "health", "served_on", "sha256"]


def _arg(name: str, limit: int = 200) -> str | None:
    v = (request.args.get(name) or "").strip().replace("\x00", "")
    return v[:limit] or None


def _filters() -> dict:
    """Validated list filters from the query string. Unknown values fall back to 'no filter'."""
    view = request.args.get("view", queries.DEFAULT_VIEW)
    source = _arg("source")
    renews = _arg("renews")
    week = None
    if _arg("week"):
        try:
            week = date.fromisoformat(_arg("week"))
        except ValueError:
            week = None
    return {
        "view": view if view in queries.SAVED_VIEWS else queries.DEFAULT_VIEW,
        "q": _arg("q"),
        "source": source if source in queries.SOURCES else None,
        "issuer": _arg("issuer"),
        "algorithm": _arg("algorithm"),
        "renews": renews if renews in (*queries.RENEWS_LABELS, "automatic", "manual") else None,
        "superseded": request.args.get("superseded") in ("1", "true", "on"),
        "week": week,
    }


def _link(f: dict, **over) -> str:
    """URL of the list with the current filters, overriding or dropping (None) some."""
    args = {**f, **over}
    out = {k: v for k, v in args.items() if v}
    if out.get("superseded"):
        out["superseded"] = "1"
    if out.get("week"):
        out["week"] = out["week"].isoformat()
    return url_for("inventory.certificates", **out)


def _csv_cell(v) -> str:
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def _csv(rows, now) -> Response:
    where = queries.served_on([c.id for c, _ in rows], now)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(CSV_COLUMNS)
    for c, st in rows:
        w.writerow([_csv_cell(x) for x in (
            c.common_name, " ".join(c.sans or []), queries.issuer_label(c), c.key_type, st.renews,
            ",".join(sorted(s.source for s in c.sources)),
            c.not_before.strftime("%Y-%m-%dT%H:%M:%SZ"), c.not_after.strftime("%Y-%m-%dT%H:%M:%SZ"),
            queries.health_label(c, st), " ".join(where.get(c.id, [])), c.sha256,
        )])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="certificates.csv"'})


@bp.get("/certificates")
def certificates():
    now = queries.request_now()
    f = _filters()
    all_rows = queries.load(now)
    rows = queries.filter_rows(all_rows, f["view"], f["q"], f["source"], f["issuer"], f["algorithm"], f["renews"], f["superseded"])
    if f["week"]:
        start = datetime.combine(f["week"], datetime.min.time())
        rows = [(c, st) for c, st in rows if start <= c.not_after < start + timedelta(days=7)]
    if request.args.get("format") == "csv":
        return _csv(rows, now)

    total = len(rows)
    pages = max(1, -(-total // PER_PAGE))
    try:
        page = int(request.args.get("page", 1))
    except ValueError:
        page = 1
    page = min(max(page, 1), pages)
    shown = rows[(page - 1) * PER_PAGE: page * PER_PAGE]
    where = queries.served_on([c.id for c, _ in shown], now)

    counts = queries.view_counts(all_rows)
    chips = []
    for key, label in (("q", "search"), ("source", "source"), ("issuer", "issuer"), ("algorithm", "algorithm"), ("renews", "renews")):
        if f[key]:
            chips.append((f"{label}: {queries.SOURCES.get(f[key], f[key]) if key == 'source' else f[key]}", _link(f, **{key: None})))
    if f["superseded"]:
        chips.append(("superseded shown", _link(f, superseded=None)))
    if f["week"]:
        chips.append((f"expires week of {f['week'].strftime('%d.%m.')}", _link(f, week=None)))
    return render_template(
        "certificates.html", rows=shown, where=where, f=f, counts=counts, total=total, page=page, pages=pages,
        first=(page - 1) * PER_PAGE + 1 if total else 0, last=min(page * PER_PAGE, total), chips=chips,
        views=queries.SAVED_VIEWS, options=queries.filter_options(all_rows), sources=queries.SOURCES,
        tab_url=lambda slug: _link({k: None for k in f}, view=slug),
        page_url=lambda p: _link(f, page=p),
        csv_url=_link(f, format="csv"),
        clear_url=_link({k: None for k in f}, view=f["view"]),
        label=queries.health_label, letters=queries.SOURCE_LETTER, issuer_label=queries.issuer_label,
        renews_labels=queries.RENEWS_LABELS, weak=queries.is_weak,
    )


def _get(cid: int) -> Certificate:
    return db.session.get(Certificate, cid) or abort(404)


@bp.get("/certificates/<int:cid>")
def certificate(cid: int):
    c = _get(cid)
    now = queries.request_now()
    st = annotate([c], now)[c.id]
    tab = request.args.get("tab", "overview")
    if tab not in dict(TABS):
        tab = "overview"
    ctx = {}
    if tab in ("installations", "chain", "history"):
        obs = db.session.execute(
            db.select(Observation, Endpoint).join(Endpoint, Observation.endpoint_id == Endpoint.id)
            .where(Observation.certificate_id == c.id).order_by(Observation.last_seen.desc())
        ).all()
        ctx["observations"] = obs
        ctx["current"] = {o.id for o, _ in obs} & _newest_ids({e.id for _, e in obs})
    if tab == "chain":
        ctx["built"] = queries.chain_for(c)
        by_sha = {
            x.sha256: x for x in db.session.scalars(
                db.select(Certificate).where(Certificate.sha256.in_({s for o, _ in ctx["observations"] for s in (o.chain_sha256s or [])}))
            )
        } if ctx["observations"] else {}
        ctx["served"] = [(o, e, [by_sha.get(s) or s for s in (o.chain_sha256s or [])]) for o, e in ctx["observations"]]
    if tab == "history":
        ctx["alerts"] = AlertLog.query.filter_by(certificate_id=c.id).order_by(AlertLog.sent_on.desc()).all()
        ctx["events"] = AuditEvent.query.filter_by(certificate_id=c.id).order_by(AuditEvent.id.desc()).limit(100).all()
    return render_template(
        "certificate.html", c=c, st=st, tab=tab, tabs=TABS, label=queries.health_label(c, st),
        issuer=queries.issuer_label(c), where=queries.served_on([c.id], now).get(c.id, []),
        renews_labels=queries.RENEWS_LABELS, weak=queries.is_weak(c), **ctx,
    )


def _newest_ids(endpoint_ids) -> set[int]:
    newest = {}
    if endpoint_ids:
        for oid, eid, ls in db.session.execute(
            db.select(Observation.id, Observation.endpoint_id, Observation.last_seen).where(Observation.endpoint_id.in_(endpoint_ids))
        ):
            if eid not in newest or (ls, oid) > newest[eid]:
                newest[eid] = (ls, oid)
    return {v[1] for v in newest.values()}


@bp.get("/certificates/<int:cid>/download")
def download(cid: int):
    c = _get(cid)
    what = request.args.get("what")
    pem = c.pem if c.pem.endswith("\n") else c.pem + "\n"
    if what == "chain":
        pem += "".join(x.pem if x.pem.endswith("\n") else x.pem + "\n" for x in queries.chain_for(c))
    else:
        what = "cert"
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", c.common_name or c.sha256[:12]).strip("._") or "certificate"
    suffix = "-chain" if what == "chain" else ""
    return Response(pem, mimetype="application/x-pem-file",
                    headers={"Content-Disposition": f'attachment; filename="{name}{suffix}.pem"'})


@bp.post("/certificates/<int:cid>/watch")
def toggle_watch(cid: int):
    c = _get(cid)
    st = annotate([c], queries.request_now())[c.id]
    c.watched_override = not st.watched
    audit.record("watch", c, {"watched": c.watched_override})
    db.session.commit()
    flash(f"{'Watching' if c.watched_override else 'Stopped watching'} {c.common_name or c.sha256[:12]}.", "ok")
    return redirect(url_for("inventory.certificate", cid=cid))


@bp.post("/sync")
def sync_now():
    jobs.request_job("stepca-sync")
    audit.record("sync-now")
    db.session.commit()
    flash("step-ca sync queued. The worker picks it up within a minute.", "ok")
    return redirect(url_for("main.overview"))
