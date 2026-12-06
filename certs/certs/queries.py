"""Saved views, filters and dashboard aggregates. All health/watched/due logic comes from rules.annotate."""
import re
from collections import Counter
from datetime import datetime, timedelta

from flask import has_request_context, request
from sqlalchemy import select
from sqlalchemy.orm import defer, selectinload

from . import jobs
from .extensions import db
from .models import Certificate, DigestRun, Endpoint, JobRun, Observation, TrustRoot, utcnow
from .rules import AUTO_RENEWS, CertState, annotate

SAVED_VIEWS = {
    "watched": "All watched",
    "expiring-30": "Expiring in 30 days",
    "expiring-7": "Expiring in 7 days",
    "expired": "Expired",
    "revoked": "Revoked",
    "untrusted": "Untrusted",
    "weak": "Weak keys",
    "issued-here": "Issued here",
    "all": "Everything",
}
DEFAULT_VIEW = "watched"
SOURCES = {"stepca": "step-ca", "scan": "scan", "import": "import"}
SOURCE_LETTER = {"stepca": "S", "scan": "N", "import": "I"}
RENEWS_LABELS = {
    "acme": "step-ca ACME (auto)",
    "traefik-le": "Let's Encrypt via Traefik (auto)",
    "issued-here": "Issued here (manual)",
    "imported": "Imported (manual)",
    "unknown": "Found by scan, unknown",
}
MANUAL_RENEWS = ("issued-here", "imported")
JOB_KINDS = [
    ("stepca-sync", "step-ca sync"),
    ("scan-hosts", "Host scan"),
    ("scan-sweep", "Network sweep"),
    ("digest", "Digest"),
    ("backup", "Backup"),
]
_CN = re.compile(r"(?:^|,)\s*CN=((?:\\,|[^,])+)")


def issuer_label(c: Certificate) -> str:
    if c.issuer_dn == c.subject_dn:
        return "Self-signed"
    m = _CN.search(c.issuer_dn or "")
    return m.group(1).replace("\\,", ",").strip() if m else (c.issuer_dn or "unknown")


def is_weak(c: Certificate) -> bool:
    sig = (c.sig_alg or "").lower()
    if "sha1" in sig or "md5" in sig or "md2" in sig:
        return True
    kt = c.key_type or ""
    if kt.startswith("RSA "):
        try:
            return int(kt.split()[1]) < 2048
        except ValueError:
            return False
    return False


def request_now() -> datetime:
    """One 'now' per request, so the sidebar badges and the page agree."""
    if not has_request_context():
        return utcnow()
    # per request, on the WSGI environ: `g` can outlive a request when an app context is already pushed
    return request.environ.setdefault("certs.now", utcnow())


def load(now: datetime) -> list[tuple[Certificate, CertState]]:
    """Every certificate with its state, by expiry ascending. Cached per request."""
    if has_request_context():
        cached = request.environ.get("certs.rows")
        if cached and cached[0] == now:
            return cached[1]
    certs = db.session.scalars(
        select(Certificate).options(defer(Certificate.pem), selectinload(Certificate.sources)).order_by(Certificate.not_after, Certificate.id)
    ).all()
    states = annotate(list(certs), now)
    rows = [(c, states[c.id]) for c in certs]
    if has_request_context():
        request.environ["certs.rows"] = (now, rows)
    return rows


def in_view(view: str, c: Certificate, st: CertState) -> bool:
    if view == "all":
        return True
    if view == "revoked":
        return c.revoked_at is not None
    if view == "untrusted":
        return st.untrusted
    if view == "weak":
        return is_weak(c)
    if view == "issued-here":
        return c.issued_by_app
    if view == "watched":
        return st.watched
    if not st.watched:
        return False
    if view == "expiring-30":
        return st.health in ("30d", "7d")
    if view == "expiring-7":
        return st.health == "7d"
    if view == "expired":
        return st.health == "expired"
    return False


def _renews_match(value: str, st: CertState) -> bool:
    if value == "automatic":
        return st.renews in AUTO_RENEWS
    if value == "manual":
        return st.renews in MANUAL_RENEWS
    return st.renews == value


def _matches_q(q: str, c: Certificate) -> bool:
    q = q.strip().lower()
    if not q:
        return True
    plain = q.replace(":", "")
    hay = [c.common_name or "", *(c.sans or []), c.subject_dn or ""]
    if any(q in h.lower() for h in hay):
        return True
    return bool(plain) and (plain in (c.serial_hex or "").lower().replace(":", "") or plain in (c.sha256 or "").lower())


def filter_rows(rows, view, q=None, source=None, issuer=None, algorithm=None, renews=None, show_superseded=False):
    if view not in SAVED_VIEWS:
        view = DEFAULT_VIEW
    out = []
    for c, st in rows:
        if not in_view(view, c, st):
            continue
        if st.superseded and view != "all" and not show_superseded:
            continue
        if q and not _matches_q(q, c):
            continue
        if source and source not in {s.source for s in c.sources}:
            continue
        if issuer and issuer_label(c) != issuer:
            continue
        if algorithm and c.key_type != algorithm:
            continue
        if renews and not _renews_match(renews, st):
            continue
        out.append((c, st))
    return out


def filter_certs(view, q, source, issuer, algorithm, renews, show_superseded, now):
    return filter_rows(load(now), view, q, source, issuer, algorithm, renews, show_superseded)


def view_counts(rows) -> dict[str, int]:
    counts = {}
    for slug in SAVED_VIEWS:
        counts[slug] = sum(1 for c, st in rows if in_view(slug, c, st) and (slug == "all" or not st.superseded))
    return counts


def filter_options(rows) -> dict[str, list[str]]:
    return {
        "issuers": sorted({issuer_label(c) for c, _ in rows}),
        "algorithms": sorted({c.key_type for c, _ in rows}),
    }


def served_on(cert_ids, now=None) -> dict[int, list[str]]:
    """Endpoints where each certificate is the one currently served (its observation is the endpoint's newest)."""
    ids = list(cert_ids)
    if not ids:
        return {}
    mine = db.session.execute(
        select(Observation.id, Observation.endpoint_id, Observation.certificate_id, Observation.last_seen, Endpoint)
        .join(Endpoint, Observation.endpoint_id == Endpoint.id)
        .where(Observation.certificate_id.in_(ids))
    ).all()
    eps = {r[1] for r in mine}
    newest = {}
    if eps:
        for oid, eid, ls in db.session.execute(
            select(Observation.id, Observation.endpoint_id, Observation.last_seen).where(Observation.endpoint_id.in_(eps))
        ):
            if eid not in newest or (ls, oid) > newest[eid]:
                newest[eid] = (ls, oid)
    out: dict[int, list[str]] = {}
    for oid, eid, cid, ls, e in mine:
        if newest.get(eid, (None, None))[1] == oid:
            out.setdefault(cid, []).append(f"{e.host or e.ip}:{e.port}")
    return {k: sorted(v) for k, v in out.items()}


def health_label(c: Certificate, st: CertState) -> str:
    """Text of the health chip; also the CSV `health` column."""
    if st.health == "revoked":
        return "revoked"
    if st.health == "expired":
        return "expired"
    if st.health == "renewal-late":
        return "renewal late"
    if st.health in ("7d", "30d"):
        return f"{max(st.days_left, 0)} days"
    if st.untrusted:
        return "untrusted"
    return "healthy"


def _bars(counter: Counter, order=None):
    items = [(k, counter[k]) for k in order if counter.get(k)] if order else counter.most_common()
    top = max((n for _, n in items), default=0)
    return [{"label": k, "count": n, "pct": round(100 * n / top) if top else 0} for k, n in items]


def _attention(watched):
    return [
        (c, st) for c, st in watched
        if c.revoked_at is None and st.health in ("expired", "7d", "30d", "renewal-late")
    ]


def untrusted_endpoints(now: datetime):
    """[(Endpoint, Observation, Certificate)] for non-ignored endpoints whose newest observation is untrusted.
    One query, cached per request; ordered by host:port."""
    def build():
        newest = {}
        for e, o, c in db.session.execute(
            select(Endpoint, Observation, Certificate)
            .join(Observation, Observation.endpoint_id == Endpoint.id)
            .join(Certificate, Observation.certificate_id == Certificate.id)
        ):
            cur = newest.get(e.id)
            if cur is None or (o.last_seen, o.id) > (cur[1].last_seen, cur[1].id):
                newest[e.id] = (e, o, c)
        rows = [r for r in newest.values() if not r[0].ignored and not r[1].trusted]
        return sorted(rows, key=lambda r: (r[0].host or r[0].ip, r[0].port, r[0].sni))

    if not has_request_context():
        return build()
    return request.environ.setdefault("certs.untrusted_endpoints", build())


def badge_counts(now: datetime) -> dict[str, int]:
    """Sidebar numbers from the cached rows only (no extra queries): attention, watched, untrusted."""
    live = [(c, st) for c, st in load(now) if not st.superseded]
    watched = [(c, st) for c, st in live if st.watched]
    return {
        "attention": len(_attention(watched)) + len(untrusted_endpoints(now)),
        "watched": len(watched),
        "untrusted": sum(1 for _, st in live if st.untrusted),
    }


def digest_pulse() -> dict | None:
    """Overview pulse for the digest, from digest_run (job_run only holds failed digest mails).
    ok = a digest that sent, or had nothing to send; failed = a failed mail newer than the last ok one."""
    last = db.session.scalar(select(DigestRun).order_by(DigestRun.date.desc()).limit(1))
    ok_run = db.session.scalar(
        select(DigestRun).where((DigestRun.sent.is_(True)) | (DigestRun.items == 0)).order_by(DigestRun.date.desc()).limit(1)
    )
    bad = db.session.scalar(select(JobRun).where(JobRun.kind == "digest", JobRun.ok.is_(False)).order_by(JobRun.id.desc()).limit(1))
    if bad is not None and (ok_run is None or bad.started.date() > ok_run.date):
        return {"ok": False, "text": f"failed {bad.started.strftime('%d.%m.')}"}
    if last is None:
        return None
    n = last.items
    what = "nothing to report" if n == 0 else f"{n} item{'' if n == 1 else 's'}"
    return {"ok": True, "text": f"{last.date.strftime('%d.%m.')} · {what}"}


def overview(now: datetime) -> dict:
    rows = load(now)
    live = [(c, st) for c, st in rows if not st.superseded]
    watched = [(c, st) for c, st in live if st.watched]

    ep_total = db.session.query(Endpoint).filter(Endpoint.ignored.is_(False)).count()
    ep_ignored = db.session.query(Endpoint).filter(Endpoint.ignored.is_(True)).count()
    tiles = {
        "watched": len(watched),
        "known": len(rows),
        "healthy": sum(1 for _, st in watched if st.health == "ok" and not st.untrusted),
        "expiring": sum(1 for _, st in watched if st.health in ("30d", "7d")),
        "expiring_7": sum(1 for _, st in watched if st.health == "7d"),
        "expired": sum(1 for _, st in watched if st.health == "expired"),
        "revoked": sum(1 for c, _ in live if c.revoked_at is not None),
        "untrusted": sum(1 for _, st in live if st.untrusted),
        "endpoints": ep_total,
        "ignored": ep_ignored,
    }

    # 13 weeks starting with the Monday of this week; certificates that already expired are not on it
    week0 = (now - timedelta(days=now.weekday())).replace(hour=0, minute=0, second=0, microsecond=0)
    timeline = [{"week_start": week0 + timedelta(weeks=i), "count": 0, "worst": "o", "_min": None} for i in range(13)]
    for c, st in watched:
        if c.revoked_at is not None or c.not_after <= now:
            continue
        idx = (c.not_after - week0).days // 7
        if 0 <= idx < 13:
            b = timeline[idx]
            b["count"] += 1
            b["_min"] = st.days_left if b["_min"] is None else min(b["_min"], st.days_left)
    top = max((b["count"] for b in timeline), default=0)
    for b in timeline:
        m = b.pop("_min")
        b["worst"] = "e" if m is not None and m <= 7 else "w" if m is not None and m <= 30 else "o"
        b["pct"] = round(100 * b["count"] / top) if top else 0

    attention_rows = _attention(watched)
    untrusted_rows = untrusted_endpoints(now)
    severity = {"expired": 0, "renewal-late": 1, "7d": 2, "30d": 3, "ok": 4}
    attention_rows.sort(key=lambda r: (severity.get(r[1].health, 4), r[0].not_after))
    attention_all = len(attention_rows) + len(untrusted_rows)
    # untrusted endpoints rank after expired / renewal-late / 7 days and before the 30-day warnings
    ranked = [((severity.get(st.health, 4), c.not_after), "cert", (c, st)) for c, st in attention_rows]
    ranked += [((2.5, o.last_seen), "endpoint", (e, o, c)) for e, o, c in untrusted_rows]
    ranked.sort(key=lambda r: r[0])
    ranked = ranked[:8]
    where = served_on([r[2][0].id for r in ranked if r[1] == "cert"], now)
    attention = []
    for _, kind, row in ranked:
        if kind == "endpoint":
            e, o, c = row
            attention.append({
                "cert": c, "state": None, "endpoint": e, "label": "untrusted", "tone": "warn",
                "sub": o.trust_error or issuer_label(c),
            })
            continue
        c, st = row
        bits = [issuer_label(c)]
        if st.health == "renewal-late":
            bits = ["automatic renewal is late, no newer certificate yet"]
        elif st.renews in MANUAL_RENEWS:
            bits.append(RENEWS_LABELS.get(st.renews, st.renews).lower())
        if where.get(c.id):
            bits.append(", ".join(where[c.id][:3]))
        attention.append({
            "cert": c, "state": st, "endpoint": None, "label": health_label(c, st),
            "tone": "due" if st.health in ("expired", "7d", "renewal-late") else "warn",
            "sub": " · ".join(bits),
        })

    roots = set(db.session.scalars(
        select(Certificate.subject_dn).join(TrustRoot, TrustRoot.certificate_id == Certificate.id)
    ))
    issuers = Counter(issuer_label(c) for c, _ in watched)
    root_labels = {issuer_label(c) for c, _ in watched if c.issuer_dn in roots}
    by_issuer = [dict(b, root=b["label"] in root_labels, selfsigned=b["label"] == "Self-signed")
                 for b in _bars(issuers)]

    renews = Counter(st.renews for _, st in watched)
    by_renews = [dict(b, label=RENEWS_LABELS.get(b["label"], b["label"]), key=b["label"],
                      tone="ok" if b["label"] in AUTO_RENEWS else "warn" if b["label"] in MANUAL_RENEWS else "")
                 for b in _bars(renews, order=list(RENEWS_LABELS))]

    algos = Counter(c.key_type for c, _ in watched)
    weak_algos = {c.key_type for c, _ in watched if is_weak(c)}
    by_algorithm = [dict(b, weak=b["label"] in weak_algos) for b in _bars(algos)]

    return {
        "tiles": tiles,
        "timeline": timeline,
        "attention": attention,
        "attention_total": attention_all,
        "by_issuer": by_issuer,
        "by_renews": by_renews,
        "by_algorithm": by_algorithm,
        "jobs": {kind: (digest_pulse() if kind == "digest" else jobs.last_run(kind)) for kind, _ in JOB_KINDS},
    }


def chain_for(c: Certificate) -> list[Certificate]:
    """The issuers of `c` found in the inventory, nearest first, up to a self-signed root."""
    out, seen, cur = [], {c.id}, c
    for _ in range(8):
        if cur.issuer_dn == cur.subject_dn:
            break
        q = select(Certificate).where(Certificate.id.notin_(seen))
        if cur.aki:
            q = q.where(Certificate.ski == cur.aki)
        else:
            q = q.where(Certificate.subject_dn == cur.issuer_dn)
        nxt = db.session.scalars(q.order_by(Certificate.not_after.desc())).first()
        if nxt is None:
            break
        out.append(nxt)
        seen.add(nxt.id)
        cur = nxt
    return out
