"""Derived certificate state (design section 6): health, superseded, watched, renews."""
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from flask import current_app
from sqlalchemy import select

from .extensions import db
from .models import Certificate, CertSource, Endpoint, Observation, Target

THRESHOLDS = (30, 14, 7, 1)
DAY = 86400
SERVED_WINDOW = {"hourly": timedelta(hours=3), "nightly": timedelta(hours=50)}
DEFAULT_WINDOW = timedelta(hours=50)  # endpoint without a target
AUTO_RENEWS = ("acme", "traefik-le")


def counting_thresholds(not_before: datetime, not_after: datetime) -> list[int]:
    """Thresholds T with T days < a third of the lifetime."""
    lifetime = (not_after - not_before).total_seconds()
    return [t for t in THRESHOLDS if t * DAY < lifetime / 3]


@dataclass
class CertState:
    health: str = "ok"
    days_left: int = 0
    superseded: bool = False
    watched: bool = False
    renews: str = "unknown"
    untrusted: bool = False
    due: list[str] = field(default_factory=list)
    alerts: bool = False


def _supersede_key(c):
    sans = frozenset(c.sans or [])
    return (c.issuer_dn, sans if sans else ("cn", c.common_name))


def _superseded_ids(certs):
    """A cert is superseded by a same-name, same-issuer cert that starts later, ends later and is not revoked
    (so a revoked or shorter-lived test certificate never hides the live one)."""
    issuers = {c.issuer_dn for c in certs}
    by_key = {}
    rows = db.session.execute(
        select(Certificate.issuer_dn, Certificate.sans, Certificate.common_name, Certificate.not_before,
               Certificate.not_after).where(Certificate.issuer_dn.in_(issuers), Certificate.revoked_at.is_(None))
    ).all()
    for issuer, sans, cn, nb, na in rows:
        k = _supersede_key(Certificate(issuer_dn=issuer, sans=sans, common_name=cn))
        by_key.setdefault(k, []).append((nb, na))
    return {
        c.id for c in certs
        if any(nb > c.not_before and na > c.not_after for nb, na in by_key.get(_supersede_key(c), ()))
    }


def annotate(certs: list[Certificate], now: datetime) -> dict[int, CertState]:
    if not certs:
        return {}
    ids = [c.id for c in certs]
    acme = current_app.config.get("STEPCA_ACME_PROVISIONER", "acme")
    traefik = {x.strip() for x in str(current_app.config.get("TRAEFIK_IPS", "")).split(",") if x.strip()}

    superseded = _superseded_ids(certs)

    sources = {}
    for cid, src in db.session.execute(select(CertSource.certificate_id, CertSource.source).where(CertSource.certificate_id.in_(ids))):
        sources.setdefault(cid, set()).add(src)

    obs_rows = db.session.execute(
        select(Observation, Endpoint, Target.schedule)
        .join(Endpoint, Observation.endpoint_id == Endpoint.id)
        .outerjoin(Target, Endpoint.target_id == Target.id)
        .where(Observation.certificate_id.in_(ids))
    ).all()
    obs = {}
    for o, e, schedule in obs_rows:
        obs.setdefault(o.certificate_id, []).append((o, e, schedule))

    # latest observation per endpoint (any certificate), for the untrusted flag
    latest_on_endpoint = {}
    endpoint_ids = {e.id for rows in obs.values() for _, e, _ in rows}
    if endpoint_ids:
        for oid, eid, last_seen in db.session.execute(
            select(Observation.id, Observation.endpoint_id, Observation.last_seen).where(Observation.endpoint_id.in_(endpoint_ids))
        ):
            cur = latest_on_endpoint.get(eid)
            if cur is None or (last_seen, oid) > cur[0]:
                latest_on_endpoint[eid] = ((last_seen, oid), oid)

    out = {}
    for c in certs:
        st = CertState()
        remaining = (c.not_after - now).total_seconds()
        st.days_left = int(remaining // DAY)
        st.superseded = c.id in superseded
        rows = obs.get(c.id, [])
        srcs = sources.get(c.id, set())

        served = any(
            now - o.last_seen <= SERVED_WINDOW.get(sched, DEFAULT_WINDOW) if sched else now - o.last_seen <= DEFAULT_WINDOW
            for o, _, sched in rows
        )
        if c.watched_override is not None:
            st.watched = c.watched_override
        else:
            st.watched = served or "import" in srcs or c.is_ca or c.issued_by_app

        # renews
        if c.stepca_provisioner and c.stepca_provisioner == acme:
            st.renews = "acme"
        elif "Let's Encrypt" in (c.issuer_dn or "") and any(e.ip in traefik for _, e, _ in rows):
            st.renews = "traefik-le"
        elif c.issued_by_app:
            st.renews = "issued-here"
        elif srcs == {"import"}:
            st.renews = "imported"

        # thresholds
        counting = counting_thresholds(c.not_before, c.not_after)
        crossed = [t for t in counting if remaining <= t * DAY]
        st.due = [str(t) for t in crossed]
        if remaining <= 0:
            st.due.append("expired")

        lifetime = (c.not_after - c.not_before).total_seconds()
        late = (
            st.renews in AUTO_RENEWS
            and not st.superseded
            and remaining > 0
            and (now - c.not_before).total_seconds() > lifetime * 2 / 3
        )
        if c.revoked_at is not None:
            st.health = "revoked"
        elif remaining <= 0:
            st.health = "expired"
        elif late:
            st.health = "renewal-late"
        elif any(t <= 7 for t in crossed):
            st.health = "7d"
        elif crossed:
            st.health = "30d"

        st.untrusted = any(
            not e.ignored and not o.trusted and latest_on_endpoint.get(e.id, (None, None))[1] == o.id
            for o, e, _ in rows
        )

        only_ignored = bool(rows) and all(e.ignored for _, e, _ in rows)
        st.alerts = st.watched and not st.superseded and c.revoked_at is None and not only_ignored
        out[c.id] = st
    return out
