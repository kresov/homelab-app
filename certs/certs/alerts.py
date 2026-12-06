"""Daily digest (design section 7). Once per day is enforced by the unique digest_run.date row,
claimed before sending; a threshold is alerted once per cert by the unique alert_log row."""
import logging
from dataclasses import dataclass
from datetime import date, datetime, time as dtime, timedelta, timezone
from zoneinfo import ZoneInfo
import os

from flask import current_app
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from . import mailer
from .extensions import db
from .models import AlertLog, Certificate, DigestRun, Endpoint, JobRun, Observation, utcnow
from .rules import annotate

log = logging.getLogger(__name__)

KIND_ORDER = [
    ("threshold", "Certificates crossing an expiry threshold"),
    ("renewal-late", "Automatic renewals running late"),
    ("untrusted", "Endpoints serving an untrusted certificate"),
    ("new-endpoint", "New endpoints"),
    ("issued", "Certificates issued here"),
    ("job-failed", "Failed jobs"),
]


@dataclass
class DigestItem:
    kind: str
    title: str
    detail: str
    url: str
    certificate_id: int | None = None
    threshold: str | None = None


def _tz() -> ZoneInfo:
    return ZoneInfo(os.environ.get("TZ") or "Europe/Zagreb")


def _local(now: datetime) -> datetime:
    return now.replace(tzinfo=timezone.utc).astimezone(_tz())


def _since(now: datetime) -> datetime:
    """Naive UTC start of the window since the last digest (the previous run's day at DIGEST_HOUR)."""
    today = _local(now).date()
    prev = db.session.scalar(select(DigestRun.date).where(DigestRun.date < today).order_by(DigestRun.date.desc()).limit(1))
    if prev is None:
        return now.replace(microsecond=0) - timedelta(days=1)
    local = datetime.combine(prev, dtime(current_app.config["DIGEST_HOUR"]), tzinfo=_tz())
    return local.astimezone(timezone.utc).replace(tzinfo=None)


def _url(path: str) -> str:
    return current_app.config["SITE_URL"].rstrip("/") + path


def _cert_title(c: Certificate) -> str:
    return c.common_name or c.subject_dn


def _ep_title(e: Endpoint) -> str:
    return f"{e.host or e.ip}:{e.port}"


def _untrusted() -> dict[int, tuple[Endpoint, Observation]]:
    """cert id -> (endpoint, observation) where the cert is the latest observation on a
    non-ignored endpoint and is not trusted. (Baseline endpoints are silenced through an alert_log
    row written by the scanner, not by skipping them here.)"""
    latest = {}
    for o in db.session.scalars(select(Observation).order_by(Observation.last_seen, Observation.id)):
        latest[o.endpoint_id] = o
    out = {}
    for eid, o in latest.items():
        if o.trusted:
            continue
        e = db.session.get(Endpoint, eid)
        if e.ignored:
            continue
        out.setdefault(o.certificate_id, (e, o))
    return out


def _clear_recovered() -> None:
    """Forget the untrusted alert of certs that are trusted again, so a later flip alerts again."""
    bad = set(_untrusted())
    for row in db.session.scalars(select(AlertLog).where(AlertLog.threshold == "untrusted")):
        if row.certificate_id not in bad:
            db.session.delete(row)
    db.session.commit()


def collect(now: datetime) -> list[DigestItem]:
    since = _since(now)
    items: list[DigestItem] = []

    certs = db.session.scalars(select(Certificate)).all()
    states = annotate(certs, now)
    logged = {(cid, th) for cid, th in db.session.execute(select(AlertLog.certificate_id, AlertLog.threshold))}
    for c in certs:
        st = states[c.id]
        if not st.alerts:
            continue
        new = [t for t in st.due if (c.id, t) not in logged]
        if new:
            worst = "expired" if "expired" in new else min(new, key=int)
            detail = "expired" if worst == "expired" else f"{st.days_left} days left (threshold {worst})"
            items.append(DigestItem("threshold", _cert_title(c), detail, _url(f"/certificates/{c.id}"), c.id, worst))
        if st.health == "renewal-late" and (c.id, "renewal-late") not in logged:
            items.append(DigestItem("renewal-late", _cert_title(c),
                                    f"{st.renews} renewal is late, {st.days_left} days left",
                                    _url(f"/certificates/{c.id}"), c.id, "renewal-late"))

    new_eps = db.session.scalars(
        select(Endpoint).where(Endpoint.first_seen > since, Endpoint.baseline.is_(False), Endpoint.ignored.is_(False))
    ).all()
    new_ids = {e.id for e in new_eps}

    bad = _untrusted()
    for c in certs:
        if c.id in bad and states[c.id].alerts and (c.id, "untrusted") not in logged:
            e, o = bad[c.id]
            items.append(DigestItem("untrusted", _ep_title(e), f"{_cert_title(c)}: {o.trust_error or 'not trusted'}",
                                    _url(f"/endpoints/{e.id}"), c.id, "untrusted"))

    for e in new_eps:
        items.append(DigestItem("new-endpoint", _ep_title(e), f"first seen {e.first_seen:%Y-%m-%d %H:%M} UTC",
                                _url(f"/endpoints/{e.id}")))

    for c in db.session.scalars(select(Certificate).where(Certificate.issued_by_app.is_(True), Certificate.first_seen > since)):
        items.append(DigestItem("issued", _cert_title(c), f"issued here, expires {c.not_after:%Y-%m-%d}",
                                _url(f"/certificates/{c.id}"), c.id))

    failed: dict[str, list[JobRun]] = {}
    for r in db.session.scalars(select(JobRun).where(JobRun.ok.is_(False), JobRun.started > since).order_by(JobRun.id)):
        failed.setdefault(r.kind, []).append(r)
    for kind, runs in failed.items():
        last = runs[-1]
        msg = (last.message or "failed")[:300]
        if len(runs) == 1:
            detail = msg
        else:
            detail = (f"failed {len(runs)} times, first {runs[0].started:%Y-%m-%d %H:%M} UTC, "
                      f"last {last.started:%Y-%m-%d %H:%M} UTC. Last message: {msg}")
        items.append(DigestItem("job-failed", kind, detail, _url("/")))
    return items


def _groups(items):
    return [(k, label, [i for i in items if i.kind == k]) for k, label in KIND_ORDER if any(i.kind == k for i in items)]


def render(items: list[DigestItem]) -> tuple[str, str, str]:
    ctx = {"items": items, "groups": _groups(items), "site_url": _url("/")}
    subject = f"certs: {len(items)} items need attention"
    env = current_app.jinja_env  # not render_template: the web nav context processor needs a request
    return subject, env.get_template("email/digest.txt").render(**ctx), env.get_template("email/digest.html").render(**ctx)


def _claim(day: date) -> DigestRun | None:
    """Insert today's row in a savepoint; None if another worker already has it."""
    try:
        with db.session.begin_nested():
            run = DigestRun(date=day, sent=False, items=0)
            db.session.add(run)
        db.session.commit()
        return run
    except IntegrityError:
        db.session.rollback()
        return None


def maybe_send_digest(now: datetime, *, force: bool = False, dry_run: bool = False):
    """`now` naive UTC. Returns the DigestRun written, None if skipped, or the rendered text for dry_run."""
    local = _local(now)
    if not force and local.hour < current_app.config["DIGEST_HOUR"]:
        return None
    day = local.date()
    if dry_run:
        return render(collect(now))[1]
    existing = db.session.scalar(select(DigestRun).where(DigestRun.date == day))
    if existing is not None and not force:
        return None
    run = existing or _claim(day)
    if run is None:
        return None  # lost the race: already sent
    _clear_recovered()
    items = collect(now)
    run.items = len(items)
    db.session.commit()  # persist the count before sending
    if items:
        subject, text, html = render(items)
        ok, reason = mailer.send(subject, text, html, current_app.config["ALERT_TO"])
        if ok:
            run.sent = True
            for i in items:
                if i.kind in ("threshold", "renewal-late", "untrusted"):
                    _log_alert(i.certificate_id, i.threshold, now)
            if any(i.kind == "threshold" for i in items):
                _log_all_due(items, now)
        else:
            # visible as a failed job_run (and reported in the next digest); not retried today
            db.session.add(JobRun(kind="digest", started=now, finished=now, ok=False, message=f"digest mail failed: {reason}"[:2000]))
    db.session.commit()
    return run


def _log_alert(cert_id: int, threshold: str, now: datetime) -> None:
    try:
        with db.session.begin_nested():
            db.session.add(AlertLog(certificate_id=cert_id, threshold=threshold, sent_on=now))
    except IntegrityError:
        pass


def _log_all_due(items, now):
    """Every due threshold of an alerted cert is marked sent, so 7 does not re-fire after 14 was reported."""
    certs = {i.certificate_id: db.session.get(Certificate, i.certificate_id) for i in items if i.kind == "threshold"}
    states = annotate(list(certs.values()), now)
    for cid, st in states.items():
        for t in st.due:
            _log_alert(cid, t, now)
