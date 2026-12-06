"""Daily digest: one mail when the queue has something it didn't have at the last digest.

It lists everything that needs a human (conflicts, live-but-unclaimed, stale or expired reservations, held
deletions) and marks what's new since the last run. No mail on a day when nothing is new."""
from datetime import datetime
from html import escape

from flask import current_app

from . import addrstate, jobs, mailer
from .models import DocImport, JobRun

SECTIONS = [("conflict", "Conflicts"), ("seen", "Live, nobody claimed it"), ("stale", "Stale or expired")]


def _items(now: datetime) -> tuple[dict, dict | None]:
    q = addrstate.queue(now)
    imp = DocImport.query.order_by(DocImport.id.desc()).first()
    held = imp.stats.get("held") if imp is not None and imp.ok and imp.stats else None
    return {k: q[k] for k, _ in SECTIONS}, held


def _keys(items: dict, held: dict | None) -> set[str]:
    keys = {f"{state}:{i.host}" for state, infos in items.items() for i in infos}
    if held:
        keys.add(f"held:{held['count']}:{held['reason']}")
    return keys


def _previous_keys() -> set[str]:
    last = (JobRun.query.filter_by(kind="digest", ok=True).order_by(JobRun.id.desc()).first())
    return set((last.stats or {}).get("keys", [])) if last else set()


def render(items: dict, held: dict | None, new: set[str]) -> tuple[str, str, str]:
    site = current_app.config["SITE_URL"].rstrip("/")
    n_new = len(new)
    subject = f"ipam: {n_new} new item{'s' if n_new != 1 else ''} need a look"
    text, html = [f"{site}/queue", ""], [f'<p><a href="{site}/queue">Open the queue</a></p>']
    if held:
        text += [f"assets.md import held {held['count']} deletion(s): {held['reason']}. {site}/sources", ""]
        html.append(f'<p><b>assets.md import held {held["count"]} deletion(s)</b>: {escape(held["reason"])}. '
                    f'<a href="{site}/sources">Sources</a></p>')
    for state, title in SECTIONS:
        if not items[state]:
            continue
        text.append(f"{title} ({len(items[state])})")
        html.append(f"<h3>{escape(title)} ({len(items[state])})</h3><ul>")
        for i in items[state]:
            mark = " [new]" if f"{state}:{i.host}" in new else ""
            why = "; ".join(i.reasons) or (f"{i.mac or 'no MAC'}, {i.vendor or i.ptr or 'unknown'}")
            who = f" {i.owner_name}" if i.owner_name else ""
            text.append(f"- {i.host}{who}: {why}{mark}")
            html.append(f'<li><a href="{site}/addr/{i.host}">{i.host}</a>{escape(who)}: {escape(why)}'
                        f'{" <b>new</b>" if mark else ""}</li>')
        text.append("")
        html.append("</ul>")
    return subject, "\n".join(text), "".join(html)


def run(now: datetime, dry_run: bool = False, force: bool = False):
    """The `digest` job. `force` sends even with nothing new; `dry_run` returns the text without sending.
    Stats are built whole and assigned once: a JSON column doesn't see in-place changes."""
    with jobs.job_run("digest") as r:
        items, held = _items(now)
        keys = _keys(items, held)
        previous = _previous_keys()
        new = keys - previous
        stats = {"keys": sorted(keys), "items": len(keys), "new": len(new)}
        if not new and not force:
            r.stats = {**stats, "skipped": "nothing new"}
            return r
        subject, text, html = render(items, held, new)
        if dry_run:
            # a dry run mustn't use up "new": it records the previous keys, not the current ones
            r.stats = {**stats, "keys": sorted(previous), "dry_run": True, "subject": subject, "text": text}
            return r
        ok, reason = mailer.send(subject, text, html, current_app.config["ALERT_TO"])
        if not ok:
            raise RuntimeError(f"mail failed: {reason}")
        r.stats = {**stats, "sent": True}
    return r
