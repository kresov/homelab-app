"""Observations: raw discovery evidence, one row per (address, source). Never edited by hand."""
from datetime import datetime

from . import net
from .extensions import db
from .models import Observation, Prefix


def known(host: str, prefixes: list[str] | None = None) -> bool:
    """Inside one of the homelab's prefixes. Anything else (Docker bridges inside VMs, link-local, a guest's
    VPN address) isn't ours to track and would only clutter the queue."""
    if prefixes is None:
        prefixes = [p for (p,) in Prefix.query.with_entities(Prefix.prefix).all()]
    return net.containing_prefix(host, prefixes) is not None


def upsert(host: str, source: str, *, mac: str | None, detail: dict, now: datetime) -> Observation | None:
    """Record evidence for `host`; None (nothing stored) when it's outside every known prefix."""
    h = str(net.parse_host(host))
    if not known(h):
        return None
    o = Observation.query.filter_by(address=h, source=source).first()
    if o is None:
        o = Observation(address=h, source=source, first_seen=now)
        db.session.add(o)
    o.last_seen = now
    o.mac = net.normalise_mac(mac)
    o.detail = detail or {}
    return o
