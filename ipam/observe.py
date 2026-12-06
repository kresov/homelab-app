"""Observations: raw discovery evidence, one row per (address, source). Never edited by hand."""
from datetime import datetime

from . import net
from .extensions import db
from .models import Observation


def upsert(host: str, source: str, *, mac: str | None, detail: dict, now: datetime) -> Observation:
    h = str(net.parse_host(host))
    o = Observation.query.filter_by(address=h, source=source).first()
    if o is None:
        o = Observation(address=h, source=source, first_seen=now)
        db.session.add(o)
    o.last_seen = now
    o.mac = net.normalise_mac(mac)
    o.detail = detail or {}
    return o
