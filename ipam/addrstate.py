"""Address states and conflicts (design §6.4), computed from claims, observations and triage.

Nothing here is stored: every page and API call works it out fresh."""
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Literal

from . import net
from .models import IpAddress, Observation, Prefix, Triage, Vlan

RECENT = timedelta(hours=24)
STALE_AFTER = timedelta(days=7)
UNROUTED_VIDS = {190}  # iSCSI: no gw-3600 leg, the sweep can't reach it

State = Literal["documented", "reserved", "seen", "stale", "conflict", "free"]


@dataclass
class AddrInfo:
    host: str
    state: State = "free"
    claims: list[IpAddress] = field(default_factory=list)
    observations: list[Observation] = field(default_factory=list)
    triage: Triage | None = None
    reasons: list[str] = field(default_factory=list)
    verifiable: bool = True

    @property
    def owner_name(self) -> str:
        names = [c.owner_name for c in self.claims if c.owner_name]
        return " / ".join(dict.fromkeys(names))

    @property
    def mac(self) -> str | None:
        for o in sorted(self.observations, key=lambda o: o.last_seen, reverse=True):
            if o.mac:
                return o.mac
        for c in self.claims:
            if c.interface and c.interface.mac:
                return c.interface.mac
        return None

    @property
    def last_seen(self) -> datetime | None:
        return max((o.last_seen for o in self.observations), default=None)

    @property
    def ptr(self) -> str | None:
        for o in self.observations:
            if o.detail and o.detail.get("ptr"):
                return o.detail["ptr"]
        return None

    @property
    def vendor(self) -> str | None:
        for o in self.observations:
            if o.detail and o.detail.get("vendor"):
                return o.detail["vendor"]
        return None


class _Context:
    """Prefixes the sweep can't check, loaded once per call."""

    def __init__(self):
        rows = Prefix.query.outerjoin(Vlan).all()
        self.blind = [p.prefix for p in rows if not p.sweep_enabled or (p.vlan and p.vlan.vid in UNROUTED_VIDS)]

    def sweepable(self, host: str) -> bool:
        return not any(net.contains(p, host) for p in self.blind)


def _active_triage(t: Triage | None, now: datetime) -> Triage | None:
    if t is None:
        return None
    if t.until is not None and t.until < now.date():
        return None
    return t


def classify(host: str, claims: list[IpAddress], obs: list[Observation], triage: Triage | None,
             now: datetime, ctx: _Context) -> AddrInfo:
    info = AddrInfo(host=host, claims=claims, observations=obs, triage=_active_triage(triage, now))
    recent = [o for o in obs if now - o.last_seen <= RECENT]
    # the sweep can't see this address, but ARP or Proxmox might still have seen it
    info.verifiable = ctx.sweepable(host) or any(o.source in ("arp", "proxmox") for o in obs)

    # --- conflicts ---------------------------------------------------------------------
    if len(claims) >= 2 and not all(c.role == "vip" for c in claims):
        owners = ", ".join(c.owner_name or f"{c.source} claim" for c in claims)
        info.reasons.append(f"claimed {len(claims)} times: {owners}")
    macs = {o.mac for o in recent if o.mac}
    if len(macs) > 1:
        info.reasons.append(f"seen with {len(macs)} different MACs: {', '.join(sorted(macs))}")
    claimed_macs = {c.interface.mac for c in claims if c.interface and c.interface.mac}
    if claimed_macs and macs and not macs & claimed_macs:
        info.reasons.append(f"MAC on the network ({', '.join(sorted(macs))}) isn't the documented "
                            f"{', '.join(sorted(claimed_macs))}")
    if info.reasons:
        info.state = "conflict"
        return info

    # --- claimed -----------------------------------------------------------------------
    if claims:
        info.state = "documented" if any(c.source == "docs" for c in claims) else "reserved"
        last = info.last_seen
        oldest_claim = min(c.created for c in claims)
        if (info.verifiable and (last is None or now - last > STALE_AFTER)
                and now - oldest_claim > STALE_AFTER):
            info.state = "stale"
            info.reasons.append("not seen for 7 days" if last else "never seen on the network")
        return info

    # --- unclaimed ---------------------------------------------------------------------
    if recent:
        info.state = "seen"
    return info


def _load(hosts_filter=None):
    claims, obs = defaultdict(list), defaultdict(list)
    q = IpAddress.query
    if hosts_filter is not None:
        lo, hi = hosts_filter
        q = q.filter(IpAddress.host_int >= lo, IpAddress.host_int <= hi)
    for c in q.all():
        claims[c.host].append(c)
    for o in Observation.query.all():
        if hosts_filter is None or hosts_filter[0] <= net.host_int(o.address) <= hosts_filter[1]:
            obs[o.address].append(o)
    triage = {t.address: t for t in Triage.query.all()}
    return claims, obs, triage


def prefix_map(prefix: str, now: datetime) -> dict[str, AddrInfo]:
    """Claimed or observed hosts inside `prefix` (free hosts aren't listed)."""
    n = net.network(prefix)
    claims, obs, triage = _load((int(n.network_address), int(n.broadcast_address)))
    ctx = _Context()
    return {h: classify(h, claims.get(h, []), obs.get(h, []), triage.get(h), now, ctx)
            for h in sorted(set(claims) | set(obs), key=net.host_int)}


def info(host: str, now: datetime) -> AddrInfo:
    h = str(net.parse_host(host))
    i = net.host_int(h)
    claims, obs, triage = _load((i, i))
    return classify(h, claims.get(h, []), obs.get(h, []), triage.get(h), now, _Context())


def all_infos(now: datetime) -> list[AddrInfo]:
    claims, obs, triage = _load()
    ctx = _Context()
    return [classify(h, claims.get(h, []), obs.get(h, []), triage.get(h), now, ctx)
            for h in sorted(set(claims) | set(obs), key=net.host_int)]


def queue(now: datetime, infos: list[AddrInfo] | None = None) -> dict[str, list[AddrInfo]]:
    out = {"conflict": [], "seen": [], "stale": [], "ignored": []}
    for i in infos if infos is not None else all_infos(now):
        if i.state == "conflict":
            out["conflict"].append(i)
        elif i.state == "stale":
            out["stale"].append(i)
        elif i.state == "seen":
            if i.triage is None:
                out["seen"].append(i)
            elif i.triage.state == "ignored":
                out["ignored"].append(i)
            # dhcp-expected: hidden
    return out
