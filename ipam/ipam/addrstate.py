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

    def seen_since(self, since: datetime) -> bool:
        return any(o.last_seen >= since for o in self.observations)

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
    """What discovery can actually see, loaded once per call.

    A prefix is *watched* when the sweep or ARP has reported anything inside it during the last 7 days. Only then
    can a claimed address there be called stale: a VLAN gw-3600 blocks the sweep from, with ARP not set up yet,
    would otherwise turn every documented address stale after a week."""

    def __init__(self, now: datetime):
        rows = Prefix.query.outerjoin(Vlan).all()
        self.prefixes = [p.prefix for p in rows]
        blind = [p.prefix for p in rows if not p.sweep_enabled or (p.vlan and p.vlan.vid in UNROUTED_VIDS)]
        recent = Observation.query.filter(Observation.source.in_(("sweep", "arp")),
                                          Observation.last_seen >= now - STALE_AFTER).all()
        self.watched = set()
        for o in recent:
            for p in self.prefixes:
                if net.contains(p, o.address) and not (o.source == "sweep" and p in blind):
                    self.watched.add(p)

    def checkable(self, host: str) -> bool:
        return any(net.contains(p, host) for p in self.watched)

    def known(self, host: str) -> bool:
        return any(net.contains(p, host) for p in self.prefixes)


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
    # discovery watches this prefix, or ARP / Proxmox have seen this very address
    info.verifiable = ctx.checkable(host) or any(o.source in ("arp", "proxmox") for o in obs)

    # --- conflicts ---------------------------------------------------------------------
    shared = info.triage is not None and info.triage.state == "shared"
    if len(claims) >= 2 and not all(c.role == "vip" for c in claims) and not shared:
        # (shared: Kreso marked the double claim as deliberate, e.g. proxmox-03 / esxi-03 taking turns on .13;
        # a MAC that matches neither claim below is still a conflict)
        owners = ", ".join(c.owner_name or f"{c.source} claim" for c in claims)
        info.reasons.append(f"claimed {len(claims)} times: {owners}")
    macs = {o.mac for o in recent if o.mac}
    if len(macs) > 1 and not shared:
        # (shared: the address moves between machines, so more than one MAC on it is expected, e.g. a keepalived
        # VIP on docker-01/02/03; the check below still flags a MAC that matches none of the documented ones)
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
        if info.state == "reserved" and not recent:
            # a hold that ran out on an address nobody uses: someone should release or extend it
            expired = [c.hold_until for c in claims if c.hold_until is not None and c.hold_until < now.date()]
            if expired and len(expired) == len(claims):
                info.state = "stale"
                info.reasons.append(f"hold expired on {max(expired).strftime('%d.%m.%Y')}"
                                    + ("" if info.last_seen else ", never seen on the network"))
                return info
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
    ctx = _Context(now)
    return {h: classify(h, claims.get(h, []), obs.get(h, []), triage.get(h), now, ctx)
            for h in sorted(set(claims) | set(obs), key=net.host_int)}


def info(host: str, now: datetime) -> AddrInfo:
    h = str(net.parse_host(host))
    i = net.host_int(h)
    claims, obs, triage = _load((i, i))
    return classify(h, claims.get(h, []), obs.get(h, []), triage.get(h), now, _Context(now))


def all_infos(now: datetime) -> list[AddrInfo]:
    claims, obs, triage = _load()
    ctx = _Context(now)
    # observed-only addresses outside every prefix (older rows from before observe.known) aren't tracked
    hosts = set(claims) | {h for h in obs if ctx.known(h)}
    return [classify(h, claims.get(h, []), obs.get(h, []), triage.get(h), now, ctx)
            for h in sorted(hosts, key=net.host_int)]


def queue(now: datetime, infos: list[AddrInfo] | None = None) -> dict[str, list[AddrInfo]]:
    out = {"conflict": [], "seen": [], "stale": [], "ignored": []}
    for i in infos if infos is not None else all_infos(now):
        if i.triage is not None and i.triage.state == "shared" and i.state != "conflict":
            out["ignored"].append(i)
        elif i.state == "conflict":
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
