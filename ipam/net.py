"""Address maths on the stdlib `ipaddress` module (IPv4 only, design non-goal: IPv6)."""
import ipaddress
from typing import Iterator

IPv4Address = ipaddress.IPv4Address


def parse_host(text: str) -> IPv4Address:
    """A single IPv4 host; raises ValueError for anything else."""
    try:
        return ipaddress.IPv4Address(str(text).strip())
    except (ipaddress.AddressValueError, ValueError) as exc:
        raise ValueError(f"not a valid IPv4 address: {text!r}") from exc


def network(prefix: str) -> ipaddress.IPv4Network:
    return ipaddress.IPv4Network(prefix, strict=False)


def usable_hosts(prefix: str) -> Iterator[IPv4Address]:
    """Every assignable host: no network or broadcast address for prefixes shorter than /31."""
    net = network(prefix)
    if net.prefixlen >= 31:
        yield from net
    else:
        yield from net.hosts()


def usable_count(prefix: str) -> int:
    net = network(prefix)
    return net.num_addresses if net.prefixlen >= 31 else max(net.num_addresses - 2, 0)


def contains(prefix: str, host: str) -> bool:
    return parse_host(host) in network(prefix)


def containing_prefix(host: str, prefixes: list[str]) -> str | None:
    """The most specific prefix in `prefixes` that contains `host`."""
    ip = parse_host(host)
    best = None
    for p in prefixes:
        net = network(p)
        if ip in net and (best is None or net.prefixlen > best.prefixlen):
            best = net
    return str(best) if best else None


def vmid_hint(host: str) -> int:
    """The new-vm.md convention: third octet followed by the last octet padded to 3 digits
    (10.0.100.92 -> 100092, 10.0.10.15 -> 10015)."""
    o = parse_host(host).packed
    return int(f"{o[2]}{o[3]:03d}")


def utilisation(used: int, prefix: str) -> float:
    total = usable_count(prefix)
    return round(100.0 * used / total, 1) if total else 0.0


def host_int(host: str) -> int:
    return int(parse_host(host))


def with_length(host: str, prefix: str) -> str:
    """'10.0.100.92' + '10.0.100.0/23' -> '10.0.100.92/23'."""
    return f"{parse_host(host)}/{network(prefix).prefixlen}"


def normalise_mac(mac: str | None) -> str | None:
    if not mac:
        return None
    hexes = "".join(c for c in mac.lower() if c in "0123456789abcdef")
    if len(hexes) != 12:
        return None
    return ":".join(hexes[i:i + 2] for i in range(0, 12, 2))
