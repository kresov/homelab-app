"""gw-3600 ARP collector (design §6.5): IP -> MAC for live hosts on every VLAN.

Gaia REST API: POST {GAIA_URL}/gaia_api/login, then the ARP command, then logout. The role
feature is `arp (REST API)` / clish `expert_api_arp` (read). The exact command name wasn't
confirmed while building (2026-12-06), so it's GAIA_ARP_COMMAND (default `show-arp`) and the
response is read loosely: any list of objects with an IPv4 and a MAC field counts.
Check the real name at deploy: `https://10.0.100.1/gaia_api/` or `mgmt_cli -h` with
`--context gaia_api`. If the Gaia API has no ARP read on this version, fall back to clish
`show arp dynamic all` over SSH and feed parse_clish()."""
import re

import requests
import urllib3
from flask import current_app

from . import jobs, net, observe, oui
from .extensions import db
from .models import utcnow

IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
MAC_RE = re.compile(r"\b([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\b")


def parse_clish(text: str) -> list[tuple[str, str, str | None]]:
    """Rows of `show arp dynamic all`: 'IP Address  Mac Address  Interface'. Incomplete rows are skipped."""
    out = []
    for line in text.splitlines():
        ip, mac = IP_RE.search(line), MAC_RE.search(line)
        if not ip or not mac:
            continue
        rest = line[mac.end():].split()
        out.append((ip.group(1), net.normalise_mac(mac.group(1)), rest[0] if rest else None))
    return out


def _walk(obj, out):
    if isinstance(obj, dict):
        ip = next((v for k, v in obj.items() if isinstance(v, str) and ("ip" in k.lower() or k == "address")
                   and IP_RE.fullmatch(v)), None)
        mac = next((v for k, v in obj.items() if isinstance(v, str) and ("mac" in k.lower() or "hw" in k.lower())
                    and MAC_RE.fullmatch(v)), None)
        if ip and mac:
            iface = obj.get("interface") or obj.get("iface") or obj.get("device")
            out.append((ip, net.normalise_mac(mac), iface if isinstance(iface, str) else None))
            return
        for v in obj.values():
            _walk(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _walk(v, out)


def parse_gaia(body) -> list[tuple[str, str, str | None]]:
    out = []
    _walk(body, out)
    return out


def fetch_gaia(cfg) -> list[tuple[str, str, str | None]]:
    base = cfg["GAIA_URL"].rstrip("/") + "/gaia_api"
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)  # gw-3600's own self-signed cert
    s = requests.Session()
    s.verify = False
    r = s.post(f"{base}/login", json={"user": cfg["GAIA_USER"], "password": cfg["GAIA_PASSWORD"]}, timeout=15)
    if r.status_code != 200 or "sid" not in r.json():
        raise RuntimeError(f"Gaia login failed ({r.status_code})")
    s.headers["X-chkp-sid"] = r.json()["sid"]
    try:
        cmd = cfg.get("GAIA_ARP_COMMAND") or "show-arp"
        r = s.post(f"{base}/{cmd}", json={}, timeout=15)
        if r.status_code != 200:
            raise RuntimeError(f"Gaia {cmd} returned {r.status_code}: {r.text[:200]}")
        return parse_gaia(r.json())
    finally:
        try:
            s.post(f"{base}/logout", json={}, timeout=5)
        except requests.RequestException:
            pass


def collect():
    cfg = current_app.config
    with jobs.job_run("arp") as run:
        if not cfg.get("GAIA_PASSWORD"):
            run.stats = {"skipped": "not configured"}
            return run
        entries = fetch_gaia(cfg)
        now = utcnow()
        n = 0
        for ip, mac, iface in entries:
            try:
                net.parse_host(ip)
            except ValueError:
                continue
            observe.upsert(ip, "arp", mac=mac, now=now, detail={"interface": iface, "vendor": oui.vendor(mac)})
            n += 1
        db.session.commit()
        run.stats = {"entries": n}
    return run
