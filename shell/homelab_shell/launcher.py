"""The dashboard's launcher: every web UI in the homelab, with a live up/down check.

Moved here from the old `dashboard` stack (homelab-docker `dashboard/app`). The app list is plain data; there is no
database. One background thread per process probes every app's URL once a minute and keeps the result in memory;
the page reads it from /shell/api/status. Run gunicorn with one worker (threads for concurrency), so there is one
checker, not one per worker.
"""
import ssl
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

SECTIONS = [
    ("mine", "My apps"),
    ("media", "Media"),
    ("monitoring", "Monitoring & logs"),
    ("platform", "Platform"),
    ("network", "Network & security"),
    ("lab", "Lab targets"),
]

# id:    stable key, used for pins and status (keep it unchanged once set)
# logo:  filename in static/icons/, or None for an initials tile ("icon" on "color")
# net:   where it lives, shown as a small tag
# probe: optional; a different URL to check, or False to skip the check
APPS = [
    # My apps
    {"id": "rss", "name": "RSS", "sub": "Red Shirt Security books", "icon": "RSS", "color": "#d62a2f", "logo": None, "url": "https://rss.home.vinscak.net", "sec": "mine", "net": "VLAN 100"},
    {"id": "nogosmet", "name": "Nogosmet", "sub": "Football stats", "icon": "NG", "color": "#2f7d4f", "logo": None, "url": "https://nogosmet.vinscak.net", "sec": "mine", "net": "DMZ"},
    {"id": "homeassistant", "name": "Home Assistant", "sub": "Home automation", "icon": "HA", "logo": "homeassistant.svg", "url": "https://homeassistant.home.vinscak.net", "sec": "mine", "net": "VLAN 100"},
    {"id": "openwebui", "name": "Open WebUI", "sub": "Local LLM chat", "icon": "OW", "logo": "open-webui.svg", "url": "http://openwebui.home.vinscak.net:8080", "sec": "mine", "net": "VLAN 100"},
    {"id": "openclaw", "name": "OpenClaw", "sub": "AI agent", "icon": "OC", "logo": "openclaw.svg", "url": "https://openclaw.home.vinscak.net", "sec": "mine", "net": "VLAN 90"},
    {"id": "n8n", "name": "n8n", "sub": "Workflow automation", "icon": "n8n", "logo": "n8n.svg", "url": "https://n8n.home.vinscak.net", "sec": "mine", "net": "VLAN 100"},
    {"id": "vinscak", "name": "vinscak.net", "sub": "Public website", "icon": "VN", "color": "#4a5a73", "logo": None, "url": "https://www.vinscak.net", "sec": "mine", "net": "DMZ"},
    {"id": "redshirt", "name": "redshirtsecurity.hr", "sub": "Company website", "icon": "RS", "color": "#b8322f", "logo": None, "url": "https://www.redshirtsecurity.hr", "sec": "mine", "net": "DMZ"},

    # Media
    {"id": "plex", "name": "Plex", "sub": "Media server", "icon": "PX", "logo": "plex.svg", "url": "https://plex.vinscak.net", "sec": "media", "net": "DMZ"},
    {"id": "sonarr", "name": "Sonarr", "sub": "TV shows", "icon": "SO", "logo": "sonarr.svg", "url": "https://sonarr.home.vinscak.net", "sec": "media", "net": "VLAN 100"},
    {"id": "radarr", "name": "Radarr", "sub": "Movies", "icon": "RA", "logo": "radarr.svg", "url": "https://radarr.home.vinscak.net", "sec": "media", "net": "VLAN 100"},
    {"id": "prowlarr", "name": "Prowlarr", "sub": "Indexers", "icon": "PR", "logo": "prowlarr.svg", "url": "https://prowlarr.home.vinscak.net", "sec": "media", "net": "VLAN 100"},
    {"id": "bazarr", "name": "Bazarr", "sub": "Subtitles", "icon": "BZ", "logo": "bazarr.svg", "url": "https://bazarr.home.vinscak.net", "sec": "media", "net": "VLAN 100"},
    {"id": "qbittorrent", "name": "qBittorrent", "sub": "Torrent downloads", "icon": "qB", "logo": "qbittorrent.svg", "url": "https://qbittorrent.home.vinscak.net", "sec": "media", "net": "VLAN 100"},
    {"id": "sabnzbd", "name": "SABnzbd", "sub": "Usenet downloads", "icon": "SB", "logo": "sabnzbd.svg", "url": "https://sabnzbd.home.vinscak.net", "sec": "media", "net": "VLAN 100"},
    {"id": "tautulli", "name": "Tautulli", "sub": "Plex statistics", "icon": "TT", "logo": "tautulli.svg", "url": "https://tautulli.home.vinscak.net", "sec": "media", "net": "VLAN 100"},

    # Monitoring & logs
    {"id": "grafana", "name": "Grafana", "sub": "Metrics dashboards", "icon": "GF", "logo": "grafana.svg", "url": "https://grafana.home.vinscak.net", "sec": "monitoring", "net": "VLAN 100"},
    {"id": "uptime", "name": "Uptime Kuma", "sub": "Uptime monitoring", "icon": "UK", "logo": "uptime-kuma.svg", "url": "https://uptime.home.vinscak.net", "sec": "monitoring", "net": "VLAN 100"},
    {"id": "graylog", "name": "Graylog", "sub": "Log management", "icon": "GL", "logo": "graylog.svg", "url": "https://graylog.home.vinscak.net", "sec": "monitoring", "net": "VLAN 100"},
    {"id": "wazuh", "name": "Wazuh", "sub": "SIEM", "icon": "WZ", "logo": "wazuh.svg", "url": "https://wazuh.home.vinscak.net", "sec": "monitoring", "net": "VLAN 100"},
    {"id": "kibana", "name": "Kibana", "sub": "Elastic stack", "icon": "KB", "logo": "kibana.svg", "url": "https://elk.home.vinscak.net", "sec": "monitoring", "net": "VLAN 100"},

    # Platform
    {"id": "proxmox-01", "name": "proxmox-01", "sub": "Hypervisor", "icon": "P1", "logo": "proxmox.svg", "url": "https://proxmox-01.home.vinscak.net:8006", "sec": "platform", "net": "VLAN 10"},
    {"id": "proxmox-02", "name": "proxmox-02", "sub": "Hypervisor", "icon": "P2", "logo": "proxmox.svg", "url": "https://proxmox-02.home.vinscak.net:8006", "sec": "platform", "net": "VLAN 10"},
    {"id": "proxmox-03", "name": "proxmox-03", "sub": "Hypervisor", "icon": "P3", "logo": "proxmox.svg", "url": "https://proxmox-03.home.vinscak.net:8006", "sec": "platform", "net": "VLAN 10"},
    {"id": "pbs", "name": "Backup", "sub": "Proxmox Backup Server", "icon": "BK", "logo": "proxmox.svg", "url": "https://backup.home.vinscak.net:8007", "sec": "platform", "net": "VLAN 10"},
    {"id": "pdm", "name": "Manager", "sub": "Proxmox Datacenter Manager", "icon": "PDM", "logo": "proxmox.svg", "url": "https://manager.home.vinscak.net:8443", "sec": "platform", "net": "VLAN 10"},
    {"id": "portainer-int", "name": "Portainer", "sub": "Internal Swarm", "icon": "PI", "logo": "portainer.svg", "url": "https://portainer.home.vinscak.net", "sec": "platform", "net": "VLAN 100"},
    # the DMZ admin UIs moved behind internal Traefik in the DMZ edge redesign (proxy-int/dynamic/dmz-admin.yml)
    {"id": "portainer-dmz", "name": "Portainer", "sub": "DMZ Swarm", "icon": "PD", "logo": "portainer.svg", "url": "https://portainer-dmz.home.vinscak.net", "sec": "platform", "net": "DMZ"},
    {"id": "traefik-int", "name": "Traefik", "sub": "Internal proxy", "icon": "TI", "logo": "traefikproxy.svg", "url": "https://traefik.home.vinscak.net", "sec": "platform", "net": "VLAN 100"},
    {"id": "traefik-dmz", "name": "Traefik", "sub": "DMZ proxy", "icon": "TD", "logo": "traefikproxy.svg", "url": "https://traefik-dmz.home.vinscak.net", "sec": "platform", "net": "DMZ"},
    {"id": "semaphore", "name": "Semaphore", "sub": "Ansible runs", "icon": "SM", "logo": "semaphore.svg", "url": "https://semaphore.home.vinscak.net", "sec": "platform", "net": "VLAN 100"},
    {"id": "authentik", "name": "Authentik", "sub": "Identity / SSO", "icon": "AK", "logo": "authentik.svg", "url": "https://authentik.home.vinscak.net", "sec": "platform", "net": "VLAN 100"},
    {"id": "nas", "name": "Synology NAS", "sub": "Storage", "icon": "NAS", "logo": "synology.svg", "url": "https://nas.home.vinscak.net:5001", "sec": "platform", "net": "VLAN 100"},

    # Network & security
    {"id": "gw-3600", "name": "gw-3600", "sub": "Core firewall", "icon": "FW", "logo": "checkpoint.svg", "url": "https://gw-3600.home.vinscak.net", "sec": "network", "net": "VLAN 10"},
    {"id": "gw-1595", "name": "gw-1595", "sub": "WAN primary, HT fibre", "icon": "95", "logo": "checkpoint.svg", "url": "https://gw-1595.home.vinscak.net:4434", "sec": "network", "net": "WAN"},
    {"id": "gw-1575", "name": "gw-1575", "sub": "WAN backup, HT 5G", "icon": "75", "logo": "checkpoint.svg", "url": "https://gw-1575.home.vinscak.net:4434", "sec": "network", "net": "WAN"},
    {"id": "sms-01", "name": "sms-01", "sub": "Gaia portal", "icon": "M1", "logo": "checkpoint.svg", "url": "https://sms-01.home.vinscak.net", "sec": "network", "net": "VLAN 10"},
    {"id": "sms-01-sc", "name": "SmartConsole", "sub": "sms-01 web console", "icon": "SC", "logo": "checkpoint.svg", "url": "https://sms-01.home.vinscak.net/smartconsole", "sec": "network", "net": "VLAN 10"},
    {"id": "sms-02", "name": "sms-02", "sub": "Gaia portal", "icon": "M2", "logo": "checkpoint.svg", "url": "https://sms-02.home.vinscak.net", "sec": "network", "net": "VLAN 10"},
    {"id": "unifi", "name": "UniFi", "sub": "Wi-Fi controller", "icon": "UF", "logo": "ubiquiti.svg", "url": "https://unifi.home.vinscak.net:11443", "sec": "network", "net": "VLAN 10"},
    {"id": "pihole", "name": "Pi-hole", "sub": "DNS and ad blocking", "icon": "PH", "logo": "pihole.svg", "url": "https://pihole.home.vinscak.net/admin/", "sec": "network", "net": "VLAN 100"},
    {"id": "dns-01", "name": "dns-01", "sub": "Technitium, not in prod", "icon": "T1", "logo": "technitium.svg", "url": "https://dns-01.home.vinscak.net:53443/", "sec": "network", "net": "VLAN 101"},
    {"id": "dns-02", "name": "dns-02", "sub": "Technitium, not in prod", "icon": "T2", "logo": "technitium.svg", "url": "https://dns-02.home.vinscak.net:53443/", "sec": "network", "net": "VLAN 101"},
    {"id": "guacamole", "name": "Guacamole", "sub": "surf-01 remote desktop", "icon": "GC", "logo": "apacheguacamole.svg", "url": "http://surf-01.home.vinscak.net:8080/guacamole/", "sec": "network", "net": "VLAN 100"},
    {"id": "boundary", "name": "Boundary", "sub": "surf-01 access broker", "icon": "BD", "logo": "hashicorp.svg", "url": "https://surf-01.home.vinscak.net:9200/", "sec": "network", "net": "VLAN 100"},
    {"id": "openspeedtest", "name": "OpenSpeedTest", "sub": "LAN speed test", "icon": "OS", "color": "#2b7bb9", "logo": None, "url": "https://openspeedtest.home.vinscak.net", "sec": "network", "net": "VLAN 100"},
    {"id": "librespeed", "name": "LibreSpeed", "sub": "LAN speed test", "icon": "LS", "color": "#3a8f5c", "logo": None, "url": "https://librespeed.home.vinscak.net", "sec": "network", "net": "VLAN 100"},

    # Lab targets
    {"id": "dvwa", "name": "DVWA", "sub": "Vulnerable web app", "icon": "WA", "color": "#a3483c", "logo": None, "url": "https://dvwa.vinscak.net", "sec": "lab", "net": "DMZ"},
    {"id": "dvwp", "name": "DVWP", "sub": "Vulnerable WordPress", "icon": "WP", "logo": "wordpress.svg", "url": "https://dvwp.vinscak.net", "sec": "lab", "net": "DMZ"},
    {"id": "juiceshop", "name": "Juice Shop", "sub": "OWASP vulnerable shop", "icon": "JS", "logo": "owasp.svg", "url": "https://juiceshop.vinscak.net", "sec": "lab", "net": "DMZ"},
    {"id": "crm", "name": "CRM", "sub": "Lab bank CRM site", "icon": "CRM", "color": "#5b6b8c", "logo": None, "url": "https://crm.home.vinscak.net", "sec": "lab", "net": "VLAN 100"},
]


def sections() -> list[dict]:
    """SECTIONS with their apps, for the template."""
    return [{"key": key, "label": label, "apps": [a for a in APPS if a["sec"] == key]} for key, label in SECTIONS]


# ---- status checker ---------------------------------------------------------

PROBE_EVERY = 60      # seconds between rounds
PROBE_TIMEOUT = 6     # seconds per request
DOWN_CODES = {502, 503, 504}  # what Traefik answers when the backend is gone
TRAEFIK_NO_ROUTE = b"404 page not found"  # Traefik's own page when no router matches

_ctx = ssl.create_default_context()
_ctx.check_hostname = False
_ctx.verify_mode = ssl.CERT_NONE  # many consoles use self-signed certs
_opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=_ctx))

_status: dict = {}
_status_lock = threading.Lock()
_last_round = 0.0
_started = False
_start_lock = threading.Lock()


def probe(a: dict, opener=None) -> tuple[str, dict]:
    """(id, {state: up|down|unknown, ms, code}) for one app."""
    target = a.get("probe", a["url"])
    if target is False:
        return a["id"], {"state": "unknown", "ms": None, "code": None}
    req = urllib.request.Request(target, headers={"User-Agent": "homelab-shell/1"})
    t0 = time.monotonic()
    body = b""
    try:
        with (opener or _opener).open(req, timeout=PROBE_TIMEOUT) as r:
            r.read(256)
            code = r.status
    except urllib.error.HTTPError as e:
        code = e.code  # 401/403 etc. still mean something answered
        try:
            body = e.read(64)
        except Exception:
            pass
    except Exception:
        return a["id"], {"state": "down", "ms": None, "code": None}
    ms = int((time.monotonic() - t0) * 1000)
    down = code in DOWN_CODES or (code == 404 and body.startswith(TRAEFIK_NO_ROUTE))
    return a["id"], {"state": "down" if down else "up", "ms": ms, "code": code}


def _checker():
    global _last_round
    with ThreadPoolExecutor(max_workers=12) as pool:
        while True:
            results = dict(pool.map(probe, APPS))
            with _status_lock:
                _status.update(results)
                _last_round = time.time()
            time.sleep(PROBE_EVERY)


def ensure_checker():
    """Start the checker thread once per process (the app factory calls this unless TESTING)."""
    global _started
    with _start_lock:
        if not _started:
            threading.Thread(target=_checker, name="status-checker", daemon=True).start()
            _started = True


def status() -> dict:
    with _status_lock:
        return {"checked": _last_round, "every": PROBE_EVERY, "apps": dict(_status)}
