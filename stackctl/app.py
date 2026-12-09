import os
import re
import ssl
import json
import time
import socket
import threading
import subprocess
import http.client
import urllib.request
from collections import Counter
from urllib.parse import urlsplit, quote
from concurrent.futures import ThreadPoolExecutor

import yaml
from flask import Flask, jsonify, request, render_template, url_for
from werkzeug.middleware.proxy_fix import ProxyFix

app = Flask(__name__)
# Served under /docker by the homelab shell's proxy: trust its X-Forwarded-* headers
# (Prefix becomes SCRIPT_NAME, so url_for and request.script_root carry /docker).
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

CONFIGS_ROOT = "/mnt/docker/configs"
STATE_FILE = "/data/state.json"
DMZ_CERT_PATH = "/certs/dmz"

CLUSTERS = {
    "internal": {
        "label": "docker-internal",
        "env": {},
    },
    "dmz": {
        "label": "docker-dmz",
        "env": {
            "DOCKER_HOST": os.environ.get("DMZ_DOCKER_HOST", "tcp://10.0.200.40:2376"),
            "DOCKER_TLS_VERIFY": "1",
            "DOCKER_CERT_PATH": DMZ_CERT_PATH,
        },
    },
}

NODE_IPS = {
    "internal": {
        "docker-01": "10.0.100.41",
        "docker-02": "10.0.100.42",
        "docker-03": "10.0.100.43",
    },
    "dmz": {
        "docker-dmz-01": "10.0.200.41",
        "docker-dmz-02": "10.0.200.42",
        "docker-dmz-03": "10.0.200.43",
    },
}

# Stack/service names go straight into docker CLI argv. No shell is involved, but
# a name starting with "-" would still be parsed as a flag, so whitelist the shape.
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")

# "1/1", "0/3", "1/1 (max 1 per node)", "0/1 (1/1 completed)" -- only the
# leading running/desired pair matters.
REPLICAS_RE = re.compile(r"^\s*(\d+)/(\d+)")

# `docker service scale` only works on replicated (or replicated-job) services —
# it errors out on global-mode ones (alloy/cadvisor/node-exporter style). There's
# no "scale a global service to 0" concept in Swarm, so global services are
# stopped/started instead via an unsatisfiable placement constraint, which forces
# zero eligible nodes without removing the service. Compose files don't set this
# constraint, so a plain `docker stack deploy` also clears it as a side effect.
STOP_CONSTRAINT = "node.hostname==__stopped__"

_cpu_cache = {}
_state_lock = threading.Lock()

# Per-container CPU counters from cAdvisor, for turning the cumulative
# container_cpu_usage_seconds_total into a rate between polls:
# (cluster, node) -> {container_id: (ts, cpu_seconds, last_rate_pct)}
_ctr_cpu_cache = {}
_ctr_cpu_lock = threading.Lock()
# Two browsers polling a few seconds apart would otherwise make the rate jump
# around on tiny deltas; below this gap the last computed rate is reused.
CPU_MIN_INTERVAL_S = 3.0

CADVISOR_PORT = 8080
SWARM_SVC_LABEL = "container_label_com_docker_swarm_service_name"
PROM_LINE_RE = re.compile(r"^([a-zA-Z_:][a-zA-Z0-9_:]*)\{(.*)\}\s+(\S+)(?:\s+(\d+))?\s*$")
PROM_LABEL_RE = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"')
# cgroup v2 + systemd driver: "/system.slice/docker-<64 hex>.scope"
DOCKER_SCOPE_RE = re.compile(r"/docker-([0-9a-f]{64})\.scope$")

# When cAdvisor's docker factory isn't registered (it needs the containerd
# socket mounted), its series carry only the cgroup id, no Swarm labels. Map
# container id -> service name ourselves from Swarm task data instead:
# cluster -> {"at": ts, "map": {container_id: service_name}}
_cid_map = {}
_cid_lock = threading.Lock()
CID_MAP_MIN_REFRESH_S = 20

# Traefik file-provider configs per cluster (relative to CONFIGS_ROOT). Backend
# URLs there name the Swarm service directly, e.g. http://monitoring_grafana:3000.
TRAEFIK_DYNAMIC_DIRS = {"internal": "proxy-int/dynamic", "dmz": "proxy-ext/dynamic"}
HOST_RULE_RE = re.compile(r"Host\(\s*`([^`]+)`\s*\)")
PATH_RULE_RE = re.compile(r"PathPrefix\(\s*`([^`]+)`\s*\)")
_traefik_cache = {}  # cluster -> (mtimes_signature, routes)
_traefik_lock = threading.Lock()

# Short server-side cache shared by every open tab, so N tabs don't cost N
# times as much. Concurrent requests for the same key wait for one fetch.
# Usage is just under the UI's 20s poll so each poll gets fresh numbers.
TTL_STACKS = 5
TTL_NODES = 5
TTL_USAGE = 15
_cache = {}          # key -> (ts, value)
_cache_locks = {}    # key -> Lock (single-flight per key)
_cache_guard = threading.Lock()


def cached(key, ttl, fn):
    with _cache_guard:
        lock = _cache_locks.setdefault(key, threading.Lock())
    with lock:
        hit = _cache.get(key)
        if hit and time.time() - hit[0] < ttl:
            return hit[1]
        value = fn()
        _cache[key] = (time.time(), value)
        return value


def invalidate(cluster):
    """Drop cached stack/port data for a cluster after an action, so the
    UI's immediate re-poll shows the change instead of a 5s-old snapshot."""
    with _cache_guard:
        for key in list(_cache):
            if key[0] == "stacks" and key[1] == cluster:
                _cache.pop(key, None)


# ---------- Docker Engine API (read-only polling path) ----------
# Polling reads go straight to the Engine API instead of spawning the docker
# CLI (a Go binary: ~50-100ms CPU per start, plus a TLS handshake for the DMZ).
# Actions (scale/update/deploy/rm) still use the CLI: they're rare, and
# `stack deploy` needs the CLI's compose handling anyway.
DOCKER_SOCK = "/var/run/docker.sock"
_dmz_ssl_ctx = None


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self._path)
        self.sock = s


def _dmz_ssl():
    """mTLS context matching the CLI's DOCKER_TLS_VERIFY=1 setup: verify the
    daemon against our CA and present our client cert."""
    global _dmz_ssl_ctx
    if _dmz_ssl_ctx is None:
        ctx = ssl.create_default_context(cafile=os.path.join(DMZ_CERT_PATH, "ca.pem"))
        ctx.load_cert_chain(os.path.join(DMZ_CERT_PATH, "cert.pem"), os.path.join(DMZ_CERT_PATH, "key.pem"))
        _dmz_ssl_ctx = ctx
    return _dmz_ssl_ctx


def docker_api(cluster, path, timeout=10, host=None):
    """GET `path` from a cluster's Engine API. `host` ("tcp://ip:2376")
    targets one specific DMZ node. Returns (data, None) or (None, error)."""
    label = CLUSTERS[cluster]["label"]
    try:
        if cluster == "internal" and not host:
            conn = _UnixHTTPConnection(DOCKER_SOCK, timeout)
        else:
            u = urlsplit((host or CLUSTERS[cluster]["env"]["DOCKER_HOST"]).replace("tcp://", "https://", 1))
            conn = http.client.HTTPSConnection(u.hostname, u.port or 2376, timeout=timeout, context=_dmz_ssl())
        try:
            conn.request("GET", path)
            resp = conn.getresponse()
            body = resp.read()
        finally:
            conn.close()
    except socket.timeout:
        return None, f"timed out talking to {label}"
    except (OSError, http.client.HTTPException) as e:
        return None, f"{label}: {e}"
    if resp.status >= 400:
        try:
            msg = json.loads(body).get("message")
        except (ValueError, AttributeError):
            msg = body[:200].decode(errors="replace")
        return None, f"{label}: {msg or resp.status}"
    try:
        return json.loads(body), None
    except ValueError as e:
        return None, f"{label}: bad JSON from docker ({e})"


def api_filters(**filters):
    return "?filters=" + quote(json.dumps({k: v if isinstance(v, list) else [v] for k, v in filters.items()}))


def swarm_snapshot(cluster):
    """Services (with running/desired counts), running-desired tasks and nodes
    in three parallel API calls. Returns ((services, err), (tasks, err),
    (nodes, err))."""
    with ThreadPoolExecutor(max_workers=3) as pool:
        fs = pool.submit(docker_api, cluster, "/services?status=true")
        ft = pool.submit(docker_api, cluster, "/tasks" + api_filters(**{"desired-state": "running"}))
        fn = pool.submit(docker_api, cluster, "/nodes")
        return fs.result(), ft.result(), fn.result()


def service_row(svc, running_by_id):
    """API service object -> the row shape the UI used to get from `docker
    service ls` (Name, Mode, Replicas, Image) plus Running/Desired."""
    spec = svc.get("Spec") or {}
    mode = spec.get("Mode") or {}
    if "Global" in mode:
        m = "global"
    elif "ReplicatedJob" in mode:
        m = "replicated-job"
    elif "GlobalJob" in mode:
        m = "global-job"
    else:
        m = "replicated"
    status = svc.get("ServiceStatus") or {}
    # Count running tasks ourselves: ServiceStatus.RunningTasks keeps counting tasks on a node
    # that went Down (their last report was "running"), so a dead node showed services as 2/1.
    # running_by_id is None only when /tasks failed; then fall back to Swarm's count.
    running = running_by_id.get(svc.get("ID"), 0) if running_by_id is not None else status.get("RunningTasks")
    desired = status.get("DesiredTasks")
    if running is None:
        running = 0
    if desired is None:
        desired = (mode.get("Replicated") or {}).get("Replicas", running)
    return {
        "ID": svc.get("ID"),
        "Name": spec.get("Name", ""),
        "Mode": m,
        "Replicas": f"{running}/{desired}",
        "Running": running,
        "Desired": desired,
        "Image": ((spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}).get("Image", ""),
    }


def node_row(n):
    """API node object -> the `docker node ls` fields the UI reads."""
    ms = n.get("ManagerStatus") or {}
    return {
        "ID": n.get("ID"),
        "Hostname": (n.get("Description") or {}).get("Hostname", ""),
        "Status": ((n.get("Status") or {}).get("State") or "").capitalize(),
        "Availability": ((n.get("Spec") or {}).get("Availability") or "").capitalize(),
        "ManagerStatus": "Leader" if ms.get("Leader") else (ms.get("Reachability") or "").capitalize(),
    }


def container_stats(cluster, host, timeout=10):
    """Per-container CPU/memory on one node via the Engine API -- the
    equivalent of `docker stats --no-stream`. Returns ([{service, cpu, mem,
    mem_pct}], None) or (None, error). CPU is % of one core."""
    ctrs, err = docker_api(cluster, "/containers/json", timeout=6, host=host)
    if ctrs is None:
        return None, err

    def one(c):
        # stream=false makes the daemon take two samples ~1s apart, so
        # precpu_stats is populated and a rate can be computed.
        st, _ = docker_api(cluster, f"/containers/{c['Id']}/stats?stream=false", timeout=timeout, host=host)
        if not st:
            return None
        cpu = None
        cs, pcs = st.get("cpu_stats") or {}, st.get("precpu_stats") or {}
        try:
            d_cpu = cs["cpu_usage"]["total_usage"] - pcs["cpu_usage"]["total_usage"]
            d_sys = cs["system_cpu_usage"] - pcs["system_cpu_usage"]
            ncpu = cs.get("online_cpus") or len(cs["cpu_usage"].get("percpu_usage") or []) or 1
            if d_sys > 0 and d_cpu >= 0:
                cpu = round(100.0 * d_cpu / d_sys * ncpu, 2)
        except (KeyError, TypeError):
            pass
        ms = st.get("memory_stats") or {}
        s = ms.get("stats") or {}
        # Same as the CLI: usage minus page cache (inactive_file on cgroup v2).
        cache = s.get("inactive_file", s.get("total_inactive_file", s.get("cache", 0))) or 0
        mem = max((ms.get("usage") or 0) - cache, 0)
        limit = ms.get("limit") or 0
        return {"service": (c.get("Labels") or {}).get("com.docker.swarm.service.name"),
                "cpu": cpu, "mem": mem, "mem_pct": 100.0 * mem / limit if limit else None}

    with ThreadPoolExecutor(max_workers=min(16, max(len(ctrs), 1))) as pool:
        return [r for r in pool.map(one, ctrs) if r], None


def run_docker(cluster, args, timeout=20, host=None):
    """Run a docker CLI command against a cluster. `host` overrides DOCKER_HOST
    (used to hit one specific DMZ node instead of the VIP)."""
    env = os.environ.copy()
    env.update(CLUSTERS[cluster]["env"])
    if host:
        env["DOCKER_HOST"] = host
    try:
        result = subprocess.run(
            ["docker"] + args,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return False, "", f"timed out talking to {CLUSTERS[cluster]['label']}"
    except FileNotFoundError:
        return False, "", "docker CLI not found in container"
    return result.returncode == 0, result.stdout, result.stderr


def run_docker_json_lines(cluster, args, **kwargs):
    ok, out, err = run_docker(cluster, args + ["--format", "{{json .}}"], **kwargs)
    if not ok:
        return None, err.strip()
    items = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            items.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return items, None


def parse_replicas(replicas):
    m = REPLICAS_RE.match(replicas or "")
    if not m:
        return 0, 0
    return int(m.group(1)), int(m.group(2))


def annotate_service(svc):
    svc["Running"], svc["Desired"] = parse_replicas(svc.get("Replicas"))
    return svc


def list_services(cluster, stack):
    services, err = run_docker_json_lines(cluster, ["stack", "services", stack])
    if services is None:
        return None, err
    return [annotate_service(s) for s in services], None


def _add_route(routes, target, host, port, https, path=""):
    path = (path or "").rstrip("/")
    lst = routes.setdefault(target, [])
    for r in lst:
        if r["host"] == host and r["port"] == port and r["path"] == path:
            r["https"] = r["https"] or https
            return
    lst.append({"host": host, "port": port, "https": https, "path": path})


def _router_is_https(router):
    eps = router.get("entryPoints") or router.get("entrypoints") or []
    return "tls" in router or "websecure" in eps


def traefik_file_routes(cluster):
    """Swarm service name -> [{host, port, https, path}] from the proxy's dynamic
    YAML files. Re-parsed only when a file changes. Routes whose backend is
    an IP (Plex, Home Assistant, ...) simply don't match any service."""
    rel = TRAEFIK_DYNAMIC_DIRS.get(cluster)
    d = os.path.join(CONFIGS_ROOT, rel) if rel else None
    if not d or not os.path.isdir(d):
        return {}
    files = sorted(os.path.join(d, f) for f in os.listdir(d) if f.endswith((".yml", ".yaml")))
    try:
        sig = tuple((f, os.path.getmtime(f)) for f in files)
    except OSError:
        sig = None
    with _traefik_lock:
        cached = _traefik_cache.get(cluster)
        if cached and sig is not None and cached[0] == sig:
            return cached[1]

        docs = []
        for f in files:
            try:
                with open(f) as fh:
                    doc = yaml.safe_load(fh)
                if isinstance(doc, dict) and isinstance(doc.get("http"), dict):
                    docs.append(doc["http"])
            except (OSError, yaml.YAMLError):
                continue

        # Routers may reference services from another file, so collect all
        # services first: name -> [(target_service, port)].
        backends = {}
        for http in docs:
            for name, svc in (http.get("services") or {}).items():
                servers = ((svc or {}).get("loadBalancer") or {}).get("servers") or []
                for srv in servers:
                    try:
                        u = urlsplit(str((srv or {}).get("url", "")))
                        port = u.port or (443 if u.scheme == "https" else 80)
                    except ValueError:
                        continue
                    if u.hostname:
                        backends.setdefault(name, []).append((u.hostname, port))

        routes = {}
        for http in docs:
            for router in (http.get("routers") or {}).values():
                router = router or {}
                rule = str(router.get("rule", ""))
                hosts = HOST_RULE_RE.findall(rule)
                paths = PATH_RULE_RE.findall(rule)
                svc_name = str(router.get("service", "")).split("@")[0]
                for target, port in backends.get(svc_name, []):
                    for h in hosts:
                        # A PathPrefix rule makes the route host + path; one route per path.
                        for pth in paths or [""]:
                            _add_route(routes, target, h, port, _router_is_https(router), pth)
        _traefik_cache[cluster] = (sig, routes)
        return routes


def traefik_label_routes(labels):
    """[{host, port, https, path}] from a service's own traefik.* deploy labels."""
    if not labels or str(labels.get("traefik.enable", "true")).lower() == "false":
        return []
    routers, ports = {}, []
    for k, v in labels.items():
        parts = k.split(".")
        if len(parts) >= 5 and parts[:3] == ["traefik", "http", "routers"]:
            r = routers.setdefault(parts[3], {"hosts": [], "paths": [], "https": False})
            if parts[4] == "rule":
                r["hosts"] += HOST_RULE_RE.findall(v)
                r["paths"] += PATH_RULE_RE.findall(v)
            elif parts[4] == "entrypoints" and "websecure" in v:
                r["https"] = True
            elif parts[4] == "tls" and v.lower() != "false":  # tls=true or tls.certresolver=...
                r["https"] = True
        elif k.startswith("traefik.http.services.") and k.endswith(".loadbalancer.server.port"):
            try:
                ports.append(int(v))
            except ValueError:
                pass
    port = ports[0] if ports else None
    out = {}
    for r in routers.values():
        for h in r["hosts"]:
            for pth in r["paths"] or [""]:
                _add_route(out, "x", h, port, r["https"], pth)
    return out.get("x", [])


def service_ports(svc, file_routes):
    """{"Published": [...], "Routes": [...]} for one API service object.
    Published ports include host-mode ones, which `service ls` leaves out."""
    spec = svc.get("Spec") or {}
    name = spec.get("Name", "")
    ports = (svc.get("Endpoint") or {}).get("Ports") or (spec.get("EndpointSpec") or {}).get("Ports") or []
    published, seen = [], set()
    for p in ports:
        key = (p.get("PublishedPort"), p.get("TargetPort"), p.get("Protocol"), p.get("PublishMode"))
        if key in seen:
            continue
        seen.add(key)
        published.append({
            "published": p.get("PublishedPort"), "target": p.get("TargetPort"),
            "protocol": p.get("Protocol") or "tcp", "mode": p.get("PublishMode") or "ingress",
        })
    routes = list(file_routes.get(name, []))
    for r in traefik_label_routes(spec.get("Labels")):
        if not any(x["host"] == r["host"] for x in routes):
            routes.append(r)
    return {"Published": published, "Routes": sorted(routes, key=lambda r: r["host"])}


def parse_node_exporter_metrics(text):
    values = {"load1": None, "mem_total": None, "mem_avail": None, "boot_time": None, "now": None}
    cpu_idle = 0.0
    cpu_total = 0.0
    for line in text.splitlines():
        if line.startswith("#"):
            continue
        if line.startswith("node_load1 "):
            values["load1"] = float(line.split()[-1])
        elif line.startswith("node_memory_MemTotal_bytes "):
            values["mem_total"] = float(line.split()[-1])
        elif line.startswith("node_memory_MemAvailable_bytes "):
            values["mem_avail"] = float(line.split()[-1])
        elif line.startswith("node_boot_time_seconds "):
            values["boot_time"] = float(line.split()[-1])
        elif line.startswith("node_time_seconds "):
            values["now"] = float(line.split()[-1])
        elif line.startswith("node_cpu_seconds_total{"):
            m = re.search(r'mode="([^"]+)"\}\s+([0-9.eE+-]+)', line)
            if m:
                mode, val = m.group(1), float(m.group(2))
                cpu_total += val
                if mode == "idle":
                    cpu_idle += val
    values["cpu_idle"] = cpu_idle
    values["cpu_total"] = cpu_total
    return values


def get_internal_node_metrics(hostname, ip, cluster="internal"):
    try:
        with urllib.request.urlopen(f"http://{ip}:9100/metrics", timeout=4) as resp:
            text = resp.read().decode()
    except Exception as e:
        return {"error": str(e)}

    parsed = parse_node_exporter_metrics(text)
    result = {"load1": parsed["load1"], "cpu_used_pct": None, "mem_used_pct": None, "mem_total_gb": None,
              "uptime_s": None}

    # node_time - boot_time (both from the host) so clock skew vs. this container can't skew it.
    if parsed["boot_time"] and parsed["now"]:
        result["uptime_s"] = int(parsed["now"] - parsed["boot_time"])

    if parsed["mem_total"] and parsed["mem_avail"] is not None:
        result["mem_used_pct"] = round(100 * (1 - parsed["mem_avail"] / parsed["mem_total"]), 1)
        result["mem_total_gb"] = round(parsed["mem_total"] / (1024 ** 3), 1)

    key = (cluster, hostname)
    prev = _cpu_cache.get(key)
    _cpu_cache[key] = (time.time(), parsed["cpu_idle"], parsed["cpu_total"])
    if prev:
        _, prev_idle, prev_total = prev
        d_total = parsed["cpu_total"] - prev_total
        d_idle = parsed["cpu_idle"] - prev_idle
        if d_total > 0:
            result["cpu_used_pct"] = round(100 * (1 - d_idle / d_total), 1)
    return result


def get_dmz_node_metrics(hostname, ip):
    """Prefer node-exporter on :9100 (real host figures + uptime). If it isn't
    reachable (port closed on gw-3600 / exporter not deployed), fall back to
    container-level sums from the Engine API's container stats over :2376 --
    not true host figures, flagged with approx=True so the UI can say so."""
    m = get_internal_node_metrics(hostname, ip, cluster="dmz")
    if "error" not in m:
        return m
    host = f"tcp://{ip}:2376"
    result = {"cpu_used_pct": None, "mem_used_pct": None, "mem_total_gb": None,
              "containers": None, "approx": True}
    with ThreadPoolExecutor(max_workers=2) as pool:
        f_info = pool.submit(docker_api, "dmz", "/info", 6, host)
        f_stats = pool.submit(container_stats, "dmz", host, 8)
        info, info_err = f_info.result()
        stats, stats_err = f_stats.result()

    if info is None and stats is None:
        return {"error": info_err or stats_err or "unreachable"}

    ncpu = (info or {}).get("NCPU")
    if (info or {}).get("MemTotal"):
        result["mem_total_gb"] = round(info["MemTotal"] / (1024 ** 3), 1)
    if stats is not None:
        cpu_sum = sum(s["cpu"] or 0 for s in stats)
        mem_sum = sum(s["mem_pct"] or 0 for s in stats)
        result["containers"] = len(stats)
        result["mem_used_pct"] = round(mem_sum, 1)
        result["cpu_used_pct"] = round(cpu_sum / ncpu, 1) if ncpu else round(cpu_sum, 1)
    return result


def _add_usage(usage, service, cpu_pct, mem_bytes):
    u = usage.setdefault(service, {"cpu_pct": None, "mem_bytes": 0, "tasks": 0})
    u["tasks"] += 1
    if mem_bytes:
        u["mem_bytes"] += int(mem_bytes)
    if cpu_pct is not None:
        u["cpu_pct"] = (u["cpu_pct"] or 0.0) + cpu_pct


def container_service_map(cluster, need=()):
    """container id -> Swarm service name for every running task in the
    cluster, via the manager. Refreshed when an unknown id shows up, at most
    every CID_MAP_MIN_REFRESH_S."""
    with _cid_lock:
        entry = _cid_map.get(cluster)
        fresh = entry and time.time() - entry["at"] < CID_MAP_MIN_REFRESH_S
        if entry and (fresh or all(cid in entry["map"] for cid in need)):
            return entry["map"]
        mapping = {}
        services, _ = docker_api(cluster, "/services")
        tasks, _ = docker_api(cluster, "/tasks" + api_filters(**{"desired-state": "running"}))
        names = {s.get("ID"): (s.get("Spec") or {}).get("Name") for s in services or []}
        for t in tasks or []:
            cid = ((t.get("Status") or {}).get("ContainerStatus") or {}).get("ContainerID")
            if cid and names.get(t.get("ServiceID")):
                mapping[cid] = names[t["ServiceID"]]
        _cid_map[cluster] = {"at": time.time(), "map": mapping}
        return mapping


def get_cadvisor_usage(cluster, hostname, ip, usage):
    """Scrape one node's cAdvisor and add its Swarm task containers to `usage`.
    CPU is in % of one core (like `docker stats`), so 250 = 2.5 cores. It needs
    two scrapes, so it's None on the first poll after a container appears."""
    try:
        with urllib.request.urlopen(f"http://{ip}:{CADVISOR_PORT}/metrics", timeout=6) as resp:
            text = resp.read().decode()
    except Exception as e:
        return str(e)

    now = time.time()
    ctrs = {}  # container id -> {"svc", "cpu", "ts", "mem"}
    for line in text.splitlines():
        if not line.startswith(("container_cpu_usage_seconds_total{", "container_memory_working_set_bytes{")):
            continue
        m = PROM_LINE_RE.match(line)
        if not m:
            continue
        metric, raw_labels, value, ts_ms = m.groups()
        labels = dict(PROM_LABEL_RE.findall(raw_labels))
        cid = labels.get("id")
        if not cid:
            continue
        svc, raw = labels.get(SWARM_SVC_LABEL), None
        if not svc:
            m_scope = DOCKER_SCOPE_RE.search(cid)
            if not m_scope:
                continue
            raw = m_scope.group(1)  # container id, resolved to a service below
        # Older cAdvisor builds can emit per-CPU series; only the total counts.
        if labels.get("cpu", "total") != "total":
            continue
        try:
            val = float(value)
        except ValueError:
            continue
        c = ctrs.setdefault(cid, {"svc": svc, "raw": raw, "cpu": None, "ts": now, "mem": 0})
        if metric == "container_cpu_usage_seconds_total":
            c["cpu"] = val
            # cAdvisor stamps each sample with its own collection time, which
            # is more accurate than our poll time for computing the rate.
            if ts_ms:
                c["ts"] = int(ts_ms) / 1000.0
        else:
            c["mem"] = val

    # Unlabelled series: resolve container id -> service, and drop containers
    # that aren't Swarm tasks (plain `docker run`).
    raw_ids = {c["raw"] for c in ctrs.values() if c["raw"]}
    if raw_ids:
        cmap = container_service_map(cluster, raw_ids)
        for cid in list(ctrs):
            raw = ctrs[cid]["raw"]
            if raw:
                if raw in cmap:
                    ctrs[cid]["svc"] = cmap[raw]
                else:
                    del ctrs[cid]

    key = (cluster, hostname)
    with _ctr_cpu_lock:
        prev_all = _ctr_cpu_cache.get(key, {})
        new_all = {}
        for cid, c in ctrs.items():
            rate = None
            prev = prev_all.get(cid)
            if c["cpu"] is not None:
                if prev:
                    p_ts, p_cpu, p_rate = prev
                    dt = c["ts"] - p_ts
                    if dt < CPU_MIN_INTERVAL_S:
                        rate = p_rate
                        new_all[cid] = prev
                    else:
                        d = c["cpu"] - p_cpu
                        rate = round(100 * d / dt, 1) if d >= 0 else None
                        new_all[cid] = (c["ts"], c["cpu"], rate)
                else:
                    new_all[cid] = (c["ts"], c["cpu"], None)
            _add_usage(usage, c["svc"], rate, c["mem"])
        # Containers that went away are dropped from the cache.
        _ctr_cpu_cache[key] = new_all
    return None


def get_docker_stats_usage(cluster, hostname, ip, usage):
    """Container stats on one DMZ node over its TLS :2376 (no cAdvisor in the
    DMZ). Swarm tasks are identified by their service-name label."""
    stats, err = container_stats(cluster, f"tcp://{ip}:2376")
    if stats is None:
        return err or "unreachable"
    for s in stats:
        if s["service"]:  # skip plain `docker run` containers
            _add_usage(usage, s["service"], s["cpu"], s["mem"])
    return None


def load_state():
    try:
        with open(STATE_FILE) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def save_state(state):
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f, indent=1, sort_keys=True)
    os.replace(tmp, STATE_FILE)


def list_compose_files():
    files = []
    if not os.path.isdir(CONFIGS_ROOT):
        return files
    for stack_dir in sorted(os.listdir(CONFIGS_ROOT)):
        full_dir = os.path.join(CONFIGS_ROOT, stack_dir)
        if not os.path.isdir(full_dir):
            continue
        for fname in sorted(os.listdir(full_dir)):
            if fname.endswith((".yml", ".yaml")):
                files.append(f"{stack_dir}/{fname}")
    return files


def inspect_service(cluster, service):
    """Returns {"mode": "global"|"replicated", "replicas": int|None, "stack": str|None}
    from a single `service inspect`, or None if the service doesn't exist."""
    ok, out, err = run_docker(cluster, ["service", "inspect", service, "--format", "{{json .Spec}}"])
    if not ok:
        return None
    try:
        spec = json.loads(out)
    except json.JSONDecodeError:
        return None
    mode = spec.get("Mode", {})
    return {
        "mode": "global" if "Global" in mode else "replicated",
        "replicas": (mode.get("Replicated") or {}).get("Replicas"),
        "stack": (spec.get("Labels") or {}).get("com.docker.stack.namespace"),
    }


def stop_service(cluster, name, mode):
    """Stop one service. Global-mode services can't be scaled, so use the
    placement-constraint workaround instead (see STOP_CONSTRAINT).

    Everything runs with --detach: without it the CLI blocks until the service
    converges, which for slow starters (elasticsearch, wazuh-indexer) outlives
    run_docker's timeout and gets reported as a failure even though Swarm goes
    on to apply it. For global services it also dodges a known CLI hang
    ("waiting for new tasks" forever) once one converges to zero eligible
    nodes. The UI's polling shows convergence instead. Returns (ok, output)."""
    if mode == "global":
        args = ["service", "update", "--detach", "--constraint-add", STOP_CONSTRAINT, name]
    else:
        args = ["service", "scale", "--detach", f"{name}=0"]
    ok, out, err = run_docker(cluster, args, timeout=30)
    return ok, (out.strip() or err.strip())


def start_service(cluster, name, mode, target):
    """Start one service, undoing stop_service()'s constraint for global-mode
    services rather than scaling. Returns (ok, output)."""
    if mode == "global":
        args = ["service", "update", "--detach", "--constraint-rm", STOP_CONSTRAINT, name]
    else:
        args = ["service", "scale", "--detach", f"{name}={target}"]
    ok, out, err = run_docker(cluster, args, timeout=30)
    return ok, (out.strip() or err.strip())


def parse_request(*fields):
    """Pull required fields out of the JSON body and validate them. Returns
    (values_dict, None) or (None, error_response)."""
    data = request.get_json(force=True, silent=True) or {}
    values = {f: data.get(f) for f in fields}
    if values.get("cluster") not in CLUSTERS:
        return None, (jsonify({"ok": False, "output": "unknown cluster"}), 400)
    for f in fields:
        if f in ("cluster", "file", "replicas"):
            continue
        if not isinstance(values[f], str) or not NAME_RE.match(values[f]):
            return None, (jsonify({"ok": False, "output": f"invalid or missing {f}"}), 400)
    return values, None


# (view, sidebar label, sidebar icon, page title). "overview" is both clusters at a glance (nodes, what needs
# attention, busiest stacks); internal and dmz are one cluster's nodes and full stack list.
VIEWS = (("overview", "Overview", "home", "Overview"), ("internal", "Internal", "internal", "docker-internal"),
         ("dmz", "DMZ", "dmz", "docker-dmz"))


def menu_payload(active_view):
    """The shell menu (see AGENTS.md, "The menu contract"). active_view is
    overview | internal | dmz, or None for /api/menu. Pages embed it with an empty
    summary and no badges so rendering never waits on Docker; only GET /api/menu
    reads the stacks cache for both clusters. Never raises."""
    summary, badges = [], {}
    if active_view is None:
        try:
            summary, badges = _menu_summary()
        except Exception:  # the menu must never 500
            summary, badges = [], {}
    items = []
    for view, label, icon, _title in VIEWS:
        n = badges.get(view)
        items.append({"group": None, "label": label, "url": url_for("view_page", view=view),
                      "icon": icon, "active": view == active_view,
                      "badge": n or None, "badge_class": "due" if n else ""})
    return {"app": "docker", "items": items, "settings": None, "summary": summary}


def _menu_summary():
    def stacks_of(c):
        try:
            return cached(("stacks", c), TTL_STACKS, lambda: compute_stacks(c))
        except Exception as e:  # one broken cluster must not hide the other
            return {"error": str(e)}, 502

    with ThreadPoolExecutor(max_workers=len(CLUSTERS)) as pool:
        results = dict(zip(CLUSTERS, pool.map(stacks_of, CLUSTERS)))
    stacks = bad = waiting = 0
    unreachable, badges = [], {}
    for c, (payload, status) in results.items():
        if status != 200 or not isinstance(payload, dict) or "stacks" not in payload:
            unreachable.append(c)
            continue
        rows = payload["stacks"]
        stacks += len(rows)
        short = [svc for s in rows for svc in s.get("services", [])
                 if svc.get("Desired", 0) > 0 and svc.get("Running") != svc.get("Desired")]
        # A service short only because Swarm can't place a task (no suitable node, e.g. a
        # node is down) is waiting, not unhealthy: it gets its own muted count.
        badges[c] = sum(1 for svc in short if not svc.get("Unplaceable"))
        waiting += len(short) - badges[c]
        bad += badges[c]
    badges["overview"] = bad
    summary = [{"label": "Stacks", "value": stacks, "level": "ok"},
               {"label": "Unhealthy", "value": bad, "level": "due" if bad else "ok"}]
    if waiting:
        summary.append({"label": "Waiting for node", "value": waiting, "level": "muted"})
    summary += [{"label": f"{c} unreachable", "value": "!", "level": "warn"} for c in unreachable]
    return summary, badges


@app.route("/", defaults={"view": "overview"})
@app.route("/internal", defaults={"view": "internal"})
@app.route("/dmz", defaults={"view": "dmz"})
def view_page(view):
    title = next(t for v, _l, _i, t in VIEWS if v == view)
    return render_template("index.html", clusters=CLUSTERS, view=view, page_title=title, shell_menu=menu_payload(view))


@app.route("/api/menu")
def api_menu():
    return jsonify(menu_payload(None))


def cached_route(kind, ttl, compute):
    """Route body for the polled GET endpoints: validate the cluster, then
    serve compute(cluster) -> (payload, status) through the shared cache."""
    def handler(cluster):
        if cluster not in CLUSTERS:
            return jsonify({"error": "unknown cluster"}), 404
        payload, status = cached((kind, cluster), ttl, lambda: compute(cluster))
        return jsonify(payload), status
    return handler


def compute_stacks(cluster):
    """Stacks with their services, task nodes, ports and Traefik routes, from
    three Engine API calls. A stack is every service sharing the
    com.docker.stack.namespace label -- the same thing `docker stack ls` lists."""
    (services, err), (tasks, _), (nodes, _) = swarm_snapshot(cluster)
    if services is None:
        return {"error": err}, 502

    hostnames = {n.get("ID"): (n.get("Description") or {}).get("Hostname") for n in nodes or []}
    down = {n.get("ID") for n in nodes or [] if (n.get("Status") or {}).get("State") != "ready"}
    running = None if tasks is None else Counter(
        t.get("ServiceID") for t in tasks
        if (t.get("Status") or {}).get("State") == "running" and t.get("NodeID") not in down)
    # Tasks the scheduler can't place (e.g. max replicas per node with a node down): the
    # service is short because it waits for a node, not because it is converging or failing.
    unplaceable = {}
    for t in tasks or []:
        st = t.get("Status") or {}
        if st.get("State") == "pending" and "no suitable node" in (st.get("Err") or ""):
            unplaceable.setdefault(t.get("ServiceID"), st["Err"])
    nodes_by_svc = {}
    for t in tasks or []:
        h = hostnames.get(t.get("NodeID"))
        lst = nodes_by_svc.setdefault(t.get("ServiceID"), [])
        if h and h not in lst:
            lst.append(h)

    file_routes = traefik_file_routes(cluster)
    stacks = {}
    for raw in services:
        ns = ((raw.get("Spec") or {}).get("Labels") or {}).get("com.docker.stack.namespace")
        if not ns:
            continue  # created with `docker service create`, not part of a stack
        row = service_row(raw, running)
        row["Nodes"] = nodes_by_svc.get(row["ID"], [])
        row["Unplaceable"] = unplaceable.get(row["ID"])
        row.update(service_ports(raw, file_routes))
        stacks.setdefault(ns, {"Name": ns, "services": [], "services_error": None})["services"].append(row)

    out = sorted(stacks.values(), key=lambda s: s["Name"])
    for s in out:
        s["services"].sort(key=lambda svc: svc["Name"])
        s["Services"] = len(s["services"])
    return {"stacks": out}, 200


# A node whose metrics or usage fetch failed answers with that error for METRICS_BACKOFF
# seconds without being tried again: a host that is off or booting costs one timeout
# (up to ~10 s) per 30 s instead of one on every poll. Nodes Swarm reports Down aren't
# fetched at all.
METRICS_BACKOFF = 30
_metrics_fail = {}  # (kind, cluster, hostname) -> (retry_at, error result)
_metrics_fail_guard = threading.Lock()


def with_backoff(key, fn, failed):
    """Return fn(), unless the node failed less than METRICS_BACKOFF s ago: then its last
    failed result. failed(result) says whether a result is a failure."""
    with _metrics_fail_guard:
        hit = _metrics_fail.get(key)
    if hit and time.time() < hit[0]:
        return hit[1]
    result = fn()
    with _metrics_fail_guard:
        if failed(result):
            _metrics_fail[key] = (time.time() + METRICS_BACKOFF, result)
        else:
            _metrics_fail.pop(key, None)
    return result


def compute_nodes(cluster):
    raw, err = docker_api(cluster, "/nodes")
    if raw is None:
        return {"error": err}, 502
    nodes = sorted((node_row(n) for n in raw), key=lambda n: n["Hostname"])
    ip_map = NODE_IPS.get(cluster, {})
    get_metrics = get_internal_node_metrics if cluster == "internal" else get_dmz_node_metrics

    def fetch(n):
        hostname = n.get("Hostname")
        ip = ip_map.get(hostname)
        if not ip:
            return {"error": "no known IP for this node"}
        if n.get("Status") == "Down":
            return {"error": "node down"}
        return with_backoff(("metrics", cluster, hostname), lambda: get_metrics(hostname, ip),
                            lambda m: "error" in m)

    with ThreadPoolExecutor(max_workers=max(len(nodes), 1)) as pool:
        for n, m in zip(nodes, pool.map(fetch, nodes)):
            n["metrics"] = m
    return {"nodes": nodes}, 200


def compute_usage(cluster):
    """Per-service CPU (% of one core) and memory, summed over all tasks on all
    nodes. Internal nodes: cAdvisor (monitoring stack, host port 8080). DMZ
    nodes: `docker stats` over :2376 (no cAdvisor there). Kept separate from
    /api/stacks so a slow node can't delay the stack list."""
    fetch = get_cadvisor_usage if cluster == "internal" else get_docker_stats_usage
    nodes = NODE_IPS.get(cluster, {})
    per_node = {}
    raw, _ = docker_api(cluster, "/nodes", timeout=5)
    down = {(n.get("Description") or {}).get("Hostname") for n in raw or []
            if (n.get("Status") or {}).get("State") == "down"}

    def one(item):
        hostname, ip = item
        if hostname in down:
            return hostname, {}, "node down"
        u = {}
        err = with_backoff(("usage", cluster, hostname), lambda: fetch(cluster, hostname, ip, u), bool)
        return hostname, u, err

    with ThreadPoolExecutor(max_workers=max(len(nodes), 1)) as pool:
        results = list(pool.map(one, nodes.items()))

    usage, errors = {}, {}
    for hostname, u, err in results:
        if err:
            errors[hostname] = err
            continue
        per_node[hostname] = u
        for svc, v in u.items():
            agg = usage.setdefault(svc, {"cpu_pct": None, "mem_bytes": 0, "tasks": 0})
            agg["tasks"] += v["tasks"]
            agg["mem_bytes"] += v["mem_bytes"]
            if v["cpu_pct"] is not None:
                agg["cpu_pct"] = round((agg["cpu_pct"] or 0.0) + v["cpu_pct"], 1)
    if errors and not per_node:
        return {"error": "; ".join(f"{h}: {e}" for h, e in errors.items())}, 502
    return {"usage": usage, "errors": errors}, 200


app.add_url_rule("/api/stacks/<cluster>", "api_stacks", cached_route("stacks", TTL_STACKS, compute_stacks))
app.add_url_rule("/api/nodes/<cluster>", "api_nodes", cached_route("nodes", TTL_NODES, compute_nodes))
app.add_url_rule("/api/usage/<cluster>", "api_usage", cached_route("usage", TTL_USAGE, compute_usage))


@app.before_request
def same_origin_json_only():
    """Actions must be JSON from this site's own page. A cross-site form or
    no-cors fetch can't send application/json without a CORS preflight,
    which stackctl never answers."""
    if request.method != "POST" or not request.path.startswith("/api/"):
        return None
    origin = request.headers.get("Origin")
    if origin and urlsplit(origin).netloc != request.host:
        return jsonify({"ok": False, "output": "cross-origin request refused"}), 403
    if not request.is_json:
        return jsonify({"ok": False, "output": "JSON body required"}), 415
    return None


@app.after_request
def invalidate_after_action(response):
    # Every POST is an action (scale/restart/deploy/stack stop+start/remove)
    # on one cluster; the UI re-polls right after, so drop that cluster's
    # cached stack list.
    if request.method == "POST":
        data = request.get_json(force=True, silent=True) or {}
        if data.get("cluster") in CLUSTERS:
            invalidate(data["cluster"])
    return response


@app.route("/api/compose-files")
def api_compose_files():
    return jsonify({"files": list_compose_files()})


@app.route("/api/scale", methods=["POST"])
def api_scale():
    """Per-service stop (replicas=0) / start (replicas=null -> restore saved count)."""
    values, error = parse_request("cluster", "service", "replicas")
    if error:
        return error
    cluster, service, replicas = values["cluster"], values["service"], values["replicas"]

    info = inspect_service(cluster, service)
    if info is None:
        return jsonify({"ok": False, "output": f"no such service: {service}"}), 404
    # Shares state.json keys with api_stack_stop/api_stack_start, so a
    # per-service stop followed by a whole-stack start still restores the
    # right count for services that normally run more than 1.
    key = f"{cluster}:{info['stack'] or service}"

    with _state_lock:
        state = load_state()
        if replicas is None:
            replicas = state.get(key, {}).get(service, 1)
        replicas = int(replicas)

        if replicas == 0:
            ok, out = stop_service(cluster, service, info["mode"])
            # Global services have no replica count to remember -- starting
            # one again just means removing the placement constraint.
            if ok and info["replicas"]:
                state.setdefault(key, {})[service] = info["replicas"]
                save_state(state)
        else:
            ok, out = start_service(cluster, service, info["mode"], replicas)
            if ok and service in state.get(key, {}):
                del state[key][service]
                if not state[key]:
                    del state[key]
                save_state(state)
    return jsonify({"ok": ok, "output": out})


@app.route("/api/restart", methods=["POST"])
def api_restart():
    values, error = parse_request("cluster", "service")
    if error:
        return error
    ok, out, err = run_docker(
        values["cluster"], ["service", "update", "--detach", "--force", values["service"]], timeout=30
    )
    return jsonify({"ok": ok, "output": (out.strip() or err.strip())})


# ---------- image upgrades ----------
# Swarm pins a service's image to a digest at deploy time, so a --force restart
# keeps the old image. Upgrading means asking the daemon for the tag's current
# digest (GET /distribution/<ref>/json) and setting repo:tag@digest explicitly.
# The docker-cli 29 in this image no longer resolves digests for `service
# update`, and a bare tag would leave the service unpinned (each node then runs
# whatever copy of the tag it has cached).
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
VERSION_LABELS = ("org.opencontainers.image.version", "org.label-schema.version")
# Image names (last path segment, before the tag) that hold data. The stack
# dialog leaves these unticked: a loose tag like redis:alpine can jump a major
# version, which is a migration, not a routine upgrade.
DB_IMAGES = ("postgres", "postgis", "timescaledb", "mariadb", "mysql", "mongo", "redis", "valkey",
             "elasticsearch", "opensearch", "wazuh-indexer", "influxdb", "clickhouse")
MAX_CHECK = 50


def service_spec(cluster, service):
    svc, _ = docker_api(cluster, f"/services/{quote(service, safe='')}")
    return (svc or {}).get("Spec")


def spec_image(spec):
    return ((spec.get("TaskTemplate") or {}).get("ContainerSpec") or {}).get("Image") or ""


def image_repo(ref):
    """"127.0.0.1:5000/stackctl:latest" -> "127.0.0.1:5000/stackctl" (a ':' before
    the last '/' is a registry port, not a tag)."""
    head, _, tail = ref.rpartition("/")
    return (head + "/" if head else "") + tail.split(":")[0]


def is_db_image(ref):
    name = image_repo(ref).rsplit("/", 1)[-1]
    return name.startswith(DB_IMAGES)


def short_digest(value):
    d = (value or "").rpartition("@")[2]
    return d[:19] + "…" if d.startswith("sha256:") else "no digest"


def registry_digest(cluster, ref):
    """(digest, None) for the tag's current digest on its registry, or (None, error)."""
    dist, err = docker_api(cluster, f"/distribution/{quote(ref, safe='/:')}/json", timeout=30)
    digest = ((dist or {}).get("Descriptor") or {}).get("digest")
    return (digest, None) if digest else (None, err or "no digest in the registry's answer")


def image_details(cluster, image):
    """Version label and build date of the running image, if some node we can
    reach has it cached: internal only sees this node's images (no remote API
    there); DMZ tries the VIP and then each node."""
    hosts = [None]
    if cluster == "dmz":
        hosts += [f"tcp://{ip}:2376" for ip in NODE_IPS["dmz"].values()]
    for host in hosts:
        info, _ = docker_api(cluster, f"/images/{quote(image, safe='/:@')}/json", timeout=5, host=host)
        if info:
            labels = (info.get("Config") or {}).get("Labels") or {}
            return {"version": next((labels[k] for k in VERSION_LABELS if labels.get(k)), None),
                    "created": (info.get("Created") or "")[:10] or None}
    return {"version": None, "created": None}


def check_service(cluster, service):
    """Read-only: what the service runs and whether its tag has a newer image."""
    spec = service_spec(cluster, service)
    if spec is None:
        return {"service": service, "status": "error", "error": "no such service"}
    image = spec_image(spec)
    ref, _, running = image.partition("@")
    out = {"service": service, "ref": ref, "running": running or None, "newest": None,
           "db": is_db_image(ref), "stack": (spec.get("Labels") or {}).get("com.docker.stack.namespace")}
    with ThreadPoolExecutor(max_workers=2) as pool:
        f_digest = pool.submit(registry_digest, cluster, ref)
        f_details = pool.submit(image_details, cluster, image)
        newest, err = f_digest.result()
        out.update(f_details.result())
    out["newest"] = newest
    if not newest:
        out.update(status="error", error=err)
    elif not running:
        out["status"] = "unpinned"
    else:
        out["status"] = "current" if newest == running else "update"
    return out


def upgrade_service(cluster, service, expected=None, stack=None):
    """Upgrade one service to the newest image for its tag. `expected` is the
    digest the user was shown; if the registry has moved on since, skip rather
    than deploy an image they didn't see. Returns (ok, message, http_status)."""
    spec = service_spec(cluster, service)
    if spec is None:
        return False, f"no such service: {service}", 404
    if stack and (spec.get("Labels") or {}).get("com.docker.stack.namespace") != stack:
        return False, f"{service}: not part of stack {stack}, skipped", 400
    old = spec_image(spec)
    ref = old.partition("@")[0]
    digest, err = registry_digest(cluster, ref)
    if not digest:
        return False, f"{service}: couldn't look up {ref} on its registry, nothing changed. {err}", 200
    if expected and digest != expected:
        return False, (f"{service}: {ref} changed again since the check (now {short_digest(digest)}), "
                       f"skipped. Check again and retry."), 200
    new = f"{ref}@{digest}"
    if new == old:
        return True, f"{service}: already on the newest {ref} ({short_digest(old)})", 200
    ok, out, err = run_docker(cluster, ["service", "update", "--detach", "--image", new, service], timeout=60)
    if not ok:
        return False, f"{service}: {err.strip() or out.strip()}", 200
    return True, f"{service}: {ref} {short_digest(old)} → {short_digest(new)}, rolling update started", 200


def expected_digest(value):
    return value if isinstance(value, str) and DIGEST_RE.match(value) else None


@app.route("/api/image-check/<cluster>")
def api_image_check(cluster):
    """Read-only check for ?service=a&service=b...: running vs newest digest,
    plus version label and build date where known. Called when a service menu
    or the stack upgrade dialog opens, never by the poll loop."""
    if cluster not in CLUSTERS:
        return jsonify({"error": "unknown cluster"}), 404
    names = request.args.getlist("service")
    if not names or len(names) > MAX_CHECK or not all(NAME_RE.match(n) for n in names):
        return jsonify({"error": "invalid or missing service"}), 400
    with ThreadPoolExecutor(max_workers=min(6, len(names))) as pool:
        return jsonify({"services": list(pool.map(lambda n: check_service(cluster, n), names))})


@app.route("/api/upgrade", methods=["POST"])
def api_upgrade():
    values, error = parse_request("cluster", "service")
    if error:
        return error
    data = request.get_json(force=True, silent=True) or {}
    ok, msg, status = upgrade_service(values["cluster"], values["service"], expected_digest(data.get("digest")))
    return jsonify({"ok": ok, "output": msg}), status


@app.route("/api/stack/upgrade", methods=["POST"])
def api_stack_upgrade():
    """Upgrade the services the user ticked in the stack dialog, one after
    another: [{name, digest}], digest being what the dialog showed."""
    values, error = parse_request("cluster", "stack")
    if error:
        return error
    data = request.get_json(force=True, silent=True) or {}
    items = data.get("services")
    if not isinstance(items, list) or not items or len(items) > MAX_CHECK:
        return jsonify({"ok": False, "output": "no services to upgrade"}), 400
    outputs, all_ok = [], True
    for item in items:
        name = (item or {}).get("name") if isinstance(item, dict) else None
        if not isinstance(name, str) or not NAME_RE.match(name):
            return jsonify({"ok": False, "output": "invalid service name"}), 400
    for item in items:
        ok, msg, _ = upgrade_service(values["cluster"], item["name"], expected_digest(item.get("digest")),
                                     stack=values["stack"])
        all_ok = all_ok and ok
        outputs.append(msg)
    return jsonify({"ok": all_ok, "output": "\n".join(outputs)})


@app.route("/api/deploy", methods=["POST"])
def api_deploy():
    values, error = parse_request("cluster", "stack", "file")
    if error:
        return error
    compose_file = values["file"]
    if not isinstance(compose_file, str) or not compose_file:
        return jsonify({"ok": False, "output": "missing compose file"}), 400
    full_path = os.path.realpath(os.path.join(CONFIGS_ROOT, compose_file))
    if not full_path.startswith(CONFIGS_ROOT + os.sep) or not os.path.isfile(full_path):
        return jsonify({"ok": False, "output": "invalid compose file"}), 400
    ok, out, err = run_docker(
        values["cluster"], ["stack", "deploy", "-c", full_path, values["stack"]], timeout=120
    )
    return jsonify({"ok": ok, "output": (out.strip() + "\n" + err.strip()).strip()})


@app.route("/api/stack/stop", methods=["POST"])
def api_stack_stop():
    values, error = parse_request("cluster", "stack")
    if error:
        return error
    cluster, stack = values["cluster"], values["stack"]
    services, err = list_services(cluster, stack)
    if services is None:
        return jsonify({"ok": False, "output": err}), 502

    key = f"{cluster}:{stack}"
    outputs = []
    all_ok = True
    with _state_lock:
        state = load_state()
        # Merge, don't overwrite: a service already stopped individually via
        # /api/scale has its count saved here and must survive a stack stop.
        saved = state.setdefault(key, {})
        for svc in services:
            if svc["Desired"] == 0:
                continue
            ok, out = stop_service(cluster, svc["Name"], svc["Mode"])
            all_ok = all_ok and ok
            outputs.append(f"{svc['Name']}: {out}" if not ok else out)
            if ok and svc["Mode"] != "global":
                saved[svc["Name"]] = svc["Desired"]
        if not saved:
            del state[key]
        save_state(state)
    return jsonify({"ok": all_ok, "output": "\n".join(outputs) or "already stopped"})


@app.route("/api/stack/start", methods=["POST"])
def api_stack_start():
    values, error = parse_request("cluster", "stack")
    if error:
        return error
    cluster, stack = values["cluster"], values["stack"]
    services, err = list_services(cluster, stack)
    if services is None:
        return jsonify({"ok": False, "output": err}), 502

    key = f"{cluster}:{stack}"
    outputs = []
    all_ok = True
    with _state_lock:
        state = load_state()
        saved = state.get(key, {})
        for svc in services:
            if svc["Desired"] > 0:
                continue
            ok, out = start_service(cluster, svc["Name"], svc["Mode"], saved.get(svc["Name"], 1))
            all_ok = all_ok and ok
            outputs.append(f"{svc['Name']}: {out}" if not ok else out)
            # Only forget a saved count once that service actually started, so
            # a partial failure can be retried without losing it.
            if ok:
                saved.pop(svc["Name"], None)
        if key in state:
            if not saved:
                del state[key]
            save_state(state)
    return jsonify({"ok": all_ok, "output": "\n".join(outputs) or "already running"})


@app.route("/api/remove", methods=["POST"])
def api_remove():
    values, error = parse_request("cluster", "stack")
    if error:
        return error
    ok, out, err = run_docker(values["cluster"], ["stack", "rm", values["stack"]], timeout=60)
    if ok:
        with _state_lock:
            state = load_state()
            if state.pop(f"{values['cluster']}:{values['stack']}", None) is not None:
                save_state(state)
    return jsonify({"ok": ok, "output": (out.strip() or err.strip())})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, threaded=True)
