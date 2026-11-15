import os
import re
import json
import time
import threading
import subprocess
import urllib.request
from urllib.parse import urlsplit
from concurrent.futures import ThreadPoolExecutor

import yaml
from flask import Flask, jsonify, request, render_template

app = Flask(__name__)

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
# `docker stats` MemUsage, e.g. "123.4MiB / 3.8GiB"
MEM_UNITS = {"b": 1, "kib": 1024, "mib": 1024 ** 2, "gib": 1024 ** 3, "tib": 1024 ** 4,
             "kb": 1000, "mb": 1000 ** 2, "gb": 1000 ** 3, "tb": 1000 ** 4}
MEM_RE = re.compile(r"^\s*([0-9.]+)\s*([a-zA-Z]+)")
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
_traefik_cache = {}  # cluster -> (mtimes_signature, routes)
_traefik_lock = threading.Lock()

# Short server-side cache shared by every open tab. Each poll otherwise spawns
# ~15 docker CLI processes (~1.2s CPU per 10s cycle per tab), so N tabs cost
# N times as much. Concurrent requests for the same key wait for one fetch.
TTL_STACKS = 5
TTL_NODES = 5
TTL_USAGE = 20
TTL_PORTS = 30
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
            if key[0] in ("stacks", "ports") and key[1] == cluster:
                _cache.pop(key, None)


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


def match_prefix(name, sorted_prefixes):
    """Return the longest prefix P such that name starts with P + separator."""
    for p in sorted_prefixes:
        if name.startswith(p):
            return p
    return None


def list_stacks_with_services(cluster):
    """Two docker calls total (stack ls + service ls) instead of one
    `stack services` call per stack. Stack services are always named
    "<stack>_<key>", so group by longest stack-name prefix."""
    with ThreadPoolExecutor(max_workers=2) as pool:
        f_stacks = pool.submit(run_docker_json_lines, cluster, ["stack", "ls"])
        f_services = pool.submit(run_docker_json_lines, cluster, ["service", "ls"])
        stacks, err = f_stacks.result()
        services, serr = f_services.result()
    if stacks is None:
        return None, err

    by_stack = {s["Name"]: s for s in stacks}
    for s in stacks:
        s["services"] = []
        s["services_error"] = serr
    prefixes = sorted((name + "_" for name in by_stack), key=len, reverse=True)
    for svc in services or []:
        p = match_prefix(svc.get("Name", ""), prefixes)
        if p:
            by_stack[p[:-1]]["services"].append(annotate_service(svc))
    for s in stacks:
        s["services"].sort(key=lambda svc: svc["Name"])
    return stacks, None


def get_service_nodes_bulk(cluster, service_names):
    result = {name: [] for name in service_names}
    if not service_names:
        return result
    tasks, _ = run_docker_json_lines(
        cluster,
        ["service", "ps"] + service_names + ["--filter", "desired-state=running"],
        timeout=15,
    )
    # Task names are "<service>.<slot>" (replicated) or "<service>.<node-id>" (global) —
    # match by longest service-name prefix rather than assuming the suffix shape.
    prefixes = sorted((n + "." for n in service_names), key=len, reverse=True)
    for task in tasks or []:
        node = task.get("Node")
        p = match_prefix(task.get("Name", ""), prefixes)
        if p and node and node not in result[p[:-1]]:
            result[p[:-1]].append(node)
    return result


def _add_route(routes, target, host, port, https):
    lst = routes.setdefault(target, [])
    for r in lst:
        if r["host"] == host and r["port"] == port:
            r["https"] = r["https"] or https
            return
    lst.append({"host": host, "port": port, "https": https})


def _router_is_https(router):
    eps = router.get("entryPoints") or router.get("entrypoints") or []
    return "tls" in router or "websecure" in eps


def traefik_file_routes(cluster):
    """Swarm service name -> [{host, port, https}] from the proxy's dynamic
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
                hosts = HOST_RULE_RE.findall(str(router.get("rule", "")))
                svc_name = str(router.get("service", "")).split("@")[0]
                for target, port in backends.get(svc_name, []):
                    for h in hosts:
                        _add_route(routes, target, h, port, _router_is_https(router))
        _traefik_cache[cluster] = (sig, routes)
        return routes


def traefik_label_routes(labels):
    """[{host, port, https}] from a service's own traefik.* deploy labels."""
    if not labels or str(labels.get("traefik.enable", "true")).lower() == "false":
        return []
    routers, ports = {}, []
    for k, v in labels.items():
        parts = k.split(".")
        if len(parts) >= 5 and parts[:3] == ["traefik", "http", "routers"]:
            r = routers.setdefault(parts[3], {"hosts": [], "https": False})
            if parts[4] == "rule":
                r["hosts"] += HOST_RULE_RE.findall(v)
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
            _add_route(out, "x", h, port, r["https"])
    return out.get("x", [])


def get_service_ports_bulk(cluster, service_names):
    """service name -> {"published": [...], "routes": [...]}. One `service
    inspect` for all services. Published ports include host-mode ones, which
    `service ls` leaves out."""
    result = {n: {"published": [], "routes": []} for n in service_names}
    if not service_names:
        return result
    fmt = '{"n":{{json .Spec.Name}},"p":{{json .Endpoint.Ports}},"sp":{{json .Spec.EndpointSpec}},"l":{{json .Spec.Labels}}}'
    ok, out, _ = run_docker(cluster, ["service", "inspect", *service_names, "--format", fmt], timeout=15)
    file_routes = traefik_file_routes(cluster)
    for line in out.splitlines() if out else []:
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        name = d.get("n")
        if name not in result:
            continue
        ports = d.get("p") or ((d.get("sp") or {}).get("Ports")) or []
        seen = set()
        for p in ports:
            key = (p.get("PublishedPort"), p.get("TargetPort"), p.get("Protocol"), p.get("PublishMode"))
            if key in seen:
                continue
            seen.add(key)
            result[name]["published"].append({
                "published": p.get("PublishedPort"), "target": p.get("TargetPort"),
                "protocol": p.get("Protocol") or "tcp", "mode": p.get("PublishMode") or "ingress",
            })
        routes = list(file_routes.get(name, []))
        for r in traefik_label_routes(d.get("l")):
            if not any(x["host"] == r["host"] for x in routes):
                routes.append(r)
        result[name]["routes"] = sorted(routes, key=lambda r: r["host"])
    return result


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
    container-level sums from `docker stats` over :2376 -- not true host
    figures, flagged with approx=True so the UI can say so."""
    m = get_internal_node_metrics(hostname, ip, cluster="dmz")
    if "error" not in m:
        return m
    host = f"tcp://{ip}:2376"
    result = {"cpu_used_pct": None, "mem_used_pct": None, "mem_total_gb": None,
              "containers": None, "approx": True}
    with ThreadPoolExecutor(max_workers=2) as pool:
        f_info = pool.submit(run_docker, "dmz", ["info", "--format", "{{json .}}"], 6, host)
        f_stats = pool.submit(run_docker_json_lines, "dmz", ["stats", "--no-stream"], timeout=8, host=host)
        info_ok, info_out, info_err = f_info.result()
        stats, stats_err = f_stats.result()

    if not info_ok and stats is None:
        return {"error": (info_err or stats_err or "unreachable").strip()}

    ncpu = None
    if info_ok:
        try:
            d = json.loads(info_out)
            ncpu = d.get("NCPU")
            if d.get("MemTotal"):
                result["mem_total_gb"] = round(d["MemTotal"] / (1024 ** 3), 1)
        except json.JSONDecodeError:
            pass

    if stats is not None:
        cpu_sum = mem_sum = 0.0
        for s in stats:
            try:
                cpu_sum += float(s.get("CPUPerc", "0%").rstrip("%"))
                mem_sum += float(s.get("MemPerc", "0%").rstrip("%"))
            except ValueError:
                continue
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
        # `service ls` only prints truncated IDs, but tasks reference the full
        # one, so resolve full ID -> name via `service inspect`.
        ok, out, _ = run_docker(cluster, ["service", "ls", "-q"], timeout=10)
        short_ids = out.split() if ok else []
        svc_names = {}
        if short_ids:
            ok, out, _ = run_docker(cluster, ["service", "inspect", *short_ids, "--format", "{{.ID}} {{.Spec.Name}}"],
                                    timeout=10)
            svc_names = dict(line.split(" ", 1) for line in out.splitlines() if " " in line)
        if svc_names:
            ok, out, _ = run_docker(cluster, ["service", "ps", *svc_names.keys(), "-q", "--no-trunc",
                                              "--filter", "desired-state=running"], timeout=15)
            task_ids = sorted(set(out.split())) if ok else []
            if task_ids:
                ok, out, _ = run_docker(cluster, ["inspect", "--type", "task", "--format",
                                                  "{{.Status.ContainerStatus.ContainerID}} {{.ServiceID}}", *task_ids],
                                        timeout=15)
                # Partial output is still useful if a task vanished mid-call.
                for line in out.splitlines():
                    parts = line.split()
                    if len(parts) == 2 and parts[1] in svc_names:
                        mapping[parts[0]] = svc_names[parts[1]]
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


def parse_mem(s):
    m = MEM_RE.match(s or "")
    if not m:
        return 0
    return float(m.group(1)) * MEM_UNITS.get(m.group(2).lower(), 0)


def get_docker_stats_usage(cluster, hostname, ip, usage):
    """`docker stats` on one DMZ node over its TLS :2376. Container names are
    "<service>.<slot-or-node-id>.<task-id>" for Swarm tasks."""
    stats, err = run_docker_json_lines(cluster, ["stats", "--no-stream"], timeout=12, host=f"tcp://{ip}:2376")
    if stats is None:
        return err or "unreachable"
    for s in stats:
        parts = (s.get("Name") or "").rsplit(".", 2)
        if len(parts) != 3:
            continue  # not a Swarm task container
        try:
            cpu = float((s.get("CPUPerc") or "").rstrip("%"))
        except ValueError:
            cpu = None
        _add_usage(usage, parts[0], cpu, parse_mem((s.get("MemUsage") or "").split("/")[0]))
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


@app.route("/")
def index():
    return render_template("index.html", clusters=CLUSTERS)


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
    stacks, err = list_stacks_with_services(cluster)
    if stacks is None:
        return {"error": err}, 502

    all_service_names = [svc["Name"] for s in stacks for svc in s["services"]]
    with ThreadPoolExecutor(max_workers=2) as pool:
        f_nodes = pool.submit(get_service_nodes_bulk, cluster, all_service_names)
        # Ports rarely change; the key includes the service set, so a new or
        # removed service still shows up on the next poll.
        f_ports = pool.submit(cached, ("ports", cluster, tuple(sorted(all_service_names))), TTL_PORTS,
                              lambda: get_service_ports_bulk(cluster, all_service_names))
        nodes_by_service, ports_by_service = f_nodes.result(), f_ports.result()
    for s in stacks:
        for svc in s["services"]:
            svc["Nodes"] = nodes_by_service.get(svc["Name"], [])
            p = ports_by_service.get(svc["Name"], {})
            svc["Published"] = p.get("published", [])
            svc["Routes"] = p.get("routes", [])
    return {"stacks": stacks}, 200


def compute_nodes(cluster):
    nodes, err = run_docker_json_lines(cluster, ["node", "ls"], timeout=10)
    if nodes is None:
        return {"error": err}, 502
    ip_map = NODE_IPS.get(cluster, {})
    get_metrics = get_internal_node_metrics if cluster == "internal" else get_dmz_node_metrics

    def fetch(n):
        hostname = n.get("Hostname")
        ip = ip_map.get(hostname)
        if not ip:
            return {"error": "no known IP for this node"}
        return get_metrics(hostname, ip)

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

    def one(item):
        hostname, ip = item
        u = {}
        return hostname, u, fetch(cluster, hostname, ip, u)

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
