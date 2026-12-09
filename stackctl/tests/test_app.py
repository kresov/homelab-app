import re
from pathlib import Path

import app as app_module

P = {"HTTP_X_FORWARDED_PREFIX": "/docker"}
TEMPLATE = Path(__file__).parents[1] / "templates/index.html"


def test_traefik_path_prefix_route(tmp_path, monkeypatch):
    d = tmp_path / "proxy-int/dynamic"
    d.mkdir(parents=True)
    (d / "homelab.yml").write_text("""http:
  routers:
    certs: {rule: "Host(`homelab.home.vinscak.net`) && (Path(`/certs`) || PathPrefix(`/certs/`))", entryPoints: [websecure], tls: {}, service: certs}
  services:
    certs: {loadBalancer: {servers: [{url: "http://certs_web:8000"}]}}
""")
    monkeypatch.setattr(app_module, "CONFIGS_ROOT", str(tmp_path))
    app_module._traefik_cache.clear()
    assert app_module.traefik_file_routes("internal")["certs_web"] == [
        {"host": "homelab.home.vinscak.net", "port": 8000, "https": True, "path": "/certs"}]


def test_host_only_route_has_empty_path(tmp_path, monkeypatch):
    d = tmp_path / "proxy-int/dynamic"
    d.mkdir(parents=True)
    (d / "x.yml").write_text("""http:
  routers:
    x: {rule: "Host(`x.home.vinscak.net`)", entryPoints: [websecure], service: x}
  services:
    x: {loadBalancer: {servers: [{url: "http://x_web:80"}]}}
""")
    monkeypatch.setattr(app_module, "CONFIGS_ROOT", str(tmp_path))
    app_module._traefik_cache.clear()
    assert app_module.traefik_file_routes("internal")["x_web"] == [
        {"host": "x.home.vinscak.net", "port": 80, "https": True, "path": ""}]


def test_dmz_view_route(client):
    html = client.get("/dmz", environ_base=P).get_data(as_text=True)
    assert 'data-view="dmz"' in html and '<meta name="app-root" content="/docker">' in html


def test_overview_and_internal_views(client):
    assert 'data-view="overview"' in client.get("/").get_data(as_text=True)
    assert 'data-view="internal"' in client.get("/internal").get_data(as_text=True)


def test_embedded_menu_has_empty_summary(client):
    html = client.get("/internal", environ_base=P).get_data(as_text=True)
    raw = re.search(r'<script type="application/json" id="shell-menu">(.*?)</script>', html, re.S).group(1)
    import json
    m = json.loads(raw.replace("\u0026", "&"))
    assert m["app"] == "docker" and m["summary"] == [] and m["settings"] is None
    assert [i["active"] for i in m["items"]] == [False, True, False]
    assert [i["icon"] for i in m["items"]] == ["home", "internal", "dmz"]
    assert [i["label"] for i in m["items"]] == ["Overview", "Internal", "DMZ"]


def test_menu_summary(client, monkeypatch):
    monkeypatch.setattr(app_module, "compute_stacks", lambda c: ({"stacks": [{"Name": "a", "services": [{"Desired": 1, "Running": 0}]}]}, 200))
    app_module._cache.clear()
    m = client.get("/api/menu", environ_base=P).json
    assert m["app"] == "docker" and m["items"][2]["url"] == "/docker/dmz"
    assert {"label": "Unhealthy", "value": 2, "level": "due"} in m["summary"]   # one per cluster
    assert {"label": "Stacks", "value": 2, "level": "ok"} in m["summary"]
    assert all(not i["active"] for i in m["items"])
    assert [i["badge"] for i in m["items"]] == [2, 1, 1]


def test_menu_unreachable_cluster(client, monkeypatch):
    monkeypatch.setattr(app_module, "compute_stacks", lambda c: ({"error": "boom"}, 502))
    app_module._cache.clear()
    m = client.get("/api/menu").json
    assert {"label": "internal unreachable", "value": "!", "level": "warn"} in m["summary"]
    assert {"label": "dmz unreachable", "value": "!", "level": "warn"} in m["summary"]


def test_no_absolute_api_paths_outside_helper():
    src = TEMPLATE.read_text(encoding="utf-8")
    assert "fetch('/" not in src and "fetch(`/" not in src
    assert "ROOT + path" in src


def test_old_palettes_gone():
    src = TEMPLATE.read_text(encoding="utf-8")
    assert not re.search(r"\b(slate|classic|sage|graphite)\b", src, re.I)
    assert "data-palette" not in src and "stackctl.palette" not in src and "stackctl.view" not in src


def test_menu_survives_exception_in_a_cluster(client, monkeypatch):
    def boom(c):
        raise OSError("no docker")
    monkeypatch.setattr(app_module, "compute_stacks", boom)
    app_module._cache.clear()
    r = client.get("/api/menu")
    assert r.status_code == 200
    assert {"label": "dmz unreachable", "value": "!", "level": "warn"} in r.json["summary"]


def test_same_origin_json_post_passes_guard(client):
    r = client.post("/api/scale", json={"cluster": "nope"}, headers={"Origin": "http://localhost"})
    assert r.status_code == 400 and r.get_json()["output"] == "unknown cluster"


def test_form_post_refused(client):
    r = client.post("/api/scale", data={"cluster": "internal", "service": "x", "replicas": "0"})
    assert r.status_code == 415


def test_cross_origin_post_refused(client):
    r = client.post("/api/remove", json={"cluster": "internal"}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403


def test_running_ignores_tasks_on_down_node(monkeypatch):
    # Swarm's ServiceStatus.RunningTasks still counts a dead node's last-known "running" task.
    svc = {"ID": "s1", "Spec": {"Name": "web_web", "Labels": {"com.docker.stack.namespace": "web"},
                                "Mode": {"Replicated": {"Replicas": 1}}},
           "ServiceStatus": {"RunningTasks": 2, "DesiredTasks": 1}}
    nodes = [{"ID": "n1", "Description": {"Hostname": "a"}, "Status": {"State": "down"}},
             {"ID": "n2", "Description": {"Hostname": "b"}, "Status": {"State": "ready"}}]
    tasks = [{"ServiceID": "s1", "NodeID": "n1", "Status": {"State": "running"}},
             {"ServiceID": "s1", "NodeID": "n2", "Status": {"State": "running"}}]
    monkeypatch.setattr(app_module, "swarm_snapshot", lambda c: (([svc], None), (tasks, None), (nodes, None)))
    monkeypatch.setattr(app_module, "traefik_file_routes", lambda c: {})
    payload, status = app_module.compute_stacks("dmz")
    row = payload["stacks"][0]["services"][0]
    assert status == 200 and (row["Running"], row["Desired"]) == (1, 1)


def test_unplaceable_task_is_reported(monkeypatch):
    svc = {"ID": "s1", "Spec": {"Name": "proxy_traefik", "Labels": {"com.docker.stack.namespace": "proxy"},
                                "Mode": {"Replicated": {"Replicas": 3}}},
           "ServiceStatus": {"RunningTasks": 2, "DesiredTasks": 3}}
    nodes = [{"ID": "n2", "Description": {"Hostname": "b"}, "Status": {"State": "ready"}},
             {"ID": "n3", "Description": {"Hostname": "c"}, "Status": {"State": "ready"}}]
    err = "no suitable node (max replicas per node limit exceed)"
    tasks = [{"ServiceID": "s1", "NodeID": "n2", "Status": {"State": "running"}},
             {"ServiceID": "s1", "NodeID": "n3", "Status": {"State": "running"}},
             {"ServiceID": "s1", "Status": {"State": "pending", "Err": err}}]
    monkeypatch.setattr(app_module, "swarm_snapshot", lambda c: (([svc], None), (tasks, None), (nodes, None)))
    monkeypatch.setattr(app_module, "traefik_file_routes", lambda c: {})
    row = app_module.compute_stacks("dmz")[0]["stacks"][0]["services"][0]
    assert (row["Running"], row["Desired"], row["Unplaceable"]) == (2, 3, err)


def test_template_has_waiting_for_node_state():
    html = TEMPLATE.read_text(encoding="utf-8")
    assert "'waiting for node'" in html and "st-waiting-for-node" in html


def test_menu_waiting_for_node_is_not_unhealthy(client, monkeypatch):
    svcs = [{"Desired": 3, "Running": 2, "Unplaceable": "no suitable node"}, {"Desired": 1, "Running": 0}]
    monkeypatch.setattr(app_module, "compute_stacks", lambda c: ({"stacks": [{"Name": "a", "services": svcs}]}, 200))
    app_module._cache.clear()
    m = client.get("/api/menu", environ_base=P).json
    assert {"label": "Unhealthy", "value": 2, "level": "due"} in m["summary"]   # one real failure per cluster
    assert {"label": "Waiting for node", "value": 2, "level": "muted"} in m["summary"]
    assert [i["badge"] for i in m["items"]] == [2, 1, 1]


def test_nodes_skip_down_node_and_back_off(monkeypatch):
    raw = [{"ID": "1", "Description": {"Hostname": "a"}, "Status": {"State": "down"}, "Spec": {"Availability": "active"}},
           {"ID": "2", "Description": {"Hostname": "b"}, "Status": {"State": "ready"}, "Spec": {"Availability": "active"}}]
    calls = []
    monkeypatch.setattr(app_module, "docker_api", lambda c, p, timeout=10, host=None: (raw, None))
    monkeypatch.setitem(app_module.NODE_IPS, "dmz", {"a": "10.9.9.1", "b": "10.9.9.2"})
    monkeypatch.setattr(app_module, "get_dmz_node_metrics", lambda h, ip: calls.append(h) or {"error": "timed out"})
    app_module._metrics_fail.clear()
    for _ in range(2):
        nodes = {n["Hostname"]: n["metrics"] for n in app_module.compute_nodes("dmz")[0]["nodes"]}
    assert nodes == {"a": {"error": "node down"}, "b": {"error": "timed out"}}
    assert calls == ["b"]   # a is never fetched; b failed once, then backs off


def test_usage_skips_down_node(monkeypatch):
    raw = [{"Description": {"Hostname": "a"}, "Status": {"State": "down"}},
           {"Description": {"Hostname": "b"}, "Status": {"State": "ready"}}]
    calls = []
    monkeypatch.setattr(app_module, "docker_api", lambda c, p, timeout=10, host=None: (raw, None))
    monkeypatch.setitem(app_module.NODE_IPS, "dmz", {"a": "10.9.9.1", "b": "10.9.9.2"})

    def fetch(c, h, ip, u):
        calls.append(h)
        u["svc"] = {"cpu_pct": 1.0, "mem_bytes": 5, "tasks": 1}
    monkeypatch.setattr(app_module, "get_docker_stats_usage", fetch)
    app_module._metrics_fail.clear()
    payload, status = app_module.compute_usage("dmz")
    assert status == 200 and calls == ["b"] and payload["errors"] == {"a": "node down"}
    assert payload["usage"]["svc"]["mem_bytes"] == 5
