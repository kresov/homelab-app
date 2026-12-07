def test_apps_json_lists_three_apps_in_order(client):
    assert [a["key"] for a in client.get("/shell/apps.json").json] == ["docker", "certs", "ipam"]


def test_shell_js_starts_with_registry(client):
    body = client.get("/shell/shell.js").get_data(as_text=True)
    assert body.startswith("window.HOMELAB_APPS = [") and '"prefix": "/certs/"' in body


def test_shell_assets_revalidate(client):
    r = client.get("/shell/shell.css")
    assert r.headers["Cache-Control"] == "no-cache" and r.headers.get("ETag")


def test_unknown_path_is_json_404(client):
    r = client.get("/api/stack/stop")
    assert r.status_code == 404 and r.json == {"error": "not found"}


def test_dashboard_loads_shell(client):
    html = client.get("/").get_data(as_text=True)
    assert 'src="/shell/shell.js"' in html and 'data-shell-app="home"' in html
    assert 'src="/shell/dashboard.js"' in html and 'id="shell-overview"' in html


def test_dashboard_has_launcher_and_docker_nodes(client):
    from homelab_shell import launcher
    html = client.get("/").get_data(as_text=True)
    assert html.count('class="tile-cell"') == len(launcher.APPS)
    assert 'data-cluster="internal"' in html and 'data-cluster="dmz"' in html
    assert "/shell/icons/proxmox.svg" in html


def test_launcher_ids_are_unique_and_sections_known():
    from homelab_shell import launcher
    ids = [a["id"] for a in launcher.APPS]
    assert len(ids) == len(set(ids))
    assert {a["sec"] for a in launcher.APPS} <= {k for k, _ in launcher.SECTIONS}


def test_launcher_logos_exist():
    from pathlib import Path
    from homelab_shell import launcher
    icons = Path(launcher.__file__).parent / "static" / "icons"
    for a in launcher.APPS:
        if a["logo"]:
            assert (icons / a["logo"]).is_file(), a["logo"]


def test_status_json(client):
    r = client.get("/shell/api/status")
    assert r.status_code == 200 and r.headers["Cache-Control"] == "no-store"
    assert set(r.json) == {"checked", "every", "apps"}


def test_icons_served_as_svg_with_csp(client):
    r = client.get("/shell/icons/grafana.svg")
    assert r.status_code == 200 and r.mimetype == "image/svg+xml" and "sandbox" in r.headers["Content-Security-Policy"]
    assert client.get("/shell/icons/app.py").status_code == 404


def test_dashboard_js_served(client):
    r = client.get("/shell/dashboard.js")
    assert r.status_code == 200 and r.mimetype == "text/javascript" and r.headers["Cache-Control"] == "no-cache"


def test_probe_reads_status_codes():
    import io
    import urllib.error
    from homelab_shell import launcher

    class Opener:
        def __init__(self, exc=None, status=200):
            self.exc, self.status = exc, status

        def open(self, req, timeout):
            if self.exc:
                raise self.exc
            outer = self

            class R(io.BytesIO):
                status = outer.status

                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False
            return R(b"ok")

    app = {"id": "x", "url": "https://x"}
    assert launcher.probe(app, Opener())[1]["state"] == "up"
    e = urllib.error.HTTPError("https://x", 502, "bad", {}, io.BytesIO(b""))
    assert launcher.probe(app, Opener(exc=e))[1]["state"] == "down"
    e = urllib.error.HTTPError("https://x", 401, "auth", {}, io.BytesIO(b""))
    assert launcher.probe(app, Opener(exc=e))[1]["state"] == "up"
    e = urllib.error.HTTPError("https://x", 404, "nf", {}, io.BytesIO(b"404 page not found"))
    assert launcher.probe(app, Opener(exc=e))[1]["state"] == "down"
    assert launcher.probe(app, Opener(exc=OSError("refused")))[1]["state"] == "down"
    assert launcher.probe({**app, "probe": False})[1]["state"] == "unknown"


def test_healthz(client):
    assert client.get("/healthz").get_data(as_text=True) == "ok"


# --- beyond the brief: content types, conditional GET, registry shape ---

def test_shell_js_is_javascript_and_revalidates(client):
    r = client.get("/shell/shell.js")
    assert r.mimetype == "text/javascript"
    assert r.headers["Cache-Control"] == "no-cache" and r.headers.get("ETag")


def test_shell_css_is_css(client):
    r = client.get("/shell/shell.css")
    assert r.mimetype == "text/css" and "#shell-side" in r.get_data(as_text=True)


def test_etag_gives_304(client):
    etag = client.get("/shell/shell.js").headers["ETag"]
    assert client.get("/shell/shell.js", headers={"If-None-Match": etag}).status_code == 304


def test_fonts_are_served(client):
    r = client.get("/shell/fonts/inter-latin.woff2")
    assert r.status_code == 200 and r.headers["Cache-Control"] == "no-cache"


def test_registry_entries_have_the_contract_keys(client):
    for a in client.get("/shell/apps.json").json:
        assert set(a) == {"key", "label", "icon", "prefix", "menu"}
        assert a["menu"] == a["prefix"] + "api/menu"


def test_load_apps_rejects_missing_keys(tmp_path):
    import pytest
    from homelab_shell.registry import load_apps
    p = tmp_path / "apps.yml"
    p.write_text("- {key: x, label: X}\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_apps(p)


def test_config_overrides_apps_file(tmp_path):
    from homelab_shell import create_app
    p = tmp_path / "apps.yml"
    p.write_text("- {key: a, label: A, icon: box, prefix: /a/, menu: /a/api/menu}\n", encoding="utf-8")
    c = create_app({"TESTING": True, "APPS_FILE": str(p)}).test_client()
    assert [a["key"] for a in c.get("/shell/apps.json").json] == ["a"]
