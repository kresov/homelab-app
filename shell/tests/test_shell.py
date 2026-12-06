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


def test_overview_loads_shell(client):
    html = client.get("/").get_data(as_text=True)
    assert 'src="/shell/shell.js"' in html and 'data-shell-app="home"' in html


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
