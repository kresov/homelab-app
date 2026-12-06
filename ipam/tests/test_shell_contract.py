import json
import re
from pathlib import Path

P = {"HTTP_X_FORWARDED_PREFIX": "/ipam"}


def _embedded_menu(html):
    return json.loads(re.search(r'id="shell-menu">(.*?)</script>', html, re.S).group(1))


def test_menu_endpoint_shape(client):
    m = client.get("/api/menu", environ_base=P).json
    assert m["app"] == "ipam" and m["items"][0]["url"] == "/ipam/"
    assert {s["label"] for s in m["summary"]} == {"Queue", "Conflicts", "Not in docs"}


def test_menu_survives_db_error(client, monkeypatch):
    from sqlalchemy.exc import OperationalError

    from ipam import queries
    from ipam.views import main

    boom = lambda *a, **k: (_ for _ in ()).throw(OperationalError("x", {}, None))  # noqa: E731
    monkeypatch.setattr(main, "badge_counts", boom)
    monkeypatch.setattr(queries, "overview", boom)
    r = client.get("/api/menu")
    assert r.status_code == 200
    assert [s["value"] for s in r.json["summary"]] == [None, None, None]
    assert all(i["badge"] is None for i in r.json["items"])


def test_page_uses_shell_and_prefix(client):
    html = client.get("/", environ_base=P).get_data(as_text=True)
    assert 'src="/shell/shell.js"' in html and 'id="shell-menu"' in html
    assert '<meta name="app-root" content="/ipam">' in html and 'class="side"' not in html
    assert 'href="/ipam/static/style.css' in html
    assert "ipam-mode" not in html


def test_without_prefix_links_are_root_relative(client):
    assert 'href="/static/style.css' in client.get("/").get_data(as_text=True)


def test_active_item_marked(client):
    html = client.get("/prefixes", environ_base=P).get_data(as_text=True)
    menu = _embedded_menu(html)
    assert [i["label"] for i in menu["items"] if i["active"]] == ["Prefixes"]


def test_session_cookie_name_and_path(app):
    app.config["SESSION_COOKIE_PATH"] = "/ipam"
    c = app.test_client()
    r = c.post("/reserve", data={}, environ_base=P)  # flashes, so the session cookie is set
    cookie = r.headers.get("Set-Cookie", "")
    assert "ipam_session=" in cookie and "Path=/ipam" in cookie


def test_form_action_carries_prefix(client):
    assert 'action="/ipam/' in client.get("/reserve", environ_base=P).get_data(as_text=True)


def test_embedded_menu_has_no_summary_but_api_menu_has(client):
    html = client.get("/prefixes", environ_base=P).get_data(as_text=True)
    assert _embedded_menu(html)["summary"] == []
    assert len(client.get("/api/menu").json["summary"]) == 3


def test_menu_needs_no_token(client):
    assert client.get("/api/menu").status_code == 200


def test_menu_not_in_schema(client):
    assert not any("/menu" in p for p in client.get("/api/schema").json["paths"])


def test_addr_fetch_uses_app_root():
    src = (Path(__file__).parents[1] / "ipam/static/app.js").read_text()
    assert "fetch(`/addr" not in src and "app-root" in src
