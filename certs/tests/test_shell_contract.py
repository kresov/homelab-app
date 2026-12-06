import json
import re

P = {"HTTP_X_FORWARDED_PREFIX": "/certs"}


def test_menu_endpoint_shape(client):
    m = client.get("/api/menu", environ_base=P).json
    assert m["app"] == "certs" and m["items"][0]["url"] == "/certs/"
    assert {s["label"] for s in m["summary"]} == {"Expiring", "Expired", "Untrusted"}


def test_menu_survives_db_error(client, monkeypatch):
    from sqlalchemy.exc import OperationalError
    from certs import queries

    monkeypatch.setattr(queries, "badge_counts", lambda now: (_ for _ in ()).throw(OperationalError("x", {}, None)))
    monkeypatch.setattr(queries, "overview", lambda now: (_ for _ in ()).throw(OperationalError("x", {}, None)))
    assert client.get("/api/menu").status_code == 200


def test_page_uses_shell_and_prefix(client):
    html = client.get("/", environ_base=P).get_data(as_text=True)
    assert 'src="/shell/shell.js"' in html and 'id="shell-menu"' in html
    assert '<meta name="app-root" content="/certs">' in html and 'class="side"' not in html
    assert 'href="/certs/static/style.css' in html


def test_without_prefix_links_are_root_relative(client):
    assert 'href="/static/style.css' in client.get("/").get_data(as_text=True)


def test_active_item_marked(client):
    html = client.get("/certificates", environ_base=P).get_data(as_text=True)
    menu = json.loads(re.search(r'id="shell-menu">(.*?)</script>', html, re.S).group(1))
    assert [i["label"] for i in menu["items"] if i["active"]] == ["Certificates"]


def test_session_cookie_name_and_path(app):
    app.config["SESSION_COOKIE_PATH"] = "/certs"
    c = app.test_client()
    r = c.post("/sync", data={}, environ_base=P)  # flashes, so the session cookie is set
    cookie = r.headers.get("Set-Cookie", "")
    assert "certs_session=" in cookie and "Path=/certs" in cookie


def test_form_action_carries_prefix(client):
    assert 'action="/certs/' in client.get("/issue", environ_base=P).get_data(as_text=True)
