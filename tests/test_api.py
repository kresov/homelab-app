import pytest

from helpers import seen

from ipam import docsync
from ipam.docsparse import parse
from ipam.models import ChangeLog, IpAddress, Prefix, VirtualMachine

TOKEN = {"Authorization": "Token s3cret"}


@pytest.fixture
def seeded(app, assets_text):
    docsync.reconcile(parse(assets_text))
    app.config["API_TOKEN"] = "s3cret"
    return app


def _pid(prefix):
    return Prefix.query.filter_by(prefix=prefix).one().id


def test_list_shape_and_filters(client, seeded):
    r = client.get("/api/ipam/ip-addresses/?vlan=100&limit=5").get_json()
    assert set(r) == {"count", "next", "previous", "results"}
    n100 = sum(1 for a in IpAddress.query.all() if a.interface and a.interface.vlan and a.interface.vlan.vid == 100)
    assert r["count"] == n100
    assert len(r["results"]) == 5 and r["next"] and r["previous"] is None
    first = r["results"][0]
    assert {"address", "state", "assigned_object", "vlan", "source"} <= set(first)


def test_prefix_filter(client, seeded):
    r = client.get("/api/ipam/ip-addresses/?prefix=10.0.50.0/24").get_json()
    assert r["count"] == 6 and all(x["host"].startswith("10.0.50.") for x in r["results"])
    r = client.get("/api/ipam/prefixes/?contains=10.0.101.10").get_json()
    assert [p["prefix"] for p in r["results"]] == ["10.0.100.0/23"]


def test_other_lists(client, seeded):
    for path in ("/api/ipam/aggregates/", "/api/ipam/vlans/?vid=20", "/api/ipam/ip-ranges/", "/api/dcim/devices/",
                 "/api/dcim/interfaces/", "/api/virtualization/virtual-machines/?node=proxmox-02"):
        r = client.get(path)
        assert r.status_code == 200, path
    vm = client.get("/api/virtualization/virtual-machines/?vmid=100092").get_json()["results"][0]
    assert vm["name"] == "claude" and vm["interfaces"][0]["addresses"] == ["10.0.100.92/23"]
    assert client.get("/api/ipam/prefixes/99999/").status_code == 404


def test_available_ips_get(client, seeded):
    r = client.get(f"/api/ipam/prefixes/{_pid('10.0.50.0/24')}/available-ips/?limit=2").get_json()
    assert [x["host"] for x in r] == ["10.0.50.2", "10.0.50.3"]
    assert r[0]["vmid_hint"] == 50002


def test_available_ips_post_reserves(client, seeded):
    r = client.post(f"/api/ipam/prefixes/{_pid('10.0.50.0/24')}/available-ips/", headers=TOKEN,
                    json={"description": "test box", "owner": {"type": "vm", "name": "testbox", "create": True}})
    assert r.status_code == 201, r.get_json()
    body = r.get_json()
    assert body["host"] == "10.0.50.2" and body["assigned_object"]["name"] == "testbox"
    assert ChangeLog.query.filter_by(actor="api", object_type="ip_address").count() == 1
    assert VirtualMachine.query.filter_by(name="testbox").one().source == "app"


def test_write_requires_token(client, seeded):
    pid = _pid("10.0.50.0/24")
    assert client.post(f"/api/ipam/prefixes/{pid}/available-ips/").status_code == 401
    assert client.post(f"/api/ipam/prefixes/{pid}/available-ips/", headers={"Authorization": "Token nope"}).status_code == 401


def test_writes_disabled_without_config(client, app):
    assert client.post("/api/ipam/ip-addresses/", json={"address": "10.0.50.9"}).status_code == 503


def test_doc_object_write_409(client, seeded):
    a = IpAddress.query.filter_by(host="10.0.100.92").one()
    assert client.delete(f"/api/ipam/ip-addresses/{a.id}/", headers=TOKEN).status_code == 409
    assert client.patch(f"/api/ipam/ip-addresses/{a.id}/", headers=TOKEN, json={"description": "x"}).status_code == 409
    r = client.patch(f"/api/ipam/ip-addresses/{a.id}/", headers=TOKEN, json={"dns_name": "claude.home.vinscak.net"})
    assert r.status_code == 200 and r.get_json()["dns_name"] == "claude.home.vinscak.net"


def test_bad_reserve_400(client, seeded):
    r = client.post("/api/ipam/ip-addresses/", headers=TOKEN, json={"address": "10.0.100.92"})
    assert r.status_code == 400 and "already" in r.get_json()["error"]
    r = client.post("/api/ipam/ip-addresses/", headers=TOKEN, json={"address": "10.0.50.20", "owner": {"type": "vm", "name": "ghost"}})
    assert r.status_code == 400 and "ghost" in r.get_json()["error"]


def test_create_patch_delete_app_address(client, seeded):
    r = client.post("/api/ipam/ip-addresses/", headers=TOKEN, json={"address": "10.0.50.20", "description": "x"})
    assert r.status_code == 201
    aid = r.get_json()["id"]
    r = client.patch(f"/api/ipam/ip-addresses/{aid}/", headers=TOKEN, json={"status": "active", "role": "vip"})
    assert r.get_json()["status"] == "active"
    assert client.patch(f"/api/ipam/ip-addresses/{aid}/", headers=TOKEN, json={"status": "bogus"}).status_code == 400
    assert client.delete(f"/api/ipam/ip-addresses/{aid}/", headers=TOKEN).status_code == 204


def test_lookup_by_ip_name_mac(client, seeded):
    seen("10.0.100.92", source="arp", mac="bc:24:11:00:00:92")
    by_ip = client.get("/api/lookup?q=10.0.100.92").get_json()
    assert by_ip["matches"][0]["owner"] == "claude"
    assert by_ip["matches"][0]["observations"][0]["source"] == "arp"
    by_name = client.get("/api/lookup?q=gw-3600").get_json()
    assert len(by_name["matches"]) == 8
    by_mac = client.get("/api/lookup?q=BC-24-11-00-00-92").get_json()
    assert [m["host"] for m in by_mac["matches"]] == ["10.0.100.92"]
    assert client.get("/api/lookup").status_code == 400


def test_schema_lists_paths(client, app):
    s = client.get("/api/schema").get_json()
    assert s["openapi"].startswith("3.")
    assert "/api/lookup" in s["paths"] and "post" in s["paths"]["/api/ipam/prefixes/{id}/available-ips/"]


# ---------------------------------------------------------------- review fixes (2026-12-06)
@pytest.mark.parametrize("body", [
    ["not", "an", "object"], {"address": 5}, {"address": "10.0.50.30", "role": "x" * 20},
    {"address": "10.0.50.30", "description": {"x": 1}},
    {"address": "10.0.50.30", "owner": {"type": "vm", "name": 7}},
    {"address": "10.0.50.30", "owner": {"type": "vm", "name": "n", "create": True, "vmid": "abc"}},
])
def test_bad_bodies_are_400_not_500(client, seeded, body):
    assert client.post("/api/ipam/ip-addresses/", headers=TOKEN, json=body).status_code == 400


def test_patch_validation(client, seeded):
    r = client.post("/api/ipam/ip-addresses/", headers=TOKEN, json={"address": "10.0.50.21"})
    aid = r.get_json()["id"]
    assert client.patch(f"/api/ipam/ip-addresses/{aid}/", headers=TOKEN, json=[1]).status_code == 400
    assert client.patch(f"/api/ipam/ip-addresses/{aid}/", headers=TOKEN, json={"dns_name": 5}).status_code == 400


def test_owner_type_mismatch(client, seeded):
    r = client.post("/api/ipam/ip-addresses/", headers=TOKEN,
                    json={"address": "10.0.50.22", "owner": {"type": "device", "name": "CLAUDE", "create": True}})
    assert r.status_code == 400 and "is a VM" in r.get_json()["error"]


def test_api_hold_until(client, seeded):
    r = client.post("/api/ipam/ip-addresses/", headers=TOKEN, json={"address": "10.0.50.70", "hold_until": "2099-01-31"})
    assert r.status_code == 201 and r.get_json()["hold_until"] == "2099-01-31"
    aid = r.get_json()["id"]
    assert client.patch(f"/api/ipam/ip-addresses/{aid}/", headers=TOKEN, json={"hold_until": "nope"}).status_code == 400
    r = client.patch(f"/api/ipam/ip-addresses/{aid}/", headers=TOKEN, json={"hold_until": "2099-02-28"})
    assert r.get_json()["hold_until"] == "2099-02-28"
    r = client.patch(f"/api/ipam/ip-addresses/{aid}/", headers=TOKEN, json={"status": "active"})
    assert r.get_json()["hold_until"] is None
    assert client.post("/api/ipam/ip-addresses/", headers=TOKEN,
                       json={"address": "10.0.50.71", "hold_until": "2001-01-01"}).status_code == 400
