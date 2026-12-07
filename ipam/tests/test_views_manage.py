import pytest

from helpers import claim, seen, vlan

from ipam import create_app, docsync
from ipam.docsparse import parse
from ipam.extensions import db
from ipam.models import (ChangeLog, Device, Interface, IpAddress, IpRange, JobRequest, Prefix, Tag, TagLink, Triage,
                         VirtualMachine)


@pytest.fixture
def seeded(app, assets_text):
    docsync.reconcile(parse(assets_text))
    return app


def ok(r):
    assert r.status_code in (200, 302), (r.status_code, r.get_data(as_text=True)[:500])
    return r.get_data(as_text=True)


def test_reserve_form_proposes_next_free(client, app):
    p = vlan(50, "10.0.50.0/24")
    claim("10.0.50.1", "10.0.50.0/24", owner="gw-3600")
    b = ok(client.get(f"/reserve?prefix={p.id}"))
    assert 'value="10.0.50.2"' in b
    assert "VMID 50002" in b


def test_reserve_post_creates_and_logs(client, app):
    p = vlan(100, "10.0.100.0/23")
    r = client.post("/reserve", data={"prefix": p.id, "address": "10.0.100.150", "description": "new box",
                                      "owner_kind": "new-vm", "new_name": "newbox", "new_node": "proxmox-01",
                                      "use_vmid": "1", "mac": "BC:24:11:00:01:50"})
    assert r.status_code == 302
    a = IpAddress.query.filter_by(host="10.0.100.150").one()
    assert a.source == "app" and a.owner_name == "newbox"
    vm = VirtualMachine.query.filter_by(name="newbox").one()
    assert vm.vmid == 100150
    assert a.interface.mac == "bc:24:11:00:01:50"
    assert ChangeLog.query.filter_by(actor="ui", object_type="ip_address").count() == 1


@pytest.mark.parametrize("address,word", [
    ("10.0.51.5", "outside"), ("10.0.50.0", "network"), ("10.0.50.255", "broadcast"),
    ("10.0.50.1", "already"), ("junk", "valid"),
])
def test_reserve_bad_input_rerenders(client, app, address, word):
    p = vlan(50, "10.0.50.0/24")
    claim("10.0.50.1", "10.0.50.0/24", owner="gw-3600")
    r = client.post("/reserve", data={"prefix": p.id, "address": address, "owner_kind": "none"})
    assert r.status_code == 400
    assert word in r.get_data(as_text=True)
    assert IpAddress.query.count() == 1


def test_reserve_from_queue_prefills_ptr_and_mac(client, app):
    vlan(20, "10.0.20.0/24")
    seen("10.0.20.99", source="arp", mac="00:50:56:aa:bb:cc", detail={"vendor": "VMware, Inc."})
    seen("10.0.20.99", source="sweep", detail={"ptr": "phone.home.vinscak.net"})
    b = ok(client.get("/reserve?from=10.0.20.99"))
    assert 'value="phone.home.vinscak.net"' in b
    assert 'value="00:50:56:aa:bb:cc"' in b
    assert 'value="10.0.20.99"' in b


def test_activate(client, app):
    vlan(50, "10.0.50.0/24")
    a = claim("10.0.50.7", "10.0.50.0/24", source="app")
    ok(client.post(f"/ip-addresses/{a.id}/activate"))  # never seen: refused
    assert db.session.get(IpAddress, a.id).status == "reserved"
    seen("10.0.50.7")
    ok(client.post(f"/ip-addresses/{a.id}/activate"))
    assert db.session.get(IpAddress, a.id).status == "active"


def test_triage_ignore_moves_item(client, app):
    vlan(20, "10.0.20.0/24")
    seen("10.0.20.99")
    assert "10.0.20.99" in ok(client.get("/queue?tab=seen"))
    ok(client.post("/queue/10.0.20.99/triage", data={"state": "ignored", "note": "a phone"}))
    assert Triage.query.one().note == "a phone"
    assert 'href="/addr/10.0.20.99"' not in ok(client.get("/queue?tab=seen"))
    assert 'href="/addr/10.0.20.99"' in ok(client.get("/queue?tab=ignored"))
    ok(client.post("/queue/10.0.20.99/clear"))
    assert Triage.query.count() == 0


def test_pasterow_and_not_in_docs(client, seeded):
    p = Prefix.query.filter_by(prefix="10.0.100.0/23").one()
    client.post("/reserve", data={"prefix": p.id, "address": "10.0.100.150", "description": "new box",
                                  "owner_kind": "new-vm", "new_name": "newbox", "new_node": "proxmox-01", "use_vmid": "1"})
    b = ok(client.get("/not-in-docs"))
    assert "| newbox | proxmox-01 | 10.0.100.150 | 100150 | new box |" in b


def test_pasterow_vlan20_has_ip_type(client, seeded):
    from ipam import pasterow, reserve

    a = reserve.reserve("10.0.20.140", description="tablet")
    assert pasterow.row(a) == "|  | physical | 10.0.20.140 |  | DHCP (reserved) | tablet |"
    assert pasterow.missing(a) and "name" in pasterow.missing(a)[0]
    a.dns_name = "tablet.home.vinscak.net"
    assert pasterow.row(a).startswith("| tablet | physical |") and pasterow.missing(a) == []


def test_sources_not_configured_banner(client, seeded):
    b = ok(client.get("/sources"))
    assert "ipam_proxmox_token" in b and "ipam_github_token" in b and "ipam_gaia_password" in b


def test_job_button_queues_request(client, app):
    ok(client.post("/jobs/docs-sync", data={"force": "1"}))
    r = JobRequest.query.one()
    assert (r.kind, r.args) == ("docs-sync", {"force": True})
    assert client.post("/jobs/rm-rf").status_code == 404


def test_toggle_sweep(client, app):
    p = vlan(90, "10.0.90.0/24")
    ok(client.post(f"/prefixes/{p.id}/sweep"))
    assert db.session.get(Prefix, p.id).sweep_enabled is False


def test_doc_object_locked_fields_ignored(client, seeded):
    d = Device.query.filter_by(name="gw-3600").one()
    ok(client.post(f"/edit/device/{d.id}", data={"name": "renamed", "notes": "core firewall", "tags": "core"}))
    d = Device.query.filter_by(id=d.id).one()
    assert d.name == "gw-3600" and d.notes == "core firewall"
    assert TagLink.query.join(Tag).filter(Tag.name == "core", TagLink.object_id == d.id).count() == 1
    assert client.get(f"/delete/device/{d.id}").status_code == 302
    assert db.session.get(Device, d.id) is not None


def test_create_edit_delete_app_range(client, app):
    vlan(20, "10.0.20.0/24")
    r = client.post("/new/ip_range", data={"start": "10.0.20.150", "end": "10.0.20.199", "role": "dhcp", "description": "pool"})
    assert r.status_code == 302
    rng = IpRange.query.one()
    assert (rng.start_int, rng.end_int) != (0, 0)
    bad = client.post(f"/edit/ip_range/{rng.id}", data={"start": "10.0.20.200", "end": "10.0.20.150", "role": "dhcp"})
    assert bad.status_code == 400 and "Start must not be after End" in bad.get_data(as_text=True)
    ok(client.post(f"/delete/ip_range/{rng.id}"))
    assert IpRange.query.count() == 0
    assert ChangeLog.query.filter_by(object_type="ip_range").count() == 2


def test_create_vlan_validation(client, app):
    r = client.post("/new/vlan", data={"vid": "9999", "name": "x"})
    assert r.status_code == 400 and "1–4094" in r.get_data(as_text=True)


def test_edit_interface_mac(client, seeded):
    i = Interface.query.join(Device).filter(Device.name == "gw-3600", Interface.name == "VLAN10").one()
    ok(client.post(f"/edit/interface/{i.id}", data={"mac": "00-1C-7F-00-00-10"}))
    assert db.session.get(Interface, i.id).mac == "00:1c:7f:00:00:10"


def test_pages_render(client, seeded):
    for path in ("/queue", "/not-in-docs", "/sources", "/imports", "/activity", "/activity?actor=import",
                 "/reserve", "/new/prefix", "/new/device", "/new/virtual_machine"):
        ok(client.get(path))


def test_csrf_enforced():
    app = create_app({"TESTING": True, "SQLALCHEMY_DATABASE_URI": "sqlite://", "WTF_CSRF_ENABLED": True})
    with app.app_context():
        db.create_all()
        r = app.test_client().post("/jobs/docs-sync")
        assert r.status_code == 400
        assert JobRequest.query.count() == 0


# ---------------------------------------------------------------- review fixes (2026-12-06)
def test_new_vm_name_case_insensitive(client, seeded):
    p = Prefix.query.filter_by(prefix="10.0.100.0/23").one()
    r = client.post("/reserve", data={"prefix": p.id, "address": "10.0.100.150", "owner_kind": "new-vm",
                                      "new_name": "CLAUDE", "new_node": "proxmox-01"})
    assert r.status_code == 400 and "claude already exists" in r.get_data(as_text=True)
    r = client.post("/new/device", data={"name": "Claude"})
    assert r.status_code == 400 and "already exists" in r.get_data(as_text=True)


def test_triage_next_stays_inside_app(client, app):
    vlan(20, "10.0.20.0/24")
    seen("10.0.20.99")
    for bad in ("https://evil.example/", "//evil.example/x", "/\evil.example"):
        r = client.post("/queue/10.0.20.99/triage", data={"state": "ignored", "next": bad})
        assert r.headers["Location"].endswith("/queue"), bad
    r = client.post("/queue/10.0.20.99/triage", data={"state": "ignored", "next": "/queue?tab=seen"})
    assert r.headers["Location"].endswith("/queue?tab=seen")


def test_activity_escapes_client_ip(client, app):
    db.session.add(ChangeLog(actor="ui", object_type="vlan", object_id=1, object_repr="x", action="create",
                             client_ip="<script>x</script>"))
    db.session.commit()
    b = ok(client.get("/activity"))
    assert "<script>x</script>" not in b and "&lt;script&gt;" in b


def test_delete_linked_tag_and_used_vlan(client, app):
    p = vlan(60, "10.0.60.0/24")
    v = db.session.get(Prefix, p.id).vlan
    v.source = "app"
    t = Tag(name="lab")
    db.session.add(t)
    db.session.flush()
    db.session.add(TagLink(tag_id=t.id, object_type="vlan", object_id=v.id, source="app"))
    db.session.commit()
    ok(client.post(f"/delete/tag/{t.id}"))
    assert TagLink.query.count() == 0
    ok(client.post(f"/delete/vlan/{v.id}"))
    assert db.session.get(Prefix, p.id).vlan_id is None


def test_doc_device_role_editable(client, seeded):
    d = Device.query.filter_by(name="gw-3600").one()
    ok(client.post(f"/edit/device/{d.id}", data={"role": "firewall", "serial": "CP123", "device_type": "Quantum 3600"}))
    d = db.session.get(Device, d.id)
    assert (d.role, d.serial, d.device_type) == ("firewall", "CP123", "Quantum 3600")


def test_sources_shows_held_deletions(client, seeded):
    from ipam.models import DocImport

    db.session.add(DocImport(ok=True, git_sha="x", stats={"held": {"count": 3, "reason": "test", "objects": ["vlan 50"]}}))
    db.session.commit()
    b = ok(client.get("/sources"))
    assert "held back 3 deletion" in b and "Apply the deletions" in b
    ok(client.post("/jobs/docs-sync", data={"force": "1", "allow_deletes": "1"}))
    assert JobRequest.query.one().args == {"force": True, "allow_deletes": True}


def test_reserve_with_hold_extend_and_activate(client, app):
    from datetime import date, timedelta

    p = vlan(50, "10.0.50.0/24")
    soon = (date.today() + timedelta(days=3)).isoformat()
    ok(client.post("/reserve", data={"prefix": p.id, "address": "10.0.50.60", "owner_kind": "none", "hold_until": soon}))
    a = IpAddress.query.filter_by(host="10.0.50.60").one()
    assert a.hold_until.isoformat() == soon
    ok(client.post(f"/ip-addresses/{a.id}/extend"))
    assert db.session.get(IpAddress, a.id).hold_until == date.fromisoformat(soon) + timedelta(days=30)
    seen("10.0.50.60")
    ok(client.post(f"/ip-addresses/{a.id}/activate"))
    a = db.session.get(IpAddress, a.id)
    assert a.status == "active" and a.hold_until is None


def test_reserve_rejects_past_hold(client, app):
    p = vlan(50, "10.0.50.0/24")
    r = client.post("/reserve", data={"prefix": p.id, "address": "10.0.50.61", "owner_kind": "none", "hold_until": "2020-01-01"})
    assert r.status_code == 400 and "in the past" in r.get_data(as_text=True)


def test_queue_offers_extend_and_release(client, app):
    from datetime import date, timedelta

    vlan(50, "10.0.50.0/24")
    a = claim("10.0.50.62", "10.0.50.0/24", source="app")
    a.hold_until = date.today() - timedelta(days=1)
    db.session.commit()
    b = ok(client.get("/queue?tab=stale"))
    assert f"/ip-addresses/{a.id}/extend" in b and f"/delete/ip_address/{a.id}" in b


def test_shared_on_purpose(client, seeded):
    b = ok(client.get("/queue?tab=conflict"))
    assert 'href="/addr/10.0.10.13"' in b and "Shared on purpose" in b
    ok(client.post("/queue/10.0.10.13/triage", data={"state": "shared", "note": "proxmox-03 and esxi-03 take turns"}))
    assert 'href="/addr/10.0.10.13"' not in ok(client.get("/queue?tab=conflict"))
    b = ok(client.get("/queue?tab=ignored"))
    assert 'href="/addr/10.0.10.13"' in b and "No longer shared" in b
    from ipam import addrstate, queries
    assert addrstate.info("10.0.10.13", queries.request_now()).state == "documented"
    # a MAC on the wire that neither claim has is still a conflict
    seen("10.0.10.13", source="arp", mac="de:ad:be:ef:00:01")
    i = addrstate.info("10.0.10.13", queries.request_now())
    claimed = [c for c in i.claims if c.interface and c.interface.mac]
    assert i.state == ("conflict" if claimed else "documented")


def test_quick_find(client, seeded):
    r = client.get("/find?q=10.0.100.92")
    assert r.status_code == 302 and r.headers["Location"].endswith("/addr/10.0.100.92")
    r = client.get("/find?q=CLAUDE")
    assert r.status_code == 302 and r.headers["Location"].endswith("/addr/10.0.100.92")
    b = ok(client.get("/find?q=gw-3600"))
    assert b.count('href="/addr/') >= 8
    assert "Nothing matches" in ok(client.get("/find?q=zzznothing"))
    assert 'class="topbar-search quickfind"' in ok(client.get("/"))


def test_queue_buttons_return_under_prefix(client, app):
    vlan(20, "10.0.20.0/24")
    seen("10.0.20.98")
    html = ok(client.get("/queue?tab=seen", environ_base={"HTTP_X_FORWARDED_PREFIX": "/ipam"}))
    assert 'name="next" value="/ipam/queue?tab=seen"' in html


def test_shared_vip_with_two_macs_leaves_the_conflict_tab(client, app):
    # a keepalived VIP claimed by three nodes, seen with two MACs as it moves between them
    vlan(100, "10.0.100.0/23")
    for n in ("docker-01", "docker-02", "docker-03"):
        claim("10.0.100.40", "10.0.100.0/23", owner=n)
    seen("10.0.100.40", source="arp", mac="00:50:56:89:c0:a9")
    seen("10.0.100.40", source="sweep", mac="b6:20:5a:0d:03:31")
    assert 'href="/addr/10.0.100.40"' in ok(client.get("/queue?tab=conflict"))
    r = client.post("/queue/10.0.100.40/triage", data={"state": "shared", "next": "/queue?tab=conflict"}, follow_redirects=True)
    b = ok(r)
    assert 'href="/addr/10.0.100.40"' not in b and "10.0.100.40: shared." in b
    assert 'href="/addr/10.0.100.40"' in ok(client.get("/queue?tab=ignored"))


def test_triage_that_leaves_a_conflict_says_so(client, app):
    # documented MAC on both claims, a third MAC on the wire: still a conflict after "shared"
    vlan(100, "10.0.100.0/23")
    claim("10.0.100.50", "10.0.100.0/23", owner="a", mac="aa:aa:aa:aa:aa:aa")
    claim("10.0.100.50", "10.0.100.0/23", owner="b", mac="bb:bb:bb:bb:bb:bb")
    seen("10.0.100.50", source="arp", mac="cc:cc:cc:cc:cc:cc")
    r = client.post("/queue/10.0.100.50/triage", data={"state": "shared", "next": "/queue?tab=conflict"}, follow_redirects=True)
    b = ok(r)
    assert "still a conflict" in b and "isn&#39;t the documented" in b


def test_queue_table_is_not_nested_or_nowrap(client, seeded):
    b = ok(client.get("/queue?tab=conflict"))
    assert '<table class="list queue">' in b and 'class="actions"' in b and "white-space:nowrap" not in b
    assert '<section class="card"><div class="table-scroll">' not in b


def test_list_search_is_live(client, seeded):
    b = ok(client.get("/ip-addresses"))
    assert "data-live" in b and "data-results" in b
    narrowed = ok(client.get("/ip-addresses?q=10.0.100.92"))
    assert "10.0.100.92" in narrowed and "search: 10.0.100.92" in narrowed
    assert narrowed.count("<tr") < b.count("<tr")


def test_overview_sources_strip_has_labels(client, seeded):
    b = ok(client.get("/"))
    assert "Data sources · last run" in b and "gw-3600 ARP" in b and 'class="pulse stacked"' in b
