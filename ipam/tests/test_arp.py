import pytest

from helpers import vlan

from ipam import collect_arp
from ipam.models import Observation

CLISH = """IP Address       Mac Address        Interface
10.0.100.21      bc:24:11:00:00:21  eth1.100
10.0.20.111      00:50:56:aa:bb:cc  eth1.20
10.0.20.99       (incomplete)       eth1.20
10.0.15.230      50:ec:50:11:22:33  eth1.15
"""


def test_parse_clish():
    rows = collect_arp.parse_clish(CLISH)
    assert len(rows) == 3
    assert rows[0] == ("10.0.100.21", "bc:24:11:00:00:21", "eth1.100")


def test_parse_gaia_loose():
    body = {"dynamic": [{"ipv4-address": "10.0.20.111", "mac-address": "00:50:56:AA:BB:CC", "interface": "eth1.20"}],
            "static": [], "total": 1}
    assert collect_arp.parse_gaia(body) == [("10.0.20.111", "00:50:56:aa:bb:cc", "eth1.20")]


class R:
    def __init__(self, status, body):
        self.status_code, self._body, self.text = status, body, str(body)

    def json(self):
        return self._body


class FakeSession:
    calls = []

    def __init__(self, login_ok=True, arp_status=200):
        self.headers, self.verify, self.login_ok, self.arp_status = {}, True, login_ok, arp_status

    def post(self, url, json=None, timeout=None):
        FakeSession.calls.append(url.rsplit("/", 1)[1])
        if url.endswith("/login"):
            return R(200, {"sid": "abc"}) if self.login_ok else R(400, {"message": "bad"})
        if url.endswith("/logout"):
            return R(200, {})
        return R(self.arp_status, {"dynamic": [
            {"ipv4-address": "10.0.20.111", "mac-address": "00:50:56:aa:bb:cc", "interface": "eth1.20"}]})


@pytest.fixture
def gaia(app, monkeypatch):
    app.config["GAIA_PASSWORD"] = "pw"
    vlan(20, "10.0.20.0/24")
    FakeSession.calls = []
    return monkeypatch


def test_collect_observes_with_vendor(gaia):
    gaia.setattr(collect_arp.requests, "Session", lambda: FakeSession())
    run = collect_arp.collect()
    assert run.ok and run.stats == {"entries": 1}
    o = Observation.query.one()
    assert o.source == "arp" and "VMware" in o.detail["vendor"]
    assert FakeSession.calls == ["login", "show-arp", "logout"]


def test_login_failure_fails_job(gaia):
    gaia.setattr(collect_arp.requests, "Session", lambda: FakeSession(login_ok=False))
    run = collect_arp.collect()
    assert run.ok is False and "login" in run.message


def test_logout_called_on_error(gaia):
    gaia.setattr(collect_arp.requests, "Session", lambda: FakeSession(arp_status=404))
    run = collect_arp.collect()
    assert run.ok is False
    assert FakeSession.calls[-1] == "logout"


def test_not_configured_skips(app):
    run = collect_arp.collect()
    assert run.ok and run.stats == {"skipped": "not configured"}
