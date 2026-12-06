import pytest

from ipam import net


def test_vmid_hint():
    assert net.vmid_hint("10.0.100.92") == 100092
    assert net.vmid_hint("10.0.10.15") == 10015
    assert net.vmid_hint("10.0.50.11") == 50011
    assert net.vmid_hint("10.0.101.10") == 101010


def test_usable_hosts_slash23():
    hosts = list(net.usable_hosts("10.0.100.0/23"))
    assert len(hosts) == 510
    assert str(hosts[0]) == "10.0.100.1"
    assert str(hosts[-1]) == "10.0.101.254"


def test_containing_prefix_most_specific():
    assert net.containing_prefix("10.0.101.10", ["10.0.0.0/16", "10.0.100.0/23", "10.0.101.0/24"]) == "10.0.101.0/24"
    assert net.containing_prefix("192.168.9.1", ["10.0.0.0/16"]) is None


@pytest.mark.parametrize("bad", ["10.0.300.1", "abc", ""])
def test_parse_host_rejects_junk(bad):
    with pytest.raises(ValueError):
        net.parse_host(bad)


def test_normalise_mac():
    assert net.normalise_mac("04-F0-21-C2-CB-31") == "04:f0:21:c2:cb:31"
    assert net.normalise_mac("nope") is None


def test_utilisation():
    assert net.utilisation(127, "10.0.10.0/24") == 50.0
