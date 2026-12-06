from ipam import oui


def test_vendor_lookup():
    assert "VMware" in oui.vendor("00:50:56:aa:bb:cc")
    assert oui.vendor("bc:24:11:00:00:01").startswith("Proxmox")


def test_randomised_mac():
    assert oui.vendor("da:a1:19:00:00:01") == "(randomised MAC)"
    assert oui.vendor(None) is None
