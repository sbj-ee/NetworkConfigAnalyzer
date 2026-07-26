from nca.ask import ask
from nca.pipeline import build_device


def test_ask_hostname(iosxr_text):
    device = build_device(iosxr_text, platform="iosxr")
    assert ask(device, "what is the hostname") == "xr-pe1"


def test_ask_list_interfaces_vrf(iosxr_text):
    device = build_device(iosxr_text, platform="iosxr")
    out = ask(device, "list interfaces in VRF CUST-A")
    assert "Bundle-Ether10" in out
    assert "Loopback0" not in out


def test_ask_bgp_and_counts(nxos_text):
    device = build_device(nxos_text, platform="nxos")
    assert ask(device, "count vrfs") == "1"
    bgp = ask(device, "show bgp neighbors")
    assert "10.1.1.2" in bgp
    assert "shut" in bgp


def test_ask_findings_filter(nxos_text):
    device = build_device(nxos_text, platform="nxos")
    out = ask(device, "show findings severity high")
    assert "HYGIENE-AAA" in out or "SEC-SNMP" in out
    assert "NX-FEATURES" not in out


def test_ask_is_shutdown_and_search(iosxr_text):
    device = build_device(iosxr_text, platform="iosxr")
    assert ask(device, "is interface GigabitEthernet0/0/0/1 shutdown") == "yes"
    assert ask(device, "is interface Loopback0 shutdown") == "no"
    search = ask(device, "search BLOCK-RFC1918")
    assert "BLOCK-RFC1918" in search


def test_ask_unknown():
    from nca.models import DeviceConfig

    out = ask(DeviceConfig(), "explain everything")
    assert "Unrecognized" in out
    assert "list interfaces" in out
