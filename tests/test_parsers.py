from nca.models import Platform
from nca.parsers import parse_config
from nca.redact import redact_text


def test_iosxr_parser(iosxr_text):
    device = parse_config(redact_text(iosxr_text), Platform.IOSXR)
    assert device.hostname == "xr-pe1"
    assert device.platform == Platform.IOSXR
    assert device.bgp_as == "65001"
    assert any(v.name == "CUST-A" for v in device.vrfs)
    assert any(i.name == "Bundle-Ether10" for i in device.interfaces)
    peers = {n.peer: n for n in device.bgp_neighbors}
    assert "10.0.0.2" in peers
    assert peers["10.0.0.2"].password is True
    assert peers["10.0.0.3"].shutdown is True
    assert any(n.peer == "10.10.10.2" and n.vrf == "CUST-A" for n in device.bgp_neighbors)
    assert device.has_aaa is True
    assert device.has_ntp is False
    assert device.snmp_communities == 1
    assert any(a.name == "BLOCK-RFC1918" for a in device.acls)
    assert any(p.name == "PASS-ALL" for p in device.route_policies)
    assert any(p.name == "PS-CUST-A" for p in device.prefix_sets)


def test_nxos_parser(nxos_text):
    device = parse_config(redact_text(nxos_text), Platform.NXOS)
    assert device.hostname == "nx-leaf1"
    assert "bgp" in device.features
    assert any(v.name == "CUST-A" for v in device.vrfs)
    eth = next(i for i in device.interfaces if i.name == "Ethernet1/1")
    assert eth.vrf == "CUST-A"
    assert eth.bundle == "port-channel10"
    peers = {n.peer: n for n in device.bgp_neighbors}
    assert peers["10.1.1.3"].shutdown is True
    assert any(n.vrf == "CUST-A" for n in device.bgp_neighbors)
    assert device.has_ntp is False
    assert device.has_aaa is False
    assert any(a.name == "ACL-MGMT" for a in device.acls)
