from nca.ask import ask
from nca.pipeline import build_device


def test_iosxr_bgp_coverage(iosxr_text):
    device = build_device(iosxr_text, platform="iosxr")
    assert device.bgp is not None
    assert device.bgp.asn == "65001"
    assert device.bgp.router_id == "10.0.0.1"
    assert device.bgp.cluster_id == "10.0.0.1"
    assert any("ipv4 unicast" in af for af in device.bgp.address_families)
    assert device.bgp.networks

    groups = {g.name: g for g in device.bgp_peer_groups}
    assert "IBGP-CORE" in groups
    assert "10.0.0.2" in groups["IBGP-CORE"].members

    peers = {n.peer: n for n in device.bgp_neighbors}
    assert peers["10.0.0.2"].peer_group == "IBGP-CORE"
    assert peers["10.0.0.2"].route_policy_in == "IBGP-IN"
    assert peers["10.0.0.2"].next_hop_self is True
    assert peers["10.0.0.2"].route_reflector_client is True
    assert peers["10.0.0.3"].ebgp_multihop == "2"
    assert peers["172.16.1.2"].ebgp_multihop is None

    rules = {f.rule_id for f in device.findings}
    assert "BGP-AF-INVENTORY" in rules
    assert "BGP-EBGP-NO-MULTIHOP" in rules


def test_iosxr_bundle_coverage(iosxr_text):
    device = build_device(iosxr_text, platform="iosxr")
    lags = {lag.name: lag for lag in device.lags}
    assert "Bundle-Ether10" in lags
    assert set(lags["Bundle-Ether10"].members) == {
        "GigabitEthernet0/0/0/0",
        "GigabitEthernet0/0/0/2",
    }
    assert lags["Bundle-Ether10"].lacp_mode == "active"
    assert lags["Bundle-Ether10"].min_links == "1"
    assert lags["Bundle-Ether10"].mtu == "9216"
    assert "Bundle-Ether20" in lags
    assert lags["Bundle-Ether20"].members == ["TenGigE0/0/0/4"]
    assert lags["Bundle-Ether20"].lacp_mode == "on"

    # orphan bundle id 99
    assert any(lag.name == "Bundle-Ether99" for lag in device.lags)

    rules = {f.rule_id for f in device.findings}
    assert "LAG-SINGLE-MEMBER" in rules
    assert "LAG-MODE-ON" in rules
    assert "LAG-UNDEFINED" in rules or "LAG-NO-MEMBERS" in rules


def test_bundle_subinterface_not_treated_as_lag():
    text = """\
hostname TEST-RTR
!
interface Bundle-Ether14
 description CORE-LINK
!
interface Bundle-Ether14.1003
 description CUST-A-VLAN1003
 vrf CUST-A
 encapsulation dot1q 1003
 ipv4 address 10.5.5.1 255.255.255.252
!
interface FourHundredGigE0/0/0/14
 bundle id 14 mode active
!
interface FourHundredGigE0/0/0/17
 bundle id 14 mode active
!
"""
    device = build_device(text, platform="iosxr")
    lags = {lag.name: lag for lag in device.lags}

    assert list(lags) == ["Bundle-Ether14"]
    assert set(lags["Bundle-Ether14"].members) == {
        "FourHundredGigE0/0/0/14",
        "FourHundredGigE0/0/0/17",
    }

    rules = {f.rule_id for f in device.findings}
    assert "LAG-NO-MEMBERS" not in rules
    assert "LAG-SINGLE-MEMBER" not in rules
    assert "LAG-ORPHAN-MEMBER" not in rules


def test_nxos_portchannel_and_bgp(nxos_text):
    device = build_device(nxos_text, platform="nxos")
    lags = {lag.name.lower(): lag for lag in device.lags}
    assert "port-channel10" in lags
    assert len(lags["port-channel10"].members) == 2
    assert lags["port-channel10"].lacp_mode == "active"
    assert lags["port-channel20"].lacp_mode == "on"

    peers = {n.peer: n for n in device.bgp_neighbors}
    assert peers["10.1.1.2"].next_hop_self is True
    assert peers["172.16.8.1"].ebgp_multihop is None

    rules = {f.rule_id for f in device.findings}
    assert "LAG-SINGLE-MEMBER" in rules
    assert "BGP-EBGP-NO-MULTIHOP" in rules
    assert "LAG-INVENTORY" in rules


def test_ask_bgp_and_lags(iosxr_text):
    device = build_device(iosxr_text, platform="iosxr")
    summary = ask(device, "show bgp")
    assert "65001" in summary
    assert "Router-ID" in summary

    detail = ask(device, "show bgp neighbor 10.0.0.2")
    assert "IBGP-CORE" in detail or "peer-group" in detail
    assert "route-reflector-client: yes" in detail

    bundles = ask(device, "show bundles")
    assert "Bundle-Ether10" in bundles
    be = ask(device, "show bundle Bundle-Ether10")
    assert "GigabitEthernet0/0/0/0" in be
    assert "mode=active" in be
    assert ask(device, "count lags") == str(len(device.lags))
