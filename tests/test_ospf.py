from nca.ask import ask
from nca.pipeline import build_device


def test_iosxr_ospf_parsing(iosxr_text):
    device = build_device(iosxr_text, platform="iosxr")
    assert len(device.ospf_processes) == 1
    proc = device.ospf_processes[0]
    assert proc.process_id == "CORE"
    assert proc.router_id == "10.0.0.1"
    assert "0" in proc.area_ids
    assert "1" in proc.area_ids

    areas = {a.area_id: a for a in proc.areas}
    assert areas["0"].authentication == "message-digest"
    assert areas["1"].area_type == "stub"
    assert "Bundle-Ether10" in areas["0"].interfaces

    ifaces = {i.name: i for i in proc.interfaces}
    assert ifaces["Loopback0"].passive is True
    assert ifaces["Bundle-Ether10"].network_type == "point-to-point"
    assert ifaces["Bundle-Ether10"].auth_type == "message-digest"
    assert ifaces["Bundle-Ether10"].bfd is True
    assert ifaces["Bundle-Ether10"].hello_interval == "1"
    assert ifaces["Bundle-Ether10"].dead_interval == "4"
    assert any("bgp" in r for r in proc.redistribute)


def test_iosxr_ospf_findings(iosxr_text):
    device = build_device(iosxr_text, platform="iosxr")
    rules = {f.rule_id for f in device.findings}
    assert "OSPF-INVENTORY" in rules
    assert "OSPF-MULTI-AREA" in rules
    assert "OSPF-REDISTRIBUTE" in rules
    # GigabitEthernet0/0/0/1 is shutdown in fixture
    assert "OSPF-IF-SHUT" in rules


def test_nxos_ospf_parsing(nxos_text):
    device = build_device(nxos_text, platform="nxos")
    proc = device.ospf_processes[0]
    assert proc.process_id == "1"
    assert proc.router_id == "10.1.1.1"
    assert "0" in proc.area_ids
    assert "10" in proc.area_ids
    assert any("10.30.30.0/30" in n for n in proc.networks)
    assert "default" in proc.passive_interfaces

    ifaces = {i.name.lower(): i for i in proc.interfaces}
    assert "loopback0" in ifaces
    assert ifaces["loopback0"].area == "0"
    assert "port-channel10" in ifaces
    assert ifaces["port-channel10"].network_type == "point-to-point"
    assert ifaces["port-channel10"].auth_type == "message-digest"


def test_ask_ospf(iosxr_text):
    device = build_device(iosxr_text, platform="iosxr")
    summary = ask(device, "show ospf")
    assert "CORE" in summary
    detail = ask(device, "show ospf CORE")
    assert "Bundle-Ether10" in detail
    assert "message-digest" in detail
    areas = ask(device, "show ospf areas")
    assert "area=0" in areas or "area=0 " in areas or "area=0" in areas.replace(" ", "")
    assert "stub" in areas
    ifaces = ask(device, "show ospf interfaces")
    assert "Bundle-Ether10" in ifaces
    assert ask(device, "count ospf") == "1"
