from nca.pipeline import build_device


def test_iosxr_findings(iosxr_text):
    device = build_device(iosxr_text, platform="iosxr")
    rules = {f.rule_id for f in device.findings}
    assert "HYGIENE-NTP" in rules
    assert "SEC-SNMP-COMMUNITY" in rules
    assert "BGP-NEIGHBOR-SHUT" in rules
    assert "IF-SHUT-WITH-IP" in rules
    assert "LAG-INVENTORY" in rules
    # AAA is present on XR fixture
    assert "HYGIENE-AAA" not in rules


def test_nxos_findings(nxos_text):
    device = build_device(nxos_text, platform="nxos")
    rules = {f.rule_id for f in device.findings}
    assert "HYGIENE-NTP" in rules
    assert "HYGIENE-AAA" in rules
    assert "SEC-SNMP-COMMUNITY" in rules
    assert "BGP-NEIGHBOR-SHUT" in rules
    assert "NX-FEATURES" in rules
    assert "IF-IP-OVERLAP" in rules
