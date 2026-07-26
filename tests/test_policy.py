from nca.pipeline import build_device


def test_iosxr_acl_and_rpl_parsing(iosxr_text):
    device = build_device(iosxr_text, platform="iosxr")

    acls = {a.name: a for a in device.acls}
    assert "BLOCK-RFC1918" in acls
    assert acls["BLOCK-RFC1918"].has_permit_any_any is True
    assert acls["ACL-MGMT"].applied_on
    assert any("MgmtEth" in s for s in acls["ACL-MGMT"].applied_on)
    assert not acls["BLOCK-RFC1918"].applied_on

    ps = {p.name: p for p in device.prefix_sets}
    assert "10.10.10.0/30" in ps["PS-CUST-A"].members
    assert ps["PS-CUST-A"].referenced_by

    rpl = {p.name: p for p in device.route_policies}
    assert rpl["PASS-ALL"].has_unconditional_pass is True
    assert "PS-CUST-A" in rpl["IBGP-IN"].prefix_sets
    assert "TAG-CUST" in rpl["IBGP-OUT"].applies
    assert rpl["IBGP-IN"].used_by
    assert "PS-MISSING" in rpl["CUST-A-OUT"].prefix_sets

    peers = {n.peer: n for n in device.bgp_neighbors}
    assert peers["10.0.0.2"].route_policy_in == "IBGP-IN"
    assert peers["10.10.10.2"].route_policy_out == "CUST-A-OUT"


def test_iosxr_acl_rpl_findings(iosxr_text):
    device = build_device(iosxr_text, platform="iosxr")
    rules = {f.rule_id for f in device.findings}
    assert "ACL-PERMIT-ANY" in rules
    assert "ACL-UNUSED" in rules
    assert "RPL-UNCONDITIONAL-PASS" in rules
    assert "RPL-UNDEFINED-PREFIXSET" in rules
    assert "PREFIXSET-UNUSED" in rules
    assert "BGP-NO-ROUTE-POLICY" not in {
        f.rule_id
        for f in device.findings
        if f.evidence == "10.0.0.2"
    }


def test_nxos_acl_routemap(nxos_text):
    device = build_device(nxos_text, platform="nxos")
    acls = {a.name: a for a in device.acls}
    assert acls["ACL-OPEN"].has_permit_any_any is True
    assert acls["ACL-MGMT"].applied_on
    assert not acls["ACL-OPEN"].applied_on

    maps = {m.name: m for m in device.route_maps}
    assert maps["RM-IBGP-IN"].used_by
    assert not maps["RM-UNUSED"].used_by
    assert any(
        e.action == "permit" and not e.match_lines
        for e in maps["RM-IBGP-OUT"].entries
    )

    rules = {f.rule_id for f in device.findings}
    assert "ACL-PERMIT-ANY" in rules
    assert "ACL-UNUSED" in rules
    assert "ROUTEMAP-UNUSED" in rules
    assert "ROUTEMAP-PERMIT-NO-MATCH" in rules


def test_ask_acl_rpl(iosxr_text):
    from nca.ask import ask

    device = build_device(iosxr_text, platform="iosxr")
    assert "BLOCK-RFC1918" in ask(device, "show acls")
    detail = ask(device, "show acl BLOCK-RFC1918")
    assert "permit ipv4 any any" in detail
    assert "PASS-ALL" in ask(device, "show rpl")
    body = ask(device, "show route-policy IBGP-IN")
    assert "destination in PS-CUST-A" in body
    assert ask(device, "count route-policies") == str(len(device.route_policies))
    assert "PS-CUST-A" in ask(device, "show prefix-sets")
