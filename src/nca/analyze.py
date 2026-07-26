"""Deterministic rule-based analysis over the normalized model."""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict

from nca.models import DeviceConfig, Finding, Platform, Severity


def analyze(device: DeviceConfig) -> list[Finding]:
    """Run all rules and attach findings to the device."""
    findings: list[Finding] = []
    findings.extend(_hygiene(device))
    findings.extend(_interface_rules(device))
    findings.extend(_bgp_rules(device))
    findings.extend(_ospf_rules(device))
    findings.extend(_lag_rules(device))
    findings.extend(_address_overlap(device))
    findings.extend(_acl_rules(device))
    findings.extend(_rpl_rules(device))
    findings.extend(_platform_notes(device))
    device.findings = findings
    return findings


def _hygiene(device: DeviceConfig) -> list[Finding]:
    findings: list[Finding] = []
    if not device.has_ntp:
        findings.append(
            Finding(
                rule_id="HYGIENE-NTP",
                severity=Severity.MEDIUM,
                title="NTP not configured",
                detail="No ntp statements found; clocks may drift.",
            )
        )
    if not device.has_aaa:
        findings.append(
            Finding(
                rule_id="HYGIENE-AAA",
                severity=Severity.HIGH,
                title="AAA not configured",
                detail="No aaa statements found; authentication may be local-only.",
            )
        )
    if device.snmp_communities > 0:
        findings.append(
            Finding(
                rule_id="SEC-SNMP-COMMUNITY",
                severity=Severity.HIGH,
                title="SNMP community string present",
                detail=(
                    f"Found {device.snmp_communities} snmp-server community "
                    "statement(s). Prefer SNMPv3 user auth."
                ),
            )
        )
    return findings


def _interface_rules(device: DeviceConfig) -> list[Finding]:
    findings: list[Finding] = []
    desc_map: dict[str, list[str]] = defaultdict(list)

    for iface in device.interfaces:
        if iface.description:
            desc_map[iface.description.strip()].append(iface.name)

        if iface.shutdown and iface.ipv4:
            findings.append(
                Finding(
                    rule_id="IF-SHUT-WITH-IP",
                    severity=Severity.LOW,
                    title="Shutdown interface has IP address",
                    detail=f"{iface.name} is shutdown but has address(es): "
                    f"{', '.join(iface.ipv4)}",
                    evidence=iface.name,
                    line=iface.line,
                )
            )

        if (
            not iface.shutdown
            and not iface.ipv4
            and not iface.ipv6
            and not iface.switchport_mode
            and not _is_l2_only_name(iface.name)
        ):
            # Skip pure L2 switchports already covered; flag routed-looking IF
            if device.platform == Platform.IOSXR or iface.vrf is not None:
                findings.append(
                    Finding(
                        rule_id="IF-NO-ADDRESS",
                        severity=Severity.LOW,
                        title="Interface up without IP address",
                        detail=f"{iface.name} is not shutdown and has no IPv4/IPv6.",
                        evidence=iface.name,
                        line=iface.line,
                    )
                )

        if not iface.description and not iface.shutdown:
            findings.append(
                Finding(
                    rule_id="IF-NO-DESCRIPTION",
                    severity=Severity.INFO,
                    title="Interface missing description",
                    detail=f"{iface.name} has no description.",
                    evidence=iface.name,
                    line=iface.line,
                )
            )

        if iface.name.lower().startswith(("mgmt", "management")) and not iface.vrf:
            findings.append(
                Finding(
                    rule_id="IF-MGMT-DEFAULT-VRF",
                    severity=Severity.MEDIUM,
                    title="Management interface in default VRF",
                    detail=f"{iface.name} looks like management but has no VRF.",
                    evidence=iface.name,
                    line=iface.line,
                )
            )

    for desc, names in desc_map.items():
        if len(names) > 1:
            findings.append(
                Finding(
                    rule_id="IF-DUP-DESCRIPTION",
                    severity=Severity.INFO,
                    title="Duplicate interface descriptions",
                    detail=f"Description '{desc}' used on: {', '.join(names)}",
                )
            )
    return findings


def _is_l2_only_name(name: str) -> bool:
    return bool(re.match(r"(?i)^(ethernet|eth|gi|te|fo|hu)", name))


def _bgp_rules(device: DeviceConfig) -> list[Finding]:
    findings: list[Finding] = []
    local_as = device.bgp_as or (device.bgp.asn if device.bgp else None)
    iface_names = {i.name.lower() for i in device.interfaces}

    if device.bgp:
        if not device.bgp.router_id:
            findings.append(
                Finding(
                    rule_id="BGP-NO-ROUTER-ID",
                    severity=Severity.MEDIUM,
                    title="BGP router-id not configured",
                    detail=f"router bgp {device.bgp.asn} has no router-id.",
                    line=device.bgp.line,
                )
            )
        if not device.bgp.address_families:
            findings.append(
                Finding(
                    rule_id="BGP-NO-ADDRESS-FAMILY",
                    severity=Severity.HIGH,
                    title="BGP has no address-family",
                    detail=f"router bgp {device.bgp.asn} defines no address-family.",
                    line=device.bgp.line,
                )
            )
        else:
            findings.append(
                Finding(
                    rule_id="BGP-AF-INVENTORY",
                    severity=Severity.INFO,
                    title="BGP address-families",
                    detail="Enabled: " + ", ".join(device.bgp.address_families),
                    line=device.bgp.line,
                )
            )

    seen_peers: dict[tuple[str | None, str], list[int | None]] = defaultdict(list)
    for nbr in device.bgp_neighbors:
        seen_peers[(nbr.vrf, nbr.peer)].append(nbr.line)
        where = f" (VRF {nbr.vrf})" if nbr.vrf else ""
        ibgp = nbr.is_ibgp(local_as)

        if not nbr.remote_as and not nbr.shutdown:
            findings.append(
                Finding(
                    rule_id="BGP-NO-REMOTE-AS",
                    severity=Severity.HIGH,
                    title="BGP neighbor missing remote-as",
                    detail=f"Neighbor {nbr.peer}{where} has no remote-as.",
                    evidence=nbr.peer,
                    line=nbr.line,
                )
            )
        if nbr.shutdown:
            findings.append(
                Finding(
                    rule_id="BGP-NEIGHBOR-SHUT",
                    severity=Severity.MEDIUM,
                    title="BGP neighbor is shutdown",
                    detail=f"Neighbor {nbr.peer}{where} is shutdown.",
                    evidence=nbr.peer,
                    line=nbr.line,
                )
            )
        if not nbr.update_source and not nbr.shutdown:
            findings.append(
                Finding(
                    rule_id="BGP-NO-UPDATE-SOURCE",
                    severity=Severity.LOW,
                    title="BGP neighbor missing update-source",
                    detail=f"Neighbor {nbr.peer}{where} has no update-source.",
                    evidence=nbr.peer,
                    line=nbr.line,
                )
            )
        elif (
            nbr.update_source
            and nbr.update_source.lower() not in iface_names
            and not nbr.shutdown
        ):
            findings.append(
                Finding(
                    rule_id="BGP-UPDATE-SOURCE-MISSING",
                    severity=Severity.HIGH,
                    title="BGP update-source interface missing",
                    detail=(
                        f"Neighbor {nbr.peer}{where} update-source "
                        f"{nbr.update_source} is not defined."
                    ),
                    evidence=nbr.peer,
                    line=nbr.line,
                )
            )

        if ibgp is False and not nbr.shutdown:
            if nbr.update_source and re.search(
                r"(?i)loopback", nbr.update_source or ""
            ) and not nbr.ebgp_multihop:
                findings.append(
                    Finding(
                        rule_id="BGP-EBGP-NO-MULTIHOP",
                        severity=Severity.MEDIUM,
                        title="eBGP over loopback without ebgp-multihop",
                        detail=(
                            f"Neighbor {nbr.peer}{where} is eBGP with "
                            f"update-source {nbr.update_source} but no ebgp-multihop."
                        ),
                        evidence=nbr.peer,
                        line=nbr.line,
                    )
                )
            if not nbr.maximum_prefix:
                findings.append(
                    Finding(
                        rule_id="BGP-EBGP-NO-MAX-PREFIX",
                        severity=Severity.INFO,
                        title="eBGP neighbor missing maximum-prefix",
                        detail=f"Neighbor {nbr.peer}{where} has no maximum-prefix.",
                        evidence=nbr.peer,
                        line=nbr.line,
                    )
                )

        if ibgp is True and not nbr.shutdown and not nbr.next_hop_self:
            findings.append(
                Finding(
                    rule_id="BGP-IBGP-NO-NEXTHOP-SELF",
                    severity=Severity.INFO,
                    title="iBGP neighbor missing next-hop-self",
                    detail=f"Neighbor {nbr.peer}{where} has no next-hop-self.",
                    evidence=nbr.peer,
                    line=nbr.line,
                )
            )

        if nbr.route_reflector_client and device.bgp and not device.bgp.cluster_id:
            findings.append(
                Finding(
                    rule_id="BGP-RR-NO-CLUSTER-ID",
                    severity=Severity.MEDIUM,
                    title="Route-reflector client without cluster-id",
                    detail=(
                        f"Neighbor {nbr.peer}{where} is route-reflector-client "
                        "but bgp cluster-id is not set."
                    ),
                    evidence=nbr.peer,
                    line=nbr.line,
                )
            )

        if device.platform == Platform.IOSXR and not nbr.shutdown:
            if not nbr.route_policy_in and not nbr.route_policy_out:
                findings.append(
                    Finding(
                        rule_id="BGP-NO-ROUTE-POLICY",
                        severity=Severity.MEDIUM,
                        title="BGP neighbor has no route-policy",
                        detail=(
                            f"Neighbor {nbr.peer}{where} has neither "
                            "route-policy in nor out."
                        ),
                        evidence=nbr.peer,
                        line=nbr.line,
                    )
                )
        if device.platform == Platform.NXOS and not nbr.shutdown:
            if not nbr.route_map_in and not nbr.route_map_out:
                findings.append(
                    Finding(
                        rule_id="BGP-NO-ROUTE-MAP",
                        severity=Severity.LOW,
                        title="BGP neighbor has no route-map",
                        detail=(
                            f"Neighbor {nbr.peer}{where} has neither "
                            "route-map in nor out."
                        ),
                        evidence=nbr.peer,
                        line=nbr.line,
                    )
                )

    for (vrf, peer), lines in seen_peers.items():
        if len(lines) > 1:
            where = f" in VRF {vrf}" if vrf else ""
            findings.append(
                Finding(
                    rule_id="BGP-DUPLICATE-PEER",
                    severity=Severity.HIGH,
                    title="Duplicate BGP neighbor",
                    detail=f"Neighbor {peer}{where} appears {len(lines)} times.",
                    evidence=peer,
                )
            )

    for group in device.bgp_peer_groups:
        if not group.members:
            findings.append(
                Finding(
                    rule_id="BGP-PEERGROUP-UNUSED",
                    severity=Severity.LOW,
                    title="BGP peer/neighbor-group unused",
                    detail=f"Group {group.name} has no member neighbors.",
                    evidence=group.name,
                    line=group.line,
                )
            )

    return findings


def _ospf_rules(device: DeviceConfig) -> list[Finding]:
    findings: list[Finding] = []
    iface_names = {i.name.lower() for i in device.interfaces}
    iface_by_name = {i.name.lower(): i for i in device.interfaces}

    if device.ospf_processes:
        findings.append(
            Finding(
                rule_id="OSPF-INVENTORY",
                severity=Severity.INFO,
                title="OSPF processes present",
                detail="Processes: "
                + ", ".join(p.process_id for p in device.ospf_processes),
            )
        )

    for proc in device.ospf_processes:
        label = f"OSPF {proc.process_id}"
        if proc.vrf:
            label += f" VRF {proc.vrf}"

        if not proc.router_id:
            findings.append(
                Finding(
                    rule_id="OSPF-NO-ROUTER-ID",
                    severity=Severity.MEDIUM,
                    title="OSPF router-id not configured",
                    detail=f"{label} has no router-id.",
                    evidence=proc.process_id,
                    line=proc.line,
                )
            )

        if not proc.areas and not proc.networks and not proc.interfaces:
            findings.append(
                Finding(
                    rule_id="OSPF-EMPTY",
                    severity=Severity.HIGH,
                    title="OSPF process has no areas or interfaces",
                    detail=f"{label} defines no areas, networks, or interfaces.",
                    evidence=proc.process_id,
                    line=proc.line,
                )
            )

        area_ids = {a.area_id for a in proc.areas}
        if area_ids and "0" not in area_ids:
            findings.append(
                Finding(
                    rule_id="OSPF-NO-AREA0",
                    severity=Severity.HIGH,
                    title="OSPF has no backbone area 0",
                    detail=(
                        f"{label} areas={sorted(area_ids)} but area 0 is absent."
                    ),
                    evidence=proc.process_id,
                    line=proc.line,
                )
            )

        if len(area_ids) > 1 and "0" in area_ids:
            # multi-area without explicit mention is fine; info only
            findings.append(
                Finding(
                    rule_id="OSPF-MULTI-AREA",
                    severity=Severity.INFO,
                    title="OSPF multi-area process",
                    detail=f"{label} areas: {', '.join(sorted(area_ids))}",
                    evidence=proc.process_id,
                    line=proc.line,
                )
            )

        for area in proc.areas:
            if not area.interfaces and not any(
                f"area {area.area_id}" in n for n in proc.networks
            ):
                findings.append(
                    Finding(
                        rule_id="OSPF-AREA-NO-INTERFACES",
                        severity=Severity.MEDIUM,
                        title="OSPF area has no interfaces",
                        detail=f"{label} area {area.area_id} has no interfaces.",
                        evidence=proc.process_id,
                        line=area.line or proc.line,
                    )
                )
            if area.authentication is None and area.interfaces:
                # check if all interfaces have auth
                ifaces = [
                    i
                    for i in proc.interfaces
                    if i.area == area.area_id or i.name in area.interfaces
                ]
                if ifaces and not any(i.auth_type for i in ifaces):
                    findings.append(
                        Finding(
                            rule_id="OSPF-NO-AUTH",
                            severity=Severity.MEDIUM,
                            title="OSPF area/interfaces lack authentication",
                            detail=(
                                f"{label} area {area.area_id} has no area or "
                                "interface authentication."
                            ),
                            evidence=proc.process_id,
                            line=area.line or proc.line,
                        )
                    )

        for ospf_if in proc.interfaces:
            if ospf_if.name.lower() not in iface_names:
                findings.append(
                    Finding(
                        rule_id="OSPF-IF-MISSING",
                        severity=Severity.HIGH,
                        title="OSPF references missing interface",
                        detail=(
                            f"{label} references {ospf_if.name}, "
                            "which is not defined."
                        ),
                        evidence=ospf_if.name,
                        line=ospf_if.line or proc.line,
                    )
                )
                continue

            real = iface_by_name[ospf_if.name.lower()]
            if real.shutdown and not ospf_if.passive:
                findings.append(
                    Finding(
                        rule_id="OSPF-IF-SHUT",
                        severity=Severity.MEDIUM,
                        title="OSPF enabled on shutdown interface",
                        detail=(
                            f"{label} interface {ospf_if.name} is shutdown."
                        ),
                        evidence=ospf_if.name,
                        line=ospf_if.line or real.line,
                    )
                )
            if (
                not real.ipv4
                and not real.ipv6
                and not real.is_lag
                and not ospf_if.passive
            ):
                findings.append(
                    Finding(
                        rule_id="OSPF-IF-NO-ADDRESS",
                        severity=Severity.MEDIUM,
                        title="OSPF interface has no IP address",
                        detail=(
                            f"{label} interface {ospf_if.name} has no IPv4/IPv6."
                        ),
                        evidence=ospf_if.name,
                        line=ospf_if.line or real.line,
                    )
                )
            if ospf_if.area is None:
                findings.append(
                    Finding(
                        rule_id="OSPF-IF-NO-AREA",
                        severity=Severity.HIGH,
                        title="OSPF interface missing area",
                        detail=(
                            f"{label} interface {ospf_if.name} has no area."
                        ),
                        evidence=ospf_if.name,
                        line=ospf_if.line,
                    )
                )

            # Hello/dead mismatch risk when only one set
            if ospf_if.hello_interval and not ospf_if.dead_interval:
                findings.append(
                    Finding(
                        rule_id="OSPF-HELLO-NO-DEAD",
                        severity=Severity.LOW,
                        title="OSPF hello-interval without dead-interval",
                        detail=(
                            f"{label} {ospf_if.name} sets hello-interval "
                            f"{ospf_if.hello_interval} but not dead-interval."
                        ),
                        evidence=ospf_if.name,
                        line=ospf_if.line,
                    )
                )

        if proc.redistribute and not proc.default_information:
            # redistributing without route-policy note is XR-specific; keep light
            findings.append(
                Finding(
                    rule_id="OSPF-REDISTRIBUTE",
                    severity=Severity.INFO,
                    title="OSPF redistribution configured",
                    detail=(
                        f"{label} redistributes: " + ", ".join(proc.redistribute)
                    ),
                    evidence=proc.process_id,
                    line=proc.line,
                )
            )

        if not proc.reference_bandwidth and not proc.auto_cost_reference:
            findings.append(
                Finding(
                    rule_id="OSPF-NO-REF-BW",
                    severity=Severity.INFO,
                    title="OSPF reference-bandwidth not set",
                    detail=(
                        f"{label} uses default reference bandwidth "
                        "(may undervalue high-speed links)."
                    ),
                    evidence=proc.process_id,
                    line=proc.line,
                )
            )

    return findings


def _lag_rules(device: DeviceConfig) -> list[Finding]:
    findings: list[Finding] = []
    iface_by_name = {i.name.lower(): i for i in device.interfaces}

    if device.lags:
        names = ", ".join(lag.name for lag in device.lags)
        findings.append(
            Finding(
                rule_id="LAG-INVENTORY",
                severity=Severity.INFO,
                title="LAG / bundle interfaces present",
                detail=f"Found {len(device.lags)}: {names}",
            )
        )

    for lag in device.lags:
        defined = lag.name.lower() in iface_by_name
        if not defined:
            findings.append(
                Finding(
                    rule_id="LAG-UNDEFINED",
                    severity=Severity.HIGH,
                    title="LAG members reference undefined aggregate",
                    detail=(
                        f"Members reference {lag.name}, but no interface "
                        f"{lag.name} is defined. Members: "
                        f"{', '.join(lag.members) or 'none'}"
                    ),
                    evidence=lag.name,
                )
            )
            continue

        if not lag.members:
            findings.append(
                Finding(
                    rule_id="LAG-NO-MEMBERS",
                    severity=Severity.HIGH,
                    title="LAG has no member interfaces",
                    detail=f"{lag.name} is defined but has no members.",
                    evidence=lag.name,
                    line=lag.line,
                )
            )
        elif len(lag.members) == 1:
            findings.append(
                Finding(
                    rule_id="LAG-SINGLE-MEMBER",
                    severity=Severity.MEDIUM,
                    title="LAG has only one member",
                    detail=(
                        f"{lag.name} has a single member "
                        f"({lag.members[0]}); no redundancy."
                    ),
                    evidence=lag.name,
                    line=lag.line,
                )
            )

        if lag.lacp_mode == "on":
            findings.append(
                Finding(
                    rule_id="LAG-MODE-ON",
                    severity=Severity.MEDIUM,
                    title="LAG using static mode on",
                    detail=(
                        f"{lag.name} members use mode on "
                        "(no LACP negotiation)."
                    ),
                    evidence=lag.name,
                    line=lag.line,
                )
            )
        elif lag.lacp_mode == "mixed":
            findings.append(
                Finding(
                    rule_id="LAG-MODE-MIXED",
                    severity=Severity.HIGH,
                    title="LAG members have mixed LACP modes",
                    detail=f"{lag.name} member modes: {lag.member_modes}",
                    evidence=lag.name,
                    line=lag.line,
                )
            )

        if (
            lag.min_links
            and lag.members
            and lag.min_links.isdigit()
            and int(lag.min_links) > len(lag.members)
        ):
            findings.append(
                Finding(
                    rule_id="LAG-MIN-LINKS-HIGH",
                    severity=Severity.HIGH,
                    title="LAG min-links exceeds member count",
                    detail=(
                        f"{lag.name} min-links={lag.min_links} but only "
                        f"{len(lag.members)} member(s)."
                    ),
                    evidence=lag.name,
                    line=lag.line,
                )
            )

        if not lag.shutdown:
            for member_name in lag.members:
                member = iface_by_name.get(member_name.lower())
                if member and member.shutdown:
                    findings.append(
                        Finding(
                            rule_id="LAG-MEMBER-SHUT",
                            severity=Severity.MEDIUM,
                            title="LAG member is shutdown",
                            detail=(
                                f"{member_name} is shutdown but belongs to "
                                f"active {lag.name}."
                            ),
                            evidence=member_name,
                            line=member.line,
                        )
                    )
                if member and (member.ipv4 or member.ipv6):
                    findings.append(
                        Finding(
                            rule_id="LAG-MEMBER-HAS-IP",
                            severity=Severity.MEDIUM,
                            title="LAG member has IP address",
                            detail=(
                                f"{member_name} is a member of {lag.name} "
                                "but also has an IP address configured."
                            ),
                            evidence=member_name,
                            line=member.line,
                        )
                    )
                if (
                    member
                    and lag.vrf
                    and member.vrf
                    and member.vrf.lower() != lag.vrf.lower()
                ):
                    findings.append(
                        Finding(
                            rule_id="LAG-VRF-MISMATCH",
                            severity=Severity.HIGH,
                            title="LAG member VRF mismatch",
                            detail=(
                                f"{member_name} VRF {member.vrf} != "
                                f"{lag.name} VRF {lag.vrf}."
                            ),
                            evidence=member_name,
                            line=member.line,
                        )
                    )

    # Orphan channel-group / bundle id pointing nowhere already covered by
    # LAG-UNDEFINED when aggregate missing. Also catch members whose bundle
    # string didn't normalize into lags (should be rare).
    lag_names = {lag.name.lower() for lag in device.lags}
    for iface in device.interfaces:
        if iface.is_lag or not iface.bundle:
            continue
        if iface.bundle.lower() not in lag_names:
            findings.append(
                Finding(
                    rule_id="LAG-ORPHAN-MEMBER",
                    severity=Severity.HIGH,
                    title="Orphan LAG member",
                    detail=(
                        f"{iface.name} references {iface.bundle}, "
                        "which was not resolved to a LAG."
                    ),
                    evidence=iface.name,
                    line=iface.line,
                )
            )
    return findings


def _acl_rules(device: DeviceConfig) -> list[Finding]:
    findings: list[Finding] = []
    for acl in device.acls:
        if not acl.entries:
            findings.append(
                Finding(
                    rule_id="ACL-EMPTY",
                    severity=Severity.MEDIUM,
                    title="ACL has no entries",
                    detail=f"{acl.acl_type} {acl.name} is empty.",
                    evidence=acl.name,
                    line=acl.line,
                )
            )
            continue

        if acl.has_permit_any_any:
            findings.append(
                Finding(
                    rule_id="ACL-PERMIT-ANY",
                    severity=Severity.HIGH,
                    title="ACL permits any to any",
                    detail=(
                        f"{acl.name} contains a permit any any entry, "
                        "which allows all traffic matching earlier denies only."
                    ),
                    evidence=acl.name,
                    line=acl.line,
                )
            )

        # Broad permit as first meaningful entry
        first = acl.entries[0]
        if first.action == "permit" and first.is_any_any:
            findings.append(
                Finding(
                    rule_id="ACL-PERMIT-ANY-FIRST",
                    severity=Severity.CRITICAL,
                    title="ACL opens with permit any any",
                    detail=f"{acl.name} first entry is permit any any.",
                    evidence=acl.name,
                    line=first.line or acl.line,
                )
            )

        if not acl.applied_on:
            findings.append(
                Finding(
                    rule_id="ACL-UNUSED",
                    severity=Severity.MEDIUM,
                    title="ACL defined but not applied",
                    detail=(
                        f"{acl.name} is defined but not referenced by "
                        "access-group / access-class."
                    ),
                    evidence=acl.name,
                    line=acl.line,
                )
            )

        actions = {e.action for e in acl.entries}
        if actions == {"deny"}:
            findings.append(
                Finding(
                    rule_id="ACL-DENY-ONLY",
                    severity=Severity.INFO,
                    title="ACL contains only deny entries",
                    detail=(
                        f"{acl.name} has only deny entries; "
                        "implicit deny already drops unmatched traffic."
                    ),
                    evidence=acl.name,
                    line=acl.line,
                )
            )
    return findings


def _rpl_rules(device: DeviceConfig) -> list[Finding]:
    findings: list[Finding] = []
    defined_rpl = {p.name for p in device.route_policies}
    defined_ps = {p.name for p in device.prefix_sets}
    defined_rm = {m.name for m in device.route_maps}

    for ps in device.prefix_sets:
        if not ps.members:
            findings.append(
                Finding(
                    rule_id="PREFIXSET-EMPTY",
                    severity=Severity.MEDIUM,
                    title="Prefix-set is empty",
                    detail=f"prefix-set {ps.name} has no members.",
                    evidence=ps.name,
                    line=ps.line,
                )
            )
        if not ps.referenced_by:
            findings.append(
                Finding(
                    rule_id="PREFIXSET-UNUSED",
                    severity=Severity.LOW,
                    title="Prefix-set not referenced",
                    detail=f"prefix-set {ps.name} is not used by any route-policy.",
                    evidence=ps.name,
                    line=ps.line,
                )
            )

    for rpl in device.route_policies:
        if not rpl.body_lines:
            findings.append(
                Finding(
                    rule_id="RPL-EMPTY",
                    severity=Severity.HIGH,
                    title="Route-policy is empty",
                    detail=f"route-policy {rpl.name} has no body statements.",
                    evidence=rpl.name,
                    line=rpl.line,
                )
            )
        if rpl.has_unconditional_pass:
            findings.append(
                Finding(
                    rule_id="RPL-UNCONDITIONAL-PASS",
                    severity=Severity.HIGH,
                    title="Route-policy unconditionally passes",
                    detail=(
                        f"route-policy {rpl.name} has an unconditional pass "
                        "(accepts all routes at that decision point)."
                    ),
                    evidence=rpl.name,
                    line=rpl.line,
                )
            )
        if rpl.has_unconditional_drop and not rpl.has_unconditional_pass:
            findings.append(
                Finding(
                    rule_id="RPL-UNCONDITIONAL-DROP",
                    severity=Severity.MEDIUM,
                    title="Route-policy unconditionally drops",
                    detail=f"route-policy {rpl.name} has an unconditional drop.",
                    evidence=rpl.name,
                    line=rpl.line,
                )
            )
        if not rpl.used_by:
            findings.append(
                Finding(
                    rule_id="RPL-UNUSED",
                    severity=Severity.MEDIUM,
                    title="Route-policy not applied",
                    detail=(
                        f"route-policy {rpl.name} is not attached to a BGP "
                        "neighbor or applied from another policy."
                    ),
                    evidence=rpl.name,
                    line=rpl.line,
                )
            )
        for ps_name in rpl.prefix_sets:
            if ps_name not in defined_ps:
                findings.append(
                    Finding(
                        rule_id="RPL-UNDEFINED-PREFIXSET",
                        severity=Severity.HIGH,
                        title="Route-policy references missing prefix-set",
                        detail=(
                            f"route-policy {rpl.name} references "
                            f"prefix-set {ps_name}, which is not defined."
                        ),
                        evidence=rpl.name,
                        line=rpl.line,
                    )
                )
        for child in rpl.applies:
            if child not in defined_rpl:
                findings.append(
                    Finding(
                        rule_id="RPL-UNDEFINED-APPLY",
                        severity=Severity.HIGH,
                        title="Route-policy applies missing policy",
                        detail=(
                            f"route-policy {rpl.name} applies {child}, "
                            "which is not defined."
                        ),
                        evidence=rpl.name,
                        line=rpl.line,
                    )
                )

    for nbr in device.bgp_neighbors:
        for attr, label in (
            (nbr.route_policy_in, "in"),
            (nbr.route_policy_out, "out"),
        ):
            if attr and attr not in defined_rpl:
                findings.append(
                    Finding(
                        rule_id="BGP-UNDEFINED-ROUTE-POLICY",
                        severity=Severity.HIGH,
                        title="BGP references missing route-policy",
                        detail=(
                            f"Neighbor {nbr.peer} route-policy {label} "
                            f"references {attr}, which is not defined."
                        ),
                        evidence=nbr.peer,
                        line=nbr.line,
                    )
                )
        for attr, label in (
            (nbr.route_map_in, "in"),
            (nbr.route_map_out, "out"),
        ):
            if attr and attr not in defined_rm:
                findings.append(
                    Finding(
                        rule_id="BGP-UNDEFINED-ROUTE-MAP",
                        severity=Severity.HIGH,
                        title="BGP references missing route-map",
                        detail=(
                            f"Neighbor {nbr.peer} route-map {label} "
                            f"references {attr}, which is not defined."
                        ),
                        evidence=nbr.peer,
                        line=nbr.line,
                    )
                )

    for rm in device.route_maps:
        if not rm.entries:
            findings.append(
                Finding(
                    rule_id="ROUTEMAP-EMPTY",
                    severity=Severity.MEDIUM,
                    title="Route-map has no sequences",
                    detail=f"route-map {rm.name} has no permit/deny sequences.",
                    evidence=rm.name,
                    line=rm.line,
                )
            )
            continue
        if not rm.used_by:
            findings.append(
                Finding(
                    rule_id="ROUTEMAP-UNUSED",
                    severity=Severity.LOW,
                    title="Route-map not applied",
                    detail=f"route-map {rm.name} is not attached to a BGP neighbor.",
                    evidence=rm.name,
                    line=rm.line,
                )
            )
        for entry in rm.entries:
            if entry.action == "permit" and not entry.match_lines:
                findings.append(
                    Finding(
                        rule_id="ROUTEMAP-PERMIT-NO-MATCH",
                        severity=Severity.HIGH,
                        title="Route-map permit with no match",
                        detail=(
                            f"route-map {rm.name} seq {entry.sequence} "
                            "permits with no match (matches all)."
                        ),
                        evidence=rm.name,
                        line=entry.line or rm.line,
                    )
                )
    return findings


def _address_overlap(device: DeviceConfig) -> list[Finding]:
    findings: list[Finding] = []
    nets: list[tuple[str, ipaddress.IPv4Network]] = []
    for iface in device.interfaces:
        for addr in iface.ipv4:
            network = _to_network(addr)
            if network is None:
                continue
            for other_name, other_net in nets:
                if iface.name == other_name:
                    continue
                if network.overlaps(other_net):
                    findings.append(
                        Finding(
                            rule_id="IF-IP-OVERLAP",
                            severity=Severity.HIGH,
                            title="Overlapping IPv4 networks",
                            detail=(
                                f"{iface.name} ({network}) overlaps "
                                f"{other_name} ({other_net})"
                            ),
                            evidence=iface.name,
                            line=iface.line,
                        )
                    )
            nets.append((iface.name, network))
    return findings


def _to_network(addr: str) -> ipaddress.IPv4Network | None:
    parts = addr.split()
    try:
        if len(parts) == 1:
            if "/" in parts[0]:
                return ipaddress.IPv4Network(parts[0], strict=False)
            return None
        if len(parts) >= 2:
            ip = parts[0]
            mask = parts[1]
            if "." in mask:
                return ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
            return ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
    except ValueError:
        return None
    return None


def _platform_notes(device: DeviceConfig) -> list[Finding]:
    findings: list[Finding] = []
    if device.platform == Platform.NXOS and device.features:
        findings.append(
            Finding(
                rule_id="NX-FEATURES",
                severity=Severity.INFO,
                title="NX-OS features enabled",
                detail="Enabled features: " + ", ".join(device.features),
            )
        )
    return findings

