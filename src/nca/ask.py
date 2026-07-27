"""Deterministic structured question router over DeviceConfig."""

from __future__ import annotations

import re

from nca.analyze import analyze
from nca.models import DeviceConfig, Severity

HELP_TEXT = """Supported queries:
  (answers come from the config file only -- no live/runtime device state,
  and BGP neighbors must be explicit "neighbor <address>" statements;
  dynamic/listen-range peering is not parsed)
  list interfaces [in VRF <name>]
  show vrf / show vrfs
  show bgp / show bgp summary
  show bgp neighbors [in VRF <name>]
  show bgp neighbor <peer>
  show bgp peer-groups
  show ospf / show ospf processes
  show ospf <process> / show ospf process <process>
  show ospf interfaces [process <process>]
  show ospf areas [process <process>]
  show bundles / show lags / show port-channels / show bundle-ethers
  show bundle <name> / show port-channel <name>
  show acls / show acl <name>
  show prefix-sets / show prefix-set <name>
  show route-policies / show route-policy <name> / show rpl [<name>]
  show route-maps / show route-map <name>
  show findings [severity critical|high|medium|low|info]
  what is the hostname
  is interface <name> shutdown
  count interfaces|neighbors|vrfs|acls|prefix-sets|route-policies|route-maps|lags|peer-groups|ospf
  search <substring>
"""


def ask(device: DeviceConfig, question: str) -> str:
    """Answer a structured question against the device model."""
    q = " ".join(question.strip().split())
    if not q:
        return HELP_TEXT

    lower = q.lower()

    if lower in {"help", "?", "commands"}:
        return HELP_TEXT

    if lower in {"what is the hostname", "hostname", "show hostname"}:
        return device.hostname or "(hostname not found)"

    m = re.match(r"(?i)^list interfaces(?:\s+in\s+vrf\s+(\S+))?$", q)
    if m:
        return _list_interfaces(device, m.group(1))

    if lower in {"show vrf", "show vrfs", "list vrfs", "list vrf"}:
        return _show_vrfs(device)

    if lower in {"show bgp", "show bgp summary"}:
        return _show_bgp_summary(device)
    m = re.match(r"(?i)^show bgp neighbors(?:\s+in\s+vrf\s+(\S+))?$", q)
    if m:
        return _show_bgp(device, m.group(1))
    m = re.match(r"(?i)^show bgp neighbor\s+(\S+)$", q)
    if m:
        return _show_bgp_neighbor(device, m.group(1))
    if lower in {
        "show bgp peer-groups",
        "show peer-groups",
        "show neighbor-groups",
    }:
        return _show_peer_groups(device)

    if lower in {"show ospf", "show ospf processes", "list ospf"}:
        return _show_ospf_processes(device)
    m = re.match(
        r"(?i)^show ospf(?:\s+process)?\s+(\S+)$", q
    )
    if m and m.group(1).lower() not in {
        "interfaces",
        "areas",
        "processes",
    }:
        return _show_ospf_detail(device, m.group(1))
    m = re.match(
        r"(?i)^show ospf interfaces(?:\s+process\s+(\S+))?$", q
    )
    if m:
        return _show_ospf_interfaces(device, m.group(1))
    m = re.match(r"(?i)^show ospf areas(?:\s+process\s+(\S+))?$", q)
    if m:
        return _show_ospf_areas(device, m.group(1))

    if lower in {
        "show bundles",
        "show lags",
        "show port-channels",
        "show bundle-ethers",
        "list bundles",
        "list lags",
    }:
        return _show_lags(device)
    m = re.match(
        r"(?i)^show (?:bundle|port-channel|lag)\s+(\S+)$", q
    )
    if m:
        return _show_lag_detail(device, m.group(1))

    if lower in {"show acls", "list acls", "list acl"}:
        return _show_acls(device)
    m = re.match(r"(?i)^show acl\s+(\S+)$", q)
    if m:
        return _show_acl_detail(device, m.group(1))

    if lower in {"show prefix-sets", "list prefix-sets", "show prefix sets"}:
        return _show_prefix_sets(device)
    m = re.match(r"(?i)^show prefix-set\s+(\S+)$", q)
    if m:
        return _show_prefix_set_detail(device, m.group(1))

    if lower in {
        "show route-policies",
        "show rpl",
        "list route-policies",
        "list rpl",
    }:
        return _show_route_policies(device)
    m = re.match(r"(?i)^show (?:route-policy|rpl)\s+(\S+)$", q)
    if m:
        return _show_route_policy_detail(device, m.group(1))

    if lower in {"show route-maps", "list route-maps"}:
        return _show_route_maps(device)
    m = re.match(r"(?i)^show route-map\s+(\S+)$", q)
    if m:
        return _show_route_map_detail(device, m.group(1))

    m = re.match(
        r"(?i)^show findings(?:\s+severity\s+(critical|high|medium|low|info))?$",
        q,
    )
    if m:
        return _show_findings(device, m.group(1))

    m = re.match(r"(?i)^is interface\s+(\S+)\s+shutdown\??$", q)
    if m:
        return _is_shutdown(device, m.group(1))

    m = re.match(
        r"(?i)^count\s+(interfaces|neighbors|vrfs|acls|prefix-sets|"
        r"route-policies|route-maps|rpl|lags|bundles|peer-groups|ospf)$",
        q,
    )
    if m:
        return _count(device, m.group(1).lower())

    m = re.match(r"(?i)^search\s+(.+)$", q)
    if m:
        return _search(device, m.group(1).strip())

    return f"Unrecognized question.\n\n{HELP_TEXT}"


def _list_interfaces(device: DeviceConfig, vrf: str | None) -> str:
    rows = device.interfaces
    if vrf:
        rows = [
            i
            for i in rows
            if i.vrf and i.vrf.lower() == vrf.lower()
        ]
    if not rows:
        scope = f" in VRF {vrf}" if vrf else ""
        return f"No interfaces found{scope}."
    lines = []
    for iface in rows:
        addrs = ", ".join(iface.ipv4 + iface.ipv6) or "-"
        state = "admin-down" if iface.shutdown else "up"
        vrf_s = iface.vrf or "default"
        desc = iface.description or ""
        lines.append(
            f"{iface.name:24} vrf={vrf_s:12} {state:10} {addrs:30} {desc}"
        )
    return "\n".join(lines)


def _show_vrfs(device: DeviceConfig) -> str:
    if not device.vrfs:
        return "No VRFs found."
    lines = []
    for vrf in device.vrfs:
        rts = []
        if vrf.import_rts:
            rts.append("import=" + ",".join(vrf.import_rts))
        if vrf.export_rts:
            rts.append("export=" + ",".join(vrf.export_rts))
        rt_s = " ".join(rts) if rts else "-"
        lines.append(
            f"{vrf.name:20} rd={vrf.rd or '-':16} {rt_s}"
        )
    return "\n".join(lines)


def _show_bgp_summary(device: DeviceConfig) -> str:
    if not device.bgp and not device.bgp_neighbors:
        return "No BGP configuration found."
    bgp = device.bgp
    lines = [
        f"BGP AS {device.bgp_as or (bgp.asn if bgp else 'unknown')}",
        f"Router-ID: {(bgp.router_id if bgp else None) or '-'}",
        f"Cluster-ID: {(bgp.cluster_id if bgp else None) or '-'}",
        f"Neighbors: {len(device.bgp_neighbors)}",
        f"Peer-groups: {len(device.bgp_peer_groups)}",
    ]
    if bgp:
        if bgp.address_families:
            lines.append("Address-families: " + ", ".join(bgp.address_families))
        if bgp.vrfs:
            lines.append("BGP VRFs: " + ", ".join(bgp.vrfs))
        if bgp.networks:
            lines.append("Networks: " + ", ".join(bgp.networks))
        if bgp.redistribute:
            lines.append("Redistribute: " + ", ".join(bgp.redistribute))
        flags = []
        if bgp.graceful_restart:
            flags.append("graceful-restart")
        if bgp.log_neighbor_changes:
            flags.append("log-neighbor-changes")
        if flags:
            lines.append("Flags: " + ", ".join(flags))
    return "\n".join(lines)


def _show_bgp(device: DeviceConfig, vrf: str | None) -> str:
    rows = device.bgp_neighbors
    if vrf:
        rows = [
            n
            for n in rows
            if n.vrf and n.vrf.lower() == vrf.lower()
        ]
    header = f"BGP AS {device.bgp_as or 'unknown'}"
    if not rows:
        scope = f" in VRF {vrf}" if vrf else ""
        return f"{header}\nNo BGP neighbors found{scope}."
    lines = [header]
    for nbr in rows:
        state = "shut" if nbr.shutdown else "active"
        vrf_s = nbr.vrf or "default"
        auth = "auth" if nbr.password else "no-auth"
        us = nbr.update_source or "-"
        pol_in = nbr.route_policy_in or nbr.route_map_in or "-"
        pol_out = nbr.route_policy_out or nbr.route_map_out or "-"
        extras = []
        if nbr.peer_group:
            extras.append(f"group={nbr.peer_group}")
        if nbr.next_hop_self:
            extras.append("nhs")
        if nbr.route_reflector_client:
            extras.append("rrc")
        if nbr.ebgp_multihop:
            extras.append(f"multihop={nbr.ebgp_multihop}")
        extra_s = (" " + " ".join(extras)) if extras else ""
        lines.append(
            f"{nbr.peer:18} remote-as={nbr.remote_as or '-':8} "
            f"vrf={vrf_s:12} {state:6} {auth:8} update-source={us} "
            f"in={pol_in} out={pol_out}{extra_s}"
        )
    return "\n".join(lines)


def _show_bgp_neighbor(device: DeviceConfig, peer: str) -> str:
    matches = [
        n for n in device.bgp_neighbors if n.peer.lower() == peer.lower()
    ]
    if not matches:
        return f"BGP neighbor {peer} not found."
    lines = []
    for nbr in matches:
        lines.extend(
            [
                f"Neighbor {nbr.peer}"
                + (f" VRF {nbr.vrf}" if nbr.vrf else ""),
                f"  remote-as: {nbr.remote_as or '-'}",
                f"  description: {nbr.description or '-'}",
                f"  update-source: {nbr.update_source or '-'}",
                f"  peer-group: {nbr.peer_group or '-'}",
                f"  password: {'yes' if nbr.password else 'no'}",
                f"  shutdown: {'yes' if nbr.shutdown else 'no'}",
                f"  next-hop-self: {'yes' if nbr.next_hop_self else 'no'}",
                f"  route-reflector-client: "
                f"{'yes' if nbr.route_reflector_client else 'no'}",
                f"  ebgp-multihop: {nbr.ebgp_multihop or '-'}",
                f"  timers: {nbr.timers or '-'}",
                f"  maximum-prefix: {nbr.maximum_prefix or '-'}",
                f"  soft-reconfiguration: "
                f"{'yes' if nbr.soft_reconfiguration else 'no'}",
                f"  address-families: "
                f"{', '.join(nbr.address_families) or '-'}",
                f"  route-policy in/out: "
                f"{nbr.route_policy_in or '-'} / {nbr.route_policy_out or '-'}",
                f"  route-map in/out: "
                f"{nbr.route_map_in or '-'} / {nbr.route_map_out or '-'}",
            ]
        )
    return "\n".join(lines)


def _show_peer_groups(device: DeviceConfig) -> str:
    if not device.bgp_peer_groups:
        return "No BGP peer/neighbor-groups found."
    lines = []
    for g in device.bgp_peer_groups:
        members = ", ".join(g.members) if g.members else "none"
        lines.append(
            f"{g.name:20} remote-as={g.remote_as or '-':8} "
            f"update-source={g.update_source or '-':12} members={members}"
        )
    return "\n".join(lines)


def _show_ospf_processes(device: DeviceConfig) -> str:
    if not device.ospf_processes:
        return "No OSPF processes found."
    lines = []
    for proc in device.ospf_processes:
        areas = ", ".join(proc.area_ids) if proc.area_ids else "-"
        lines.append(
            f"process={proc.process_id:8} rid={proc.router_id or '-':15} "
            f"vrf={proc.vrf or 'default':12} areas={areas} "
            f"interfaces={len(proc.interfaces)} networks={len(proc.networks)}"
        )
    return "\n".join(lines)


def _show_ospf_detail(device: DeviceConfig, process_id: str) -> str:
    proc = next(
        (
            p
            for p in device.ospf_processes
            if p.process_id.lower() == process_id.lower()
        ),
        None,
    )
    if proc is None:
        return f"OSPF process {process_id} not found."
    lines = [
        f"OSPF process {proc.process_id}",
        f"  router-id: {proc.router_id or '-'}",
        f"  vrf: {proc.vrf or 'default'}",
        f"  reference-bandwidth: "
        f"{proc.reference_bandwidth or proc.auto_cost_reference or '-'}",
        f"  default-information: {proc.default_information or '-'}",
        f"  redistribute: {', '.join(proc.redistribute) or '-'}",
        f"  passive-interfaces: {', '.join(proc.passive_interfaces) or '-'}",
        f"  networks: {', '.join(proc.networks) or '-'}",
        f"  bfd-all: {'yes' if proc.bfd_all else 'no'}",
        f"  graceful-restart/nsf: {'yes' if proc.graceful_restart else 'no'}",
        "  areas:",
    ]
    if not proc.areas:
        lines.append("    (none)")
    for area in proc.areas:
        lines.append(
            f"    {area.area_id} type={area.area_type or 'normal'} "
            f"auth={area.authentication or '-'} "
            f"ifs={', '.join(area.interfaces) or '-'}"
        )
    lines.append("  interfaces:")
    if not proc.interfaces:
        lines.append("    (none)")
    for iface in proc.interfaces:
        lines.append(
            f"    {iface.name} area={iface.area or '-'} "
            f"net={iface.network_type or '-'} cost={iface.cost or '-'} "
            f"auth={iface.auth_type or '-'} "
            f"{'passive ' if iface.passive else ''}"
            f"{'bfd' if iface.bfd else ''}"
        )
    return "\n".join(lines)


def _show_ospf_interfaces(
    device: DeviceConfig, process_id: str | None
) -> str:
    procs = device.ospf_processes
    if process_id:
        procs = [
            p
            for p in procs
            if p.process_id.lower() == process_id.lower()
        ]
    rows = []
    for proc in procs:
        for iface in proc.interfaces:
            rows.append((proc.process_id, iface))
    if not rows:
        scope = f" for process {process_id}" if process_id else ""
        return f"No OSPF interfaces found{scope}."
    lines = []
    for pid, iface in rows:
        lines.append(
            f"ospf={pid:8} {iface.name:24} area={iface.area or '-':8} "
            f"type={iface.network_type or '-':10} "
            f"cost={iface.cost or '-':6} auth={iface.auth_type or '-'}"
        )
    return "\n".join(lines)


def _show_ospf_areas(device: DeviceConfig, process_id: str | None) -> str:
    procs = device.ospf_processes
    if process_id:
        procs = [
            p
            for p in procs
            if p.process_id.lower() == process_id.lower()
        ]
    lines = []
    for proc in procs:
        for area in proc.areas:
            lines.append(
                f"ospf={proc.process_id:8} area={area.area_id:8} "
                f"type={area.area_type or 'normal':14} "
                f"auth={area.authentication or '-':16} "
                f"interfaces={', '.join(area.interfaces) or '-'}"
            )
    if not lines:
        scope = f" for process {process_id}" if process_id else ""
        return f"No OSPF areas found{scope}."
    return "\n".join(lines)


def _show_lags(device: DeviceConfig) -> str:
    if not device.lags:
        return "No Bundle-Ether / port-channel aggregates found."
    lines = []
    for lag in device.lags:
        state = "admin-down" if lag.shutdown else "up"
        members = ", ".join(lag.members) if lag.members else "none"
        mode = lag.lacp_mode or "-"
        lines.append(
            f"{lag.name:20} type={lag.lag_type:13} {state:10} "
            f"vrf={lag.vrf or 'default':12} mode={mode:7} "
            f"members={members}"
        )
    return "\n".join(lines)


def _show_lag_detail(device: DeviceConfig, name: str) -> str:
    for lag in device.lags:
        if lag.name.lower() == name.lower():
            lines = [
                f"{lag.name} ({lag.lag_type})",
                f"  description: {lag.description or '-'}",
                f"  vrf: {lag.vrf or 'default'}",
                f"  shutdown: {'yes' if lag.shutdown else 'no'}",
                f"  ipv4: {', '.join(lag.ipv4) or '-'}",
                f"  ipv6: {', '.join(lag.ipv6) or '-'}",
                f"  lacp mode: {lag.lacp_mode or '-'}",
                f"  min-links: {lag.min_links or '-'}",
                f"  mtu: {lag.mtu or '-'}",
                f"  switchport: {lag.switchport_mode or '-'}",
                "  members:",
            ]
            if not lag.members:
                lines.append("    (none)")
            for member in lag.members:
                mode = lag.member_modes.get(member) or "-"
                lines.append(f"    {member} mode={mode}")
            return "\n".join(lines)
    return f"LAG {name} not found."


def _show_acls(device: DeviceConfig) -> str:
    if not device.acls:
        return "No ACLs found."
    lines = []
    for acl in device.acls:
        applied = ", ".join(acl.applied_on) if acl.applied_on else "unused"
        flags = []
        if acl.has_permit_any_any:
            flags.append("permit-any")
        flag_s = f" [{', '.join(flags)}]" if flags else ""
        lines.append(
            f"{acl.name:24} type={acl.acl_type:12} "
            f"entries={len(acl.entries):3} applied={applied}{flag_s}"
        )
    return "\n".join(lines)


def _show_acl_detail(device: DeviceConfig, name: str) -> str:
    for acl in device.acls:
        if acl.name.lower() == name.lower():
            lines = [
                f"ACL {acl.name} ({acl.acl_type})",
                f"Applied: {', '.join(acl.applied_on) if acl.applied_on else 'unused'}",
                "Entries:",
            ]
            if not acl.entries:
                lines.append("  (none)")
            for entry in acl.entries:
                seq = entry.sequence or "-"
                lines.append(f"  {seq:>4} {entry.text}")
            return "\n".join(lines)
    return f"ACL {name} not found."


def _show_prefix_sets(device: DeviceConfig) -> str:
    if not device.prefix_sets:
        return "No prefix-sets found."
    lines = []
    for ps in device.prefix_sets:
        refs = ", ".join(ps.referenced_by) if ps.referenced_by else "unreferenced"
        lines.append(
            f"{ps.name:24} members={len(ps.members):3} refs={refs}"
        )
    return "\n".join(lines)


def _show_prefix_set_detail(device: DeviceConfig, name: str) -> str:
    for ps in device.prefix_sets:
        if ps.name.lower() == name.lower():
            lines = [f"prefix-set {ps.name}", "Members:"]
            if not ps.members:
                lines.append("  (none)")
            else:
                lines.extend(f"  {m}" for m in ps.members)
            if ps.referenced_by:
                lines.append("Referenced by: " + ", ".join(ps.referenced_by))
            return "\n".join(lines)
    return f"prefix-set {name} not found."


def _show_route_policies(device: DeviceConfig) -> str:
    if not device.route_policies:
        return "No route-policies found."
    lines = []
    for rpl in device.route_policies:
        flags = []
        if rpl.has_unconditional_pass:
            flags.append("pass-all")
        if rpl.has_unconditional_drop:
            flags.append("drop-all")
        flag_s = f" [{', '.join(flags)}]" if flags else ""
        used = ", ".join(rpl.used_by) if rpl.used_by else "unused"
        lines.append(
            f"{rpl.name:24} stmts={len(rpl.body_lines):3} "
            f"actions={','.join(rpl.actions) or '-'} used={used}{flag_s}"
        )
    return "\n".join(lines)


def _show_route_policy_detail(device: DeviceConfig, name: str) -> str:
    for rpl in device.route_policies:
        if rpl.name.lower() == name.lower():
            lines = [f"route-policy {rpl.name}"]
            if rpl.prefix_sets:
                lines.append("Prefix-sets: " + ", ".join(rpl.prefix_sets))
            if rpl.applies:
                lines.append("Applies: " + ", ".join(rpl.applies))
            if rpl.used_by:
                lines.append("Used by: " + ", ".join(rpl.used_by))
            lines.append("Body:")
            if not rpl.body_lines:
                lines.append("  (empty)")
            else:
                lines.extend(f"  {ln}" for ln in rpl.body_lines)
            return "\n".join(lines)
    return f"route-policy {name} not found."


def _show_route_maps(device: DeviceConfig) -> str:
    if not device.route_maps:
        return "No route-maps found."
    lines = []
    for rm in device.route_maps:
        used = ", ".join(rm.used_by) if rm.used_by else "unused"
        lines.append(
            f"{rm.name:24} sequences={len(rm.entries):3} used={used}"
        )
    return "\n".join(lines)


def _show_route_map_detail(device: DeviceConfig, name: str) -> str:
    for rm in device.route_maps:
        if rm.name.lower() == name.lower():
            lines = [f"route-map {rm.name}"]
            if rm.used_by:
                lines.append("Used by: " + ", ".join(rm.used_by))
            for entry in rm.entries:
                lines.append(f"  seq {entry.sequence} {entry.action}")
                for m in entry.match_lines:
                    lines.append(f"    {m}")
                for s in entry.set_lines:
                    lines.append(f"    {s}")
            return "\n".join(lines)
    return f"route-map {name} not found."


def _show_findings(device: DeviceConfig, severity: str | None) -> str:
    if not device.findings:
        analyze(device)
    findings = device.findings
    if severity:
        sev = Severity(severity.lower())
        findings = [f for f in findings if f.severity == sev]
    if not findings:
        scope = f" with severity {severity}" if severity else ""
        return f"No findings{scope}."
    lines = []
    for f in findings:
        loc = f" (line {f.line})" if f.line is not None else ""
        lines.append(
            f"[{f.severity.value.upper():8}] {f.rule_id}: {f.title}{loc}\n"
            f"           {f.detail}"
        )
    return "\n".join(lines)


def _is_shutdown(device: DeviceConfig, name: str) -> str:
    for iface in device.interfaces:
        if iface.name.lower() == name.lower():
            return "yes" if iface.shutdown else "no"
    return f"Interface {name} not found."


def _count(device: DeviceConfig, what: str) -> str:
    counts = device.inventory_counts()
    mapping = {
        "interfaces": counts["interfaces"],
        "neighbors": counts["bgp_neighbors"],
        "vrfs": counts["vrfs"],
        "acls": counts["acls"],
        "prefix-sets": counts["prefix_sets"],
        "route-policies": counts["route_policies"],
        "rpl": counts["route_policies"],
        "route-maps": counts["route_maps"],
        "lags": counts["lags"],
        "bundles": counts["lags"],
        "peer-groups": counts["bgp_peer_groups"],
        "ospf": counts["ospf_processes"],
    }
    return str(mapping[what])


def _search(device: DeviceConfig, needle: str) -> str:
    needle_l = needle.lower()
    hits: list[str] = []
    for iface in device.interfaces:
        blob = " ".join(
            [
                iface.name,
                iface.description or "",
                iface.vrf or "",
                " ".join(iface.ipv4),
                " ".join(iface.ipv6),
            ]
        ).lower()
        if needle_l in blob:
            hits.append(f"interface {iface.name}")
    for vrf in device.vrfs:
        blob = " ".join([vrf.name, vrf.description or "", vrf.rd or ""]).lower()
        if needle_l in blob:
            hits.append(f"vrf {vrf.name}")
    for acl in device.acls:
        if needle_l in acl.name.lower() or needle_l in acl.acl_type.lower():
            hits.append(f"{acl.acl_type} {acl.name}")
        for entry in acl.entries:
            if needle_l in entry.text.lower():
                hits.append(f"acl {acl.name} entry: {entry.text}")
                break
    for ps in device.prefix_sets:
        if needle_l in ps.name.lower() or any(
            needle_l in m.lower() for m in ps.members
        ):
            hits.append(f"prefix-set {ps.name}")
    for rpl in device.route_policies:
        blob = " ".join([rpl.name, *rpl.body_lines]).lower()
        if needle_l in blob:
            hits.append(f"route-policy {rpl.name}")
    for rm in device.route_maps:
        if needle_l in rm.name.lower():
            hits.append(f"route-map {rm.name}")
    for nbr in device.bgp_neighbors:
        blob = " ".join(
            [
                nbr.peer,
                nbr.description or "",
                nbr.vrf or "",
                nbr.remote_as or "",
                nbr.peer_group or "",
                nbr.route_policy_in or "",
                nbr.route_policy_out or "",
                nbr.route_map_in or "",
                nbr.route_map_out or "",
            ]
        ).lower()
        if needle_l in blob:
            hits.append(f"bgp neighbor {nbr.peer}")
    for lag in device.lags:
        blob = " ".join(
            [lag.name, lag.description or "", lag.vrf or "", *lag.members]
        ).lower()
        if needle_l in blob:
            hits.append(f"lag {lag.name}")
    for proc in device.ospf_processes:
        blob = " ".join(
            [
                proc.process_id,
                proc.router_id or "",
                proc.vrf or "",
                *proc.area_ids,
                *proc.interface_names,
                *proc.networks,
            ]
        ).lower()
        if needle_l in blob:
            hits.append(f"ospf {proc.process_id}")
    if not hits:
        return f"No matches for '{needle}'."
    return "\n".join(hits)
