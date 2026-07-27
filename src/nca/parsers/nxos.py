"""NX-OS configuration parser."""

from __future__ import annotations

import re

from nca.bgp import (
    link_peer_group_members,
    parse_bgp_process,
    parse_neighbor_obj,
    parse_peer_group_obj,
)
from nca.lag import attach_min_links, build_lags, parse_bundle_fields
from nca.models import (
    Acl,
    DeviceConfig,
    Interface,
    Platform,
    Vrf,
)
from nca.ospf import annotate_interface_ospf, parse_ospf_processes
from nca.parsers.base import (
    child_value,
    child_values,
    hostname_from_text,
    is_top_level_interface,
    line_has_child,
    make_parse,
    presence_flags,
)
from nca.policy import (
    annotate_policy_usage,
    attach_acl_applications,
    parse_acl_entries,
    parse_route_maps_from_parse,
)


class NxosParser:
    platform = Platform.NXOS

    def parse(self, text: str, source_path: str | None = None) -> DeviceConfig:
        parse = make_parse(text)
        has_ntp, has_snmp, has_aaa, snmp_communities = presence_flags(text)

        device = DeviceConfig(
            hostname=hostname_from_text(text),
            platform=Platform.NXOS,
            source_path=source_path,
            has_ntp=has_ntp,
            has_snmp=has_snmp,
            has_aaa=has_aaa,
            snmp_communities=snmp_communities,
            redacted_text=text,
            features=self._parse_features(text),
            vrfs=self._parse_vrfs(parse),
            interfaces=self._parse_interfaces(parse),
            acls=self._parse_acls(parse),
            route_maps=parse_route_maps_from_parse(parse),
        )
        device.lags = build_lags(device.interfaces)
        attach_min_links(device.lags, device.interfaces, parse)

        bgp = self._parse_bgp(parse)
        if bgp:
            device.bgp, device.bgp_neighbors, device.bgp_peer_groups = bgp
            device.bgp_as = device.bgp.asn if device.bgp else None

        device.ospf_processes = parse_ospf_processes(parse, "nxos")
        annotate_interface_ospf(parse, device.ospf_processes)
        attach_acl_applications(device.acls, text)
        annotate_policy_usage(
            device.bgp_neighbors,
            device.route_policies,
            device.route_maps,
            device.prefix_sets,
        )
        return device

    def _parse_features(self, text: str) -> list[str]:
        return sorted(set(re.findall(r"(?im)^\s*feature\s+(\S+)", text)))

    def _parse_vrfs(self, parse) -> list[Vrf]:
        vrfs: list[Vrf] = []
        for obj in parse.find_objects(r"(?i)^\s*vrf\s+context\s+(\S+)"):
            name = obj.text.split()[-1]
            import_rts = child_values(
                obj, r"(?i)^\s*route-target\s+import\s+(\S+)"
            )
            export_rts = child_values(
                obj, r"(?i)^\s*route-target\s+export\s+(\S+)"
            )
            for child in obj.children:
                import_rts.extend(
                    child_values(
                        child, r"(?i)^\s*route-target\s+import\s+(\S+)"
                    )
                )
                export_rts.extend(
                    child_values(
                        child, r"(?i)^\s*route-target\s+export\s+(\S+)"
                    )
                )
            vrfs.append(
                Vrf(
                    name=name,
                    description=child_value(obj, r"(?i)^\s*description\s+(.+)$"),
                    rd=child_value(obj, r"(?i)^\s*rd\s+(\S+)"),
                    import_rts=sorted(set(import_rts)),
                    export_rts=sorted(set(export_rts)),
                    line=getattr(obj, "linenum", None),
                )
            )
        return vrfs

    def _parse_interfaces(self, parse) -> list[Interface]:
        interfaces: list[Interface] = []
        for obj in parse.find_objects(r"(?i)^\s*interface\s+\S+"):
            if not is_top_level_interface(obj):
                continue
            parts = obj.text.split()
            if len(parts) < 2:
                continue
            name = parts[1]
            mode = child_value(obj, r"(?i)^\s*switchport\s+mode\s+(\S+)")
            if mode is None and line_has_child(obj, r"(?i)^\s*switchport\s*$"):
                mode = "switchport"
            bundle, bundle_mode, lacp_period = parse_bundle_fields(obj)
            if re.match(r"(?i)^port-channel\d+$", name):
                bundle = name
            ipv4 = child_values(
                obj, r"(?i)^\s*ip\s+address\s+(\S+(?:\s+\S+)?)"
            )
            ipv6 = child_values(obj, r"(?i)^\s*ipv6\s+address\s+(\S+)")
            interfaces.append(
                Interface(
                    name=name,
                    description=child_value(obj, r"(?i)^\s*description\s+(.+)$"),
                    vrf=child_value(
                        obj, r"(?i)^\s*(?:vrf\s+member|vrf\s+forwarding)\s+(\S+)"
                    ),
                    ipv4=ipv4,
                    ipv6=ipv6,
                    shutdown=line_has_child(obj, r"(?i)^\s*shutdown\s*$"),
                    switchport_mode=mode,
                    bundle=bundle,
                    bundle_mode=bundle_mode,
                    lacp_period=lacp_period,
                    mtu=child_value(obj, r"(?i)^\s*mtu\s+(\S+)"),
                    line=getattr(obj, "linenum", None),
                )
            )
        return interfaces

    def _parse_bgp(self, parse):
        bgp_objs = parse.find_objects(r"(?i)^\s*router\s+bgp\s+(\d+)")
        if not bgp_objs:
            return None
        bgp_obj = bgp_objs[0]
        process = parse_bgp_process(bgp_obj, "nxos")
        neighbors = []
        groups = []

        neighbors.extend(self._neighbors_under(bgp_obj, vrf=None))
        groups.extend(self._groups_under(bgp_obj, vrf=None))

        for child in bgp_obj.children:
            vrf_match = re.search(r"(?i)^\s*vrf\s+(\S+)", child.text)
            if vrf_match:
                neighbors.extend(
                    self._neighbors_under(child, vrf=vrf_match.group(1))
                )
                groups.extend(self._groups_under(child, vrf=vrf_match.group(1)))

        link_peer_group_members(neighbors, groups)
        return process, neighbors, groups

    def _neighbors_under(self, parent, vrf: str | None):
        result = []
        for child in parent.children:
            if re.search(r"(?i)^\s*template\s+peer\s+", child.text):
                continue
            if re.search(r"(?i)^\s*neighbor\s+\S+\s+peer-group\s*$", child.text):
                continue
            if re.search(r"(?i)^\s*neighbor\s+\S+", child.text):
                result.append(
                    parse_neighbor_obj(child, vrf=vrf, platform="nxos")
                )
        return result

    def _groups_under(self, parent, vrf: str | None):
        result = []
        for child in parent.children:
            if re.search(r"(?i)^\s*template\s+peer\s+\S+", child.text):
                result.append(
                    parse_peer_group_obj(child, vrf=vrf, platform="nxos")
                )
            elif re.search(
                r"(?i)^\s*neighbor\s+\S+\s+peer-group\s*$", child.text
            ):
                result.append(
                    parse_peer_group_obj(child, vrf=vrf, platform="nxos")
                )
        return result

    def _parse_acls(self, parse) -> list[Acl]:
        acls: list[Acl] = []
        seen: set[str] = set()
        patterns = [
            (r"(?i)^\s*ip\s+access-list\s+(\S+)", "ip-acl"),
            (r"(?i)^\s*ipv6\s+access-list\s+(\S+)", "ipv6-acl"),
            (r"(?i)^\s*mac\s+access-list\s+(\S+)", "mac-acl"),
        ]
        for pattern, acl_type in patterns:
            for obj in parse.find_objects(pattern):
                name = obj.text.split()[-1]
                if name in seen:
                    continue
                seen.add(name)
                body = [c.text for c in obj.children]
                acls.append(
                    Acl(
                        name=name,
                        acl_type=acl_type,
                        entries=parse_acl_entries(
                            body, getattr(obj, "linenum", None)
                        ),
                        line=getattr(obj, "linenum", None),
                    )
                )
        return acls
