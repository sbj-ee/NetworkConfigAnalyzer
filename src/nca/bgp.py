"""Shared BGP parsing helpers for IOS-XR and NX-OS."""

from __future__ import annotations

import re

from nca.models import BgpNeighbor, BgpPeerGroup, BgpProcess
from nca.parsers.base import child_value, line_has_child


def parse_bgp_process(bgp_obj, platform: str) -> BgpProcess:
    match = re.search(r"(?i)router\s+bgp\s+(\d+)", bgp_obj.text)
    asn = match.group(1) if match else "?"
    afs: list[str] = []
    networks: list[str] = []
    redistribute: list[str] = []
    vrfs: list[str] = []

    for child in bgp_obj.children:
        af = re.match(r"(?i)^\s*address-family\s+(.+)$", child.text)
        if af:
            afs.append(af.group(1).strip())
            networks.extend(
                _collect_networks(child)
            )
            redistribute.extend(_collect_redistribute(child))
            continue
        vrf = re.match(r"(?i)^\s*vrf\s+(\S+)", child.text)
        if vrf:
            vrfs.append(vrf.group(1))
            for nested in child.children:
                afn = re.match(r"(?i)^\s*address-family\s+(.+)$", nested.text)
                if afn:
                    afs.append(f"vrf {vrf.group(1)} {afn.group(1).strip()}")
                    networks.extend(_collect_networks(nested))
                    redistribute.extend(_collect_redistribute(nested))

    networks.extend(_collect_networks(bgp_obj))
    redistribute.extend(_collect_redistribute(bgp_obj))

    return BgpProcess(
        asn=asn,
        router_id=child_value(bgp_obj, r"(?i)^\s*(?:bgp\s+)?router-id\s+(\S+)")
        or child_value(bgp_obj, r"(?i)^\s*router-id\s+(\S+)"),
        cluster_id=child_value(bgp_obj, r"(?i)^\s*bgp\s+cluster-id\s+(\S+)"),
        address_families=sorted(set(afs)),
        networks=sorted(set(networks)),
        redistribute=sorted(set(redistribute)),
        vrfs=sorted(set(vrfs)),
        graceful_restart=line_has_child(bgp_obj, r"(?i)^\s*bgp\s+graceful-restart")
        or any(
            line_has_child(c, r"(?i)^\s*graceful-restart")
            for c in bgp_obj.children
        ),
        log_neighbor_changes=line_has_child(
            bgp_obj, r"(?i)^\s*log-neighbor-changes|bgp\s+log\s+neighbor"
        ),
        line=getattr(bgp_obj, "linenum", None),
    )


def _collect_networks(obj) -> list[str]:
    values = []
    for child in obj.children:
        m = re.match(r"(?i)^\s*network\s+(.+)$", child.text)
        if m:
            values.append(m.group(1).strip())
    return values


def _collect_redistribute(obj) -> list[str]:
    values = []
    for child in obj.children:
        m = re.match(r"(?i)^\s*redistribute\s+(.+)$", child.text)
        if m:
            values.append(m.group(1).strip())
    return values


def parse_neighbor_obj(
    obj,
    *,
    vrf: str | None,
    platform: str,
    inherit: BgpPeerGroup | None = None,
) -> BgpNeighbor:
    """Build a BgpNeighbor from a neighbor/peer-group member object."""
    text = obj.text.strip()
    peer_match = re.match(r"(?i)^neighbor\s+(\S+)", text)
    peer = peer_match.group(1) if peer_match else text.split()[-1]

    remote_as = child_value(obj, r"(?i)^\s*remote-as\s+(\S+)")
    inline = re.search(r"(?i)neighbor\s+\S+\s+remote-as\s+(\S+)", text)
    if remote_as is None and inline:
        remote_as = inline.group(1)

    update_source = child_value(obj, r"(?i)^\s*update-source\s+(\S+)")
    peer_group = child_value(
        obj, r"(?i)^\s*(?:use\s+neighbor-group|member\s+of|peer-group|inherit\s+peer-session)\s+(\S+)"
    )
    # NX: neighbor X remote-as; also "address-family ... peer-group"
    if peer_group is None:
        peer_group = child_value(obj, r"(?i)^\s*peer-group\s+(\S+)")

    rpl_in, rpl_out, rm_in, rm_out, afs = _af_and_policies(obj, platform)

    nbr = BgpNeighbor(
        peer=peer,
        remote_as=remote_as or (inherit.remote_as if inherit else None),
        vrf=vrf,
        description=child_value(obj, r"(?i)^\s*description\s+(.+)$"),
        update_source=update_source
        or (inherit.update_source if inherit else None),
        password=line_has_child(obj, r"(?i)^\s*password\b")
        or (inherit.password if inherit else False),
        shutdown=line_has_child(obj, r"(?i)^\s*shutdown\s*$"),
        peer_group=peer_group,
        local_as=child_value(obj, r"(?i)^\s*local-as\s+(\S+)"),
        next_hop_self=line_has_child(obj, r"(?i)^\s*next-hop-self\b")
        or _af_has(obj, r"(?i)^\s*next-hop-self\b")
        or (inherit.next_hop_self if inherit else False),
        route_reflector_client=line_has_child(
            obj, r"(?i)^\s*route-reflector-client\b"
        )
        or _af_has(obj, r"(?i)^\s*route-reflector-client\b")
        or (inherit.route_reflector_client if inherit else False),
        ebgp_multihop=child_value(obj, r"(?i)^\s*ebgp-multihop(?:\s+(\S+))?")
        or child_value(obj, r"(?i)^\s*ebgp-multihop\s+(\d+)"),
        timers=_timers(obj),
        maximum_prefix=child_value(obj, r"(?i)^\s*maximum-prefix\s+(\S+)")
        or _af_value(obj, r"(?i)^\s*maximum-prefix\s+(\S+)"),
        soft_reconfiguration=line_has_child(
            obj, r"(?i)^\s*soft-reconfiguration\b"
        )
        or _af_has(obj, r"(?i)^\s*soft-reconfiguration\b"),
        address_families=afs,
        route_policy_in=rpl_in
        or (inherit.route_policy_in if inherit else None),
        route_policy_out=rpl_out
        or (inherit.route_policy_out if inherit else None),
        route_map_in=rm_in or (inherit.route_map_in if inherit else None),
        route_map_out=rm_out or (inherit.route_map_out if inherit else None),
        line=getattr(obj, "linenum", None),
    )
    # ebgp-multihop without hop count still true
    if nbr.ebgp_multihop is None and line_has_child(obj, r"(?i)^\s*ebgp-multihop\b"):
        nbr.ebgp_multihop = "enabled"
    return nbr


def parse_peer_group_obj(obj, *, vrf: str | None, platform: str) -> BgpPeerGroup:
    text = obj.text.strip()
    # XR: neighbor-group NAME | NX: template peer NAME | peer-group
    name_match = re.match(
        r"(?i)^(?:neighbor-group|template\s+peer|neighbor\s+(\S+)\s+peer-group|"
        r"peer-group)\s*(\S+)?",
        text,
    )
    name = None
    if re.match(r"(?i)^neighbor-group\s+(\S+)", text):
        name = re.match(r"(?i)^neighbor-group\s+(\S+)", text).group(1)
    elif re.match(r"(?i)^template\s+peer\s+(\S+)", text):
        name = re.match(r"(?i)^template\s+peer\s+(\S+)", text).group(1)
    elif re.match(r"(?i)^neighbor\s+(\S+)\s+peer-group\s*$", text):
        name = re.match(r"(?i)^neighbor\s+(\S+)\s+peer-group\s*$", text).group(1)
    elif name_match:
        name = name_match.group(1) or name_match.group(2)
    if not name:
        name = text.split()[-1]

    rpl_in, rpl_out, rm_in, rm_out, afs = _af_and_policies(obj, platform)
    return BgpPeerGroup(
        name=name,
        remote_as=child_value(obj, r"(?i)^\s*remote-as\s+(\S+)"),
        update_source=child_value(obj, r"(?i)^\s*update-source\s+(\S+)"),
        password=line_has_child(obj, r"(?i)^\s*password\b"),
        next_hop_self=line_has_child(obj, r"(?i)^\s*next-hop-self\b")
        or _af_has(obj, r"(?i)^\s*next-hop-self\b"),
        route_reflector_client=line_has_child(
            obj, r"(?i)^\s*route-reflector-client\b"
        )
        or _af_has(obj, r"(?i)^\s*route-reflector-client\b"),
        ebgp_multihop=child_value(obj, r"(?i)^\s*ebgp-multihop(?:\s+(\d+))?"),
        route_policy_in=rpl_in,
        route_policy_out=rpl_out,
        route_map_in=rm_in,
        route_map_out=rm_out,
        address_families=afs,
        vrf=vrf,
        line=getattr(obj, "linenum", None),
    )


def _timers(obj) -> str | None:
    for child in obj.children:
        m = re.match(r"(?i)^\s*timers\s+(.+)$", child.text)
        if m:
            return m.group(1).strip()
    return None


def _af_has(obj, pattern: str) -> bool:
    regex = re.compile(pattern, re.IGNORECASE)
    for child in obj.children:
        if regex.search(child.text):
            return True
        if re.search(r"(?i)^\s*address-family\b", child.text):
            if any(regex.search(g.text) for g in child.children):
                return True
    return False


def _af_value(obj, pattern: str) -> str | None:
    regex = re.compile(pattern, re.IGNORECASE)
    for child in obj.children:
        m = regex.search(child.text)
        if m:
            return m.group(1)
        if re.search(r"(?i)^\s*address-family\b", child.text):
            for g in child.children:
                m = regex.search(g.text)
                if m:
                    return m.group(1)
    return None


def _af_and_policies(
    obj, platform: str
) -> tuple[str | None, str | None, str | None, str | None, list[str]]:
    rpl_in = child_value(obj, r"(?i)^\s*route-policy\s+(\S+)\s+in\b")
    rpl_out = child_value(obj, r"(?i)^\s*route-policy\s+(\S+)\s+out\b")
    rm_in = child_value(obj, r"(?i)^\s*route-map\s+(\S+)\s+in\b")
    rm_out = child_value(obj, r"(?i)^\s*route-map\s+(\S+)\s+out\b")
    afs: list[str] = []
    for child in obj.children:
        af = re.match(r"(?i)^\s*address-family\s+(.+)$", child.text)
        if not af:
            continue
        afs.append(af.group(1).strip())
        if rpl_in is None:
            rpl_in = child_value(child, r"(?i)^\s*route-policy\s+(\S+)\s+in\b")
        if rpl_out is None:
            rpl_out = child_value(child, r"(?i)^\s*route-policy\s+(\S+)\s+out\b")
        if rm_in is None:
            rm_in = child_value(child, r"(?i)^\s*route-map\s+(\S+)\s+in\b")
        if rm_out is None:
            rm_out = child_value(child, r"(?i)^\s*route-map\s+(\S+)\s+out\b")
    return rpl_in, rpl_out, rm_in, rm_out, afs


def link_peer_group_members(
    neighbors: list[BgpNeighbor], groups: list[BgpPeerGroup]
) -> None:
    by_name = {g.name: g for g in groups}
    for g in groups:
        g.members = []
    for nbr in neighbors:
        if nbr.peer_group and nbr.peer_group in by_name:
            by_name[nbr.peer_group].members.append(nbr.peer)
            # Inherit unset fields from group
            grp = by_name[nbr.peer_group]
            if nbr.remote_as is None:
                nbr.remote_as = grp.remote_as
            if nbr.update_source is None:
                nbr.update_source = grp.update_source
            if not nbr.password:
                nbr.password = grp.password
            if not nbr.next_hop_self:
                nbr.next_hop_self = grp.next_hop_self
            if not nbr.route_reflector_client:
                nbr.route_reflector_client = grp.route_reflector_client
            if nbr.ebgp_multihop is None:
                nbr.ebgp_multihop = grp.ebgp_multihop
            if nbr.route_policy_in is None:
                nbr.route_policy_in = grp.route_policy_in
            if nbr.route_policy_out is None:
                nbr.route_policy_out = grp.route_policy_out
            if nbr.route_map_in is None:
                nbr.route_map_in = grp.route_map_in
            if nbr.route_map_out is None:
                nbr.route_map_out = grp.route_map_out
