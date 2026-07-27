"""Normalized configuration model shared across platforms."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

_LAG_NAME = re.compile(r"(?i)^(Bundle-Ether|port-channel)\d+$")


class Platform(str, Enum):
    IOSXR = "iosxr"
    NXOS = "nxos"
    UNKNOWN = "unknown"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class Interface:
    name: str
    description: str | None = None
    vrf: str | None = None
    ipv4: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)
    shutdown: bool = False
    switchport_mode: str | None = None
    bundle: str | None = None
    bundle_mode: str | None = None  # active / passive / on
    lacp_period: str | None = None
    mtu: str | None = None
    line: int | None = None

    @property
    def is_lag(self) -> bool:
        return bool(_LAG_NAME.match(self.name))


@dataclass
class Vrf:
    name: str
    description: str | None = None
    rd: str | None = None
    import_rts: list[str] = field(default_factory=list)
    export_rts: list[str] = field(default_factory=list)
    line: int | None = None


@dataclass
class BgpNeighbor:
    peer: str
    remote_as: str | None = None
    vrf: str | None = None
    description: str | None = None
    update_source: str | None = None
    password: bool = False
    shutdown: bool = False
    peer_group: str | None = None
    local_as: str | None = None
    next_hop_self: bool = False
    route_reflector_client: bool = False
    ebgp_multihop: str | None = None
    timers: str | None = None
    maximum_prefix: str | None = None
    soft_reconfiguration: bool = False
    address_families: list[str] = field(default_factory=list)
    route_policy_in: str | None = None
    route_policy_out: str | None = None
    route_map_in: str | None = None
    route_map_out: str | None = None
    line: int | None = None

    def is_ibgp(self, local_as: str | None) -> bool | None:
        if not local_as or not self.remote_as:
            return None
        return str(local_as) == str(self.remote_as)


@dataclass
class BgpPeerGroup:
    name: str
    remote_as: str | None = None
    update_source: str | None = None
    password: bool = False
    next_hop_self: bool = False
    route_reflector_client: bool = False
    ebgp_multihop: str | None = None
    route_policy_in: str | None = None
    route_policy_out: str | None = None
    route_map_in: str | None = None
    route_map_out: str | None = None
    address_families: list[str] = field(default_factory=list)
    members: list[str] = field(default_factory=list)
    vrf: str | None = None
    line: int | None = None


@dataclass
class BgpProcess:
    asn: str
    router_id: str | None = None
    cluster_id: str | None = None
    address_families: list[str] = field(default_factory=list)
    networks: list[str] = field(default_factory=list)
    redistribute: list[str] = field(default_factory=list)
    vrfs: list[str] = field(default_factory=list)
    graceful_restart: bool = False
    log_neighbor_changes: bool = False
    line: int | None = None


@dataclass
class LagBundle:
    """Bundle-Ether (XR) or port-channel (NX) aggregate."""

    name: str
    lag_type: str  # bundle-ether | port-channel
    description: str | None = None
    vrf: str | None = None
    ipv4: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)
    shutdown: bool = False
    members: list[str] = field(default_factory=list)
    member_modes: dict[str, str | None] = field(default_factory=dict)
    min_links: str | None = None
    lacp_mode: str | None = None  # active/passive/on inferred from members
    mtu: str | None = None
    switchport_mode: str | None = None
    line: int | None = None


@dataclass
class OspfInterface:
    name: str
    area: str | None = None
    network_type: str | None = None
    cost: str | None = None
    priority: str | None = None
    passive: bool = False
    auth_type: str | None = None  # md5 / message-digest / simple / null / keychain
    hello_interval: str | None = None
    dead_interval: str | None = None
    bfd: bool = False
    line: int | None = None


@dataclass
class OspfArea:
    area_id: str
    area_type: str | None = None  # stub / nssa / totally-stubby / normal
    authentication: str | None = None
    ranges: list[str] = field(default_factory=list)
    interfaces: list[str] = field(default_factory=list)
    line: int | None = None


@dataclass
class OspfProcess:
    process_id: str
    router_id: str | None = None
    vrf: str | None = None
    areas: list[OspfArea] = field(default_factory=list)
    interfaces: list[OspfInterface] = field(default_factory=list)
    networks: list[str] = field(default_factory=list)  # NX network statements
    passive_interfaces: list[str] = field(default_factory=list)
    redistribute: list[str] = field(default_factory=list)
    default_information: str | None = None
    auto_cost_reference: str | None = None
    bfd_all: bool = False
    graceful_restart: bool = False
    max_metric: bool = False
    reference_bandwidth: str | None = None
    line: int | None = None

    @property
    def area_ids(self) -> list[str]:
        return [a.area_id for a in self.areas]

    @property
    def interface_names(self) -> list[str]:
        return [i.name for i in self.interfaces]


@dataclass
class AclEntry:
    action: str
    text: str
    sequence: str | None = None
    protocol: str | None = None
    source: str | None = None
    destination: str | None = None
    is_any_any: bool = False
    line: int | None = None


@dataclass
class Acl:
    name: str
    acl_type: str = "acl"
    entries: list[AclEntry] = field(default_factory=list)
    applied_on: list[str] = field(default_factory=list)
    line: int | None = None

    @property
    def has_permit_any_any(self) -> bool:
        return any(e.is_any_any and e.action == "permit" for e in self.entries)

    @property
    def has_deny_any_any(self) -> bool:
        return any(e.is_any_any and e.action == "deny" for e in self.entries)


@dataclass
class PrefixSet:
    name: str
    members: list[str] = field(default_factory=list)
    referenced_by: list[str] = field(default_factory=list)
    line: int | None = None


@dataclass
class RoutePolicy:
    """IOS-XR route-policy (RPL) summary."""

    name: str
    body_lines: list[str] = field(default_factory=list)
    actions: list[str] = field(default_factory=list)
    applies: list[str] = field(default_factory=list)
    prefix_sets: list[str] = field(default_factory=list)
    community_sets: list[str] = field(default_factory=list)
    as_path_sets: list[str] = field(default_factory=list)
    has_unconditional_pass: bool = False
    has_unconditional_drop: bool = False
    used_by: list[str] = field(default_factory=list)
    line: int | None = None


@dataclass
class RouteMapEntry:
    sequence: str
    action: str
    match_lines: list[str] = field(default_factory=list)
    set_lines: list[str] = field(default_factory=list)
    line: int | None = None


@dataclass
class RouteMap:
    """NX-OS / IOS-style route-map."""

    name: str
    entries: list[RouteMapEntry] = field(default_factory=list)
    used_by: list[str] = field(default_factory=list)
    line: int | None = None


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    title: str
    detail: str
    evidence: str | None = None
    line: int | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class DeviceConfig:
    hostname: str | None = None
    platform: Platform = Platform.UNKNOWN
    source_path: str | None = None
    interfaces: list[Interface] = field(default_factory=list)
    vrfs: list[Vrf] = field(default_factory=list)
    bgp: BgpProcess | None = None
    bgp_as: str | None = None
    bgp_neighbors: list[BgpNeighbor] = field(default_factory=list)
    bgp_peer_groups: list[BgpPeerGroup] = field(default_factory=list)
    lags: list[LagBundle] = field(default_factory=list)
    ospf_processes: list[OspfProcess] = field(default_factory=list)
    acls: list[Acl] = field(default_factory=list)
    prefix_sets: list[PrefixSet] = field(default_factory=list)
    route_policies: list[RoutePolicy] = field(default_factory=list)
    route_maps: list[RouteMap] = field(default_factory=list)
    features: list[str] = field(default_factory=list)
    has_ntp: bool = False
    has_snmp: bool = False
    has_aaa: bool = False
    snmp_communities: int = 0
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    redacted_text: str = ""

    def inventory_counts(self) -> dict[str, int]:
        return {
            "interfaces": len(self.interfaces),
            "vrfs": len(self.vrfs),
            "bgp_neighbors": len(self.bgp_neighbors),
            "bgp_peer_groups": len(self.bgp_peer_groups),
            "lags": len(self.lags),
            "ospf_processes": len(self.ospf_processes),
            "acls": len(self.acls),
            "prefix_sets": len(self.prefix_sets),
            "route_policies": len(self.route_policies),
            "route_maps": len(self.route_maps),
            "findings": len(self.findings),
        }

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["platform"] = self.platform.value
        data["findings"] = [f.to_dict() for f in self.findings]
        return data
