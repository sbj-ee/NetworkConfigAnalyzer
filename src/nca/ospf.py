"""Shared OSPF parsing helpers for IOS-XR and NX-OS."""

from __future__ import annotations

import re

from nca.models import OspfArea, OspfInterface, OspfProcess
from nca.parsers.base import child_value, line_has_child


def parse_ospf_processes(parse, platform: str) -> list[OspfProcess]:
    processes: list[OspfProcess] = []
    for obj in parse.find_objects(r"(?i)^\s*router\s+ospf\s+(\S+)"):
        processes.append(_parse_one_process(obj, platform))
    return processes


def _parse_one_process(obj, platform: str) -> OspfProcess:
    pid = obj.text.split()[-1]
    areas_by_id: dict[str, OspfArea] = {}
    interfaces: list[OspfInterface] = []
    networks: list[str] = []
    redistribute: list[str] = []
    passive: list[str] = []

    # Top-level / nested VRF on XR: router ospf X / vrf Y
    scopes = [(None, obj)]
    for child in obj.children:
        vrf_m = re.match(r"(?i)^\s*vrf\s+(\S+)", child.text)
        if vrf_m:
            scopes.append((vrf_m.group(1), child))

    # Process-level VRF (NX often: router ospf 1; vrf under process rare)
    process_vrf = child_value(obj, r"(?i)^\s*vrf\s+(\S+)")

    for scope_vrf, scope in scopes:
        _collect_from_scope(
            scope,
            platform=platform,
            areas_by_id=areas_by_id,
            interfaces=interfaces,
            networks=networks,
            redistribute=redistribute,
            passive=passive,
            default_area_hint=None,
        )

    # If only one VRF scope besides default with content, prefer that vrf
    vrf = process_vrf
    if vrf is None and len(scopes) == 2:
        vrf = scopes[1][0]

    return OspfProcess(
        process_id=pid,
        router_id=child_value(obj, r"(?i)^\s*router-id\s+(\S+)"),
        vrf=vrf,
        areas=sorted(areas_by_id.values(), key=lambda a: _area_sort(a.area_id)),
        interfaces=interfaces,
        networks=sorted(set(networks)),
        passive_interfaces=sorted(set(passive)),
        redistribute=sorted(set(redistribute)),
        default_information=child_value(
            obj, r"(?i)^\s*default-information\s+originate(.*)$"
        ),
        auto_cost_reference=child_value(
            obj, r"(?i)^\s*auto-cost\s+reference-bandwidth\s+(\S+)"
        )
        or child_value(obj, r"(?i)^\s*reference-bandwidth\s+(\S+)"),
        bfd_all=line_has_child(obj, r"(?i)^\s*bfd\s+all-interfaces\b")
        or line_has_child(obj, r"(?i)^\s*bfd\b"),
        graceful_restart=line_has_child(obj, r"(?i)^\s*nsf\b")
        or line_has_child(obj, r"(?i)^\s*graceful-restart\b"),
        max_metric=line_has_child(obj, r"(?i)^\s*max-metric\b"),
        reference_bandwidth=child_value(
            obj, r"(?i)^\s*(?:auto-cost\s+)?reference-bandwidth\s+(\S+)"
        ),
        line=getattr(obj, "linenum", None),
    )


def _collect_from_scope(
    scope,
    *,
    platform: str,
    areas_by_id: dict[str, OspfArea],
    interfaces: list[OspfInterface],
    networks: list[str],
    redistribute: list[str],
    passive: list[str],
    default_area_hint: str | None,
) -> None:
    for child in scope.children:
        text = child.text.strip()

        # area N ...
        area_m = re.match(r"(?i)^area\s+(\S+)(?:\s+(.*))?$", text)
        if area_m:
            area_id = _norm_area(area_m.group(1))
            rest = (area_m.group(2) or "").strip()
            area = areas_by_id.setdefault(
                area_id,
                OspfArea(area_id=area_id, line=getattr(child, "linenum", None)),
            )
            _apply_area_keywords(area, rest)
            # Nested under area: interface / authentication / range / stub
            for nested in child.children:
                ntext = nested.text.strip()
                if re.match(r"(?i)^interface\s+\S+", ntext):
                    iface = _parse_ospf_interface(
                        nested, default_area=area_id, platform=platform
                    )
                    interfaces.append(iface)
                    if iface.name not in area.interfaces:
                        area.interfaces.append(iface.name)
                else:
                    _apply_area_keywords(area, ntext)
                    range_m = re.match(r"(?i)^range\s+(.+)$", ntext)
                    if range_m:
                        area.ranges.append(range_m.group(1).strip())
                    # XR: interface under area already handled
            continue

        # interface under process (XR can also place interface at process level
        # with area as child)
        if re.match(r"(?i)^interface\s+\S+", text):
            iface = _parse_ospf_interface(
                child, default_area=default_area_hint, platform=platform
            )
            interfaces.append(iface)
            if iface.area:
                area = areas_by_id.setdefault(
                    iface.area, OspfArea(area_id=iface.area)
                )
                if iface.name not in area.interfaces:
                    area.interfaces.append(iface.name)
            continue

        # NX: network 10.0.0.0/24 area 0.0.0.0
        net_m = re.match(r"(?i)^network\s+(.+?)\s+area\s+(\S+)", text)
        if net_m:
            area_id = _norm_area(net_m.group(2))
            networks.append(f"{net_m.group(1).strip()} area {area_id}")
            areas_by_id.setdefault(
                area_id, OspfArea(area_id=area_id, line=getattr(child, "linenum", None))
            )
            continue

        # passive-interface
        pas_m = re.match(r"(?i)^passive-interface\s+(\S+)", text)
        if pas_m:
            passive.append(pas_m.group(1))
            continue
        if re.match(r"(?i)^passive\s+enable\b", text) or re.match(
            r"(?i)^passive-interface\s+default\b", text
        ):
            passive.append("default")
            continue

        red_m = re.match(r"(?i)^redistribute\s+(.+)$", text)
        if red_m:
            redistribute.append(red_m.group(1).strip())
            continue

        # Skip nested vrf (handled as separate scope by caller)
        if re.match(r"(?i)^vrf\s+", text):
            continue


def _parse_ospf_interface(
    obj, *, default_area: str | None, platform: str
) -> OspfInterface:
    name = obj.text.split()[-1] if obj.text.split() else obj.text
    # strip "interface"
    m = re.match(r"(?i)^interface\s+(\S+)", obj.text.strip())
    if m:
        name = m.group(1)

    area = default_area
    area_child = child_value(obj, r"(?i)^\s*area\s+(\S+)")
    if area_child:
        area = _norm_area(area_child)

    auth = None
    if line_has_child(obj, r"(?i)^\s*authentication\s+message-digest\b") or line_has_child(
        obj, r"(?i)^\s*message-digest-key\b"
    ):
        auth = "message-digest"
    elif line_has_child(obj, r"(?i)^\s*authentication\s+keychain\b") or line_has_child(
        obj, r"(?i)^\s*authentication\s+key-chain\b"
    ):
        auth = "keychain"
    elif line_has_child(obj, r"(?i)^\s*authentication\s+null\b"):
        auth = "null"
    elif line_has_child(obj, r"(?i)^\s*authentication\b") or line_has_child(
        obj, r"(?i)^\s*authentication-key\b"
    ):
        auth = "simple"
    elif line_has_child(obj, r"(?i)^\s*ip\s+ospf\s+authentication\s+message-digest\b"):
        auth = "message-digest"
    elif line_has_child(obj, r"(?i)^\s*ip\s+ospf\s+message-digest-key\b"):
        auth = "message-digest"
    elif line_has_child(obj, r"(?i)^\s*ip\s+ospf\s+authentication\b"):
        auth = "simple"

    # NX interface-level OSPF often via ip router ospf / ip ospf area under interface
    # — those are collected separately via annotate_interface_ospf

    network_type = child_value(obj, r"(?i)^\s*network\s+(\S+)") or child_value(
        obj, r"(?i)^\s*ip\s+ospf\s+network\s+(\S+)"
    )
    cost = child_value(obj, r"(?i)^\s*cost\s+(\S+)") or child_value(
        obj, r"(?i)^\s*ip\s+ospf\s+cost\s+(\S+)"
    )
    priority = child_value(obj, r"(?i)^\s*priority\s+(\S+)") or child_value(
        obj, r"(?i)^\s*ip\s+ospf\s+priority\s+(\S+)"
    )
    hello = child_value(obj, r"(?i)^\s*hello-interval\s+(\S+)") or child_value(
        obj, r"(?i)^\s*ip\s+ospf\s+hello-interval\s+(\S+)"
    )
    dead = child_value(obj, r"(?i)^\s*dead-interval\s+(\S+)") or child_value(
        obj, r"(?i)^\s*ip\s+ospf\s+dead-interval\s+(\S+)"
    )
    passive = line_has_child(obj, r"(?i)^\s*passive\s+(?:enable\b|$)") or line_has_child(
        obj, r"(?i)^\s*passive-interface\b"
    )
    bfd = line_has_child(obj, r"(?i)^\s*bfd\s+(?:fast-detect|enable)\b") or line_has_child(
        obj, r"(?i)^\s*ip\s+ospf\s+bfd\b"
    )

    return OspfInterface(
        name=name,
        area=area,
        network_type=network_type,
        cost=cost,
        priority=priority,
        passive=passive,
        auth_type=auth,
        hello_interval=hello,
        dead_interval=dead,
        bfd=bfd,
        line=getattr(obj, "linenum", None),
    )


def annotate_interface_ospf(parse, processes: list[OspfProcess]) -> None:
    """
    Pull NX-style interface OSPF config:
      ip router ospf <pid> area <area>
      ip ospf network ...
    """
    if not processes:
        return
    by_pid = {p.process_id: p for p in processes}
    # Also allow matching numeric vs string
    from nca.parsers.base import is_top_level_interface

    for obj in parse.find_objects(r"(?i)^\s*interface\s+\S+"):
        if not is_top_level_interface(obj):
            continue
        parts = obj.text.split()
        if len(parts) < 2:
            continue
        ifname = parts[1]
        for child in obj.children:
            m = re.match(
                r"(?i)^\s*ip\s+router\s+ospf\s+(\S+)\s+area\s+(\S+)", child.text
            )
            if not m:
                continue
            pid = m.group(1)
            area_id = _norm_area(m.group(2))
            proc = by_pid.get(pid)
            if proc is None:
                # create thin process if referenced only from interface
                proc = OspfProcess(process_id=pid)
                processes.append(proc)
                by_pid[pid] = proc
            area = None
            for a in proc.areas:
                if a.area_id == area_id:
                    area = a
                    break
            if area is None:
                area = OspfArea(area_id=area_id)
                proc.areas.append(area)
            # Merge/create interface record
            existing = next((i for i in proc.interfaces if i.name == ifname), None)
            if existing is None:
                iface = _parse_ospf_interface(
                    obj, default_area=area_id, platform="nxos"
                )
                iface.area = area_id
                proc.interfaces.append(iface)
                existing = iface
            else:
                existing.area = existing.area or area_id
            if ifname not in area.interfaces:
                area.interfaces.append(ifname)


def _apply_area_keywords(area: OspfArea, text: str) -> None:
    if not text:
        return
    lower = text.lower()
    if "totally" in lower and "stub" in lower:
        area.area_type = "totally-stubby"
    elif re.search(r"\bnssa\b", lower):
        if "totally" in lower or "no-summary" in lower:
            area.area_type = "totally-nssa"
        else:
            area.area_type = "nssa"
    elif re.search(r"\bstub\b", lower):
        area.area_type = "stub"
    if "authentication" in lower:
        if "message-digest" in lower or "md5" in lower:
            area.authentication = "message-digest"
        elif "keychain" in lower or "key-chain" in lower:
            area.authentication = "keychain"
        elif "null" in lower:
            area.authentication = "null"
        else:
            area.authentication = "simple"
    range_m = re.match(r"(?i)^range\s+(.+)$", text.strip())
    if range_m:
        area.ranges.append(range_m.group(1).strip())


def _norm_area(area: str) -> str:
    area = area.strip()
    # Normalize 0 / 0.0.0.0
    if area in {"0", "0.0.0.0"}:
        return "0"
    return area


def _area_sort(area_id: str) -> tuple:
    if area_id == "0":
        return (0, 0)
    if re.match(r"^\d+$", area_id):
        return (1, int(area_id))
    return (2, area_id)
