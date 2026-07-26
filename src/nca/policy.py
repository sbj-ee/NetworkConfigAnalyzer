"""Shared ACL / prefix-set / RPL / route-map parsing helpers."""

from __future__ import annotations

import re
from collections import defaultdict

from nca.models import (
    Acl,
    AclEntry,
    BgpNeighbor,
    PrefixSet,
    RouteMap,
    RouteMapEntry,
    RoutePolicy,
)

_ANY_ANY = re.compile(
    r"(?i)\b(?:permit|deny)\b.*\bany\b(?:\s+\S+)?\s+\bany\b"
)
_ACL_ENTRY = re.compile(
    r"(?i)^\s*(?:(\d+)\s+)?(permit|deny)\s+(\S+)\s+(.+)$"
)
_XR_ACL_ENTRY = re.compile(
    r"(?i)^\s*(?:(\d+)\s+)?(permit|deny)\s+(?:ipv4|ipv6|ip)\s+(.+)$"
)


def parse_acl_entries(lines: list[str], line_base: int | None = None) -> list[AclEntry]:
    """Parse permit/deny lines from an ACL body."""
    entries: list[AclEntry] = []
    for idx, raw in enumerate(lines):
        text = raw.strip()
        if not text or text == "!":
            continue
        action_match = re.match(r"(?i)^(?:(\d+)\s+)?(permit|deny)\b", text)
        if not action_match:
            continue
        sequence = action_match.group(1)
        action = action_match.group(2).lower()
        rest = text[action_match.end() :].strip()
        tokens = rest.split()
        protocol = tokens[0] if tokens else None
        source = None
        destination = None
        # XR: deny ipv4 10.0.0.0/8 any  | NX: permit ip 192.0.2.0/24 any
        if protocol and protocol.lower() in {"ipv4", "ipv6", "ip", "tcp", "udp", "icmp"}:
            if len(tokens) >= 3:
                source, destination = tokens[1], tokens[2]
            elif len(tokens) == 2:
                source = tokens[1]
        is_any_any = bool(_ANY_ANY.search(text))
        entries.append(
            AclEntry(
                action=action,
                text=text,
                sequence=sequence,
                protocol=protocol,
                source=source,
                destination=destination,
                is_any_any=is_any_any,
                line=(line_base + idx) if line_base is not None else None,
            )
        )
    return entries


def extract_block(
    text: str, start_re: str, end_markers: tuple[str, ...]
) -> list[tuple[str, list[str], int]]:
    """
    Extract named blocks from config text.

    Returns list of (name, body_lines, start_line_number_1based).
    """
    start = re.compile(start_re, re.IGNORECASE)
    ends = [re.compile(p, re.IGNORECASE) for p in end_markers]
    lines = text.splitlines()
    blocks: list[tuple[str, list[str], int]] = []
    i = 0
    while i < len(lines):
        match = start.match(lines[i])
        if not match:
            i += 1
            continue
        name = match.group(1)
        start_line = i + 1
        body: list[str] = []
        i += 1
        while i < len(lines):
            if any(e.match(lines[i]) for e in ends) or start.match(lines[i]):
                break
            body.append(lines[i])
            i += 1
        blocks.append((name, body, start_line))
        # If we stopped on end-set/end-policy, consume it
        if i < len(lines) and any(e.match(lines[i]) for e in ends):
            i += 1
    return blocks


def parse_prefix_sets(text: str) -> list[PrefixSet]:
    blocks = extract_block(
        text,
        r"^\s*prefix-set\s+(\S+)\s*$",
        (r"^\s*end-set\s*$",),
    )
    result: list[PrefixSet] = []
    for name, body, start_line in blocks:
        members: list[str] = []
        for line in body:
            cleaned = line.strip().rstrip(",").strip()
            if not cleaned or cleaned == "!":
                continue
            members.append(cleaned)
        result.append(PrefixSet(name=name, members=members, line=start_line))
    return result


def parse_route_policies(text: str) -> list[RoutePolicy]:
    blocks = extract_block(
        text,
        r"^\s*route-policy\s+(\S+)\s*$",
        (r"^\s*end-policy\s*$",),
    )
    policies: list[RoutePolicy] = []
    for name, body, start_line in blocks:
        body_lines = [ln.rstrip() for ln in body if ln.strip() and ln.strip() != "!"]
        actions: list[str] = []
        applies: list[str] = []
        prefix_sets: list[str] = []
        community_sets: list[str] = []
        as_path_sets: list[str] = []

        for ln in body_lines:
            stripped = ln.strip()
            lower = stripped.lower()
            if re.match(r"(?i)^(pass|drop|done)\b", stripped):
                actions.append(lower.split()[0])
            for m in re.finditer(r"(?i)\bapply\s+(\S+)", stripped):
                applies.append(m.group(1).rstrip("()"))
            for m in re.finditer(
                r"(?i)\b(?:destination|source)\s+in\s+(\S+)", stripped
            ):
                prefix_sets.append(m.group(1))
            for m in re.finditer(r"(?i)\bcommunity\s+in\s+(\S+)", stripped):
                community_sets.append(m.group(1))
            for m in re.finditer(r"(?i)\bas-path\s+in\s+(\S+)", stripped):
                as_path_sets.append(m.group(1))


        # Unconditional: a pass/drop that is not nested under if (indent heuristic)
        unconditional_pass = False
        unconditional_drop = False
        for ln in body_lines:
            # top-level-ish: 0-1 indent levels of spaces relative to min indent
            indent = len(ln) - len(ln.lstrip(" "))
            stripped = ln.strip().lower()
            if indent <= 2:
                if stripped == "pass" or stripped.startswith("pass "):
                    unconditional_pass = True
                if stripped == "drop" or stripped.startswith("drop "):
                    unconditional_drop = True

        # Also treat single-action policies as unconditional
        non_ctrl = [
            ln.strip().lower()
            for ln in body_lines
            if not re.match(
                r"(?i)^(if|elseif|else|endif|end-if)\b", ln.strip()
            )
        ]
        if len(non_ctrl) == 1 and non_ctrl[0].startswith("pass"):
            unconditional_pass = True
        if len(non_ctrl) == 1 and non_ctrl[0].startswith("drop"):
            unconditional_drop = True

        policies.append(
            RoutePolicy(
                name=name,
                body_lines=[ln.strip() for ln in body_lines],
                actions=sorted(set(actions)),
                applies=sorted(set(applies)),
                prefix_sets=sorted(set(prefix_sets)),
                community_sets=sorted(set(community_sets)),
                as_path_sets=sorted(set(as_path_sets)),
                has_unconditional_pass=unconditional_pass,
                has_unconditional_drop=unconditional_drop,
                line=start_line,
            )
        )
    return policies


def parse_route_maps_from_parse(parse) -> list[RouteMap]:
    """Parse NX-OS style `route-map NAME permit|deny SEQ` blocks."""
    grouped: dict[str, RouteMap] = {}
    for obj in parse.find_objects(r"(?i)^\s*route-map\s+(\S+)"):
        parts = obj.text.split()
        if len(parts) < 2:
            continue
        name = parts[1]
        action = "permit"
        seq = "10"
        if len(parts) >= 4 and parts[2].lower() in {"permit", "deny"}:
            action = parts[2].lower()
            seq = parts[3]
        elif len(parts) >= 3 and parts[2].lower() in {"permit", "deny"}:
            action = parts[2].lower()
        entry = RouteMapEntry(
            sequence=seq,
            action=action,
            match_lines=[
                c.text.strip()
                for c in obj.children
                if c.text.strip().lower().startswith("match")
            ],
            set_lines=[
                c.text.strip()
                for c in obj.children
                if c.text.strip().lower().startswith("set")
            ],
            line=getattr(obj, "linenum", None),
        )
        if name not in grouped:
            grouped[name] = RouteMap(
                name=name, line=getattr(obj, "linenum", None)
            )
        grouped[name].entries.append(entry)
    return list(grouped.values())


def find_acl_applications(text: str) -> dict[str, list[str]]:
    """Map ACL name -> list of application sites."""
    apps: dict[str, list[str]] = defaultdict(list)
    patterns = [
        # XR
        (
            re.compile(
                r"(?i)^\s*ipv4\s+access-group\s+(\S+)\s+(\S+)"
            ),
            "ipv4 access-group",
        ),
        (
            re.compile(
                r"(?i)^\s*ipv6\s+access-group\s+(\S+)\s+(\S+)"
            ),
            "ipv6 access-group",
        ),
        # NX / IOS
        (
            re.compile(
                r"(?i)^\s*ip\s+access-group\s+(\S+)\s+(\S+)"
            ),
            "ip access-group",
        ),
        (
            re.compile(
                r"(?i)^\s*ipv6\s+traffic-filter\s+(\S+)\s+(\S+)"
            ),
            "ipv6 traffic-filter",
        ),
        (
            re.compile(r"(?i)^\s*access-class\s+(\S+)\s+(\S+)"),
            "access-class",
        ),
        (
            re.compile(
                r"(?i)^\s*ip\s+port\s+access-group\s+(\S+)\s+(\S+)"
            ),
            "ip port access-group",
        ),
    ]
    current_iface: str | None = None
    current_line: str | None = None
    for raw in text.splitlines():
        iface = re.match(r"(?i)^\s*interface\s+(\S+)", raw)
        if iface:
            current_iface = iface.group(1)
            current_line = None
            continue
        line_cfg = re.match(r"(?i)^\s*line\s+(.+)$", raw)
        if line_cfg:
            current_line = "line " + line_cfg.group(1).strip()
            current_iface = None
            continue
        for pattern, kind in patterns:
            m = pattern.match(raw)
            if not m:
                continue
            name, direction = m.group(1), m.group(2)
            site = current_iface or current_line or "global"
            apps[name].append(f"{site} ({kind} {direction})")
    return dict(apps)


def annotate_policy_usage(
    neighbors: list[BgpNeighbor],
    route_policies: list[RoutePolicy],
    route_maps: list[RouteMap],
    prefix_sets: list[PrefixSet],
) -> None:
    """Fill used_by / referenced_by cross-links."""
    rpl_by_name = {p.name: p for p in route_policies}
    rm_by_name = {m.name: m for m in route_maps}
    ps_by_name = {p.name: p for p in prefix_sets}

    for p in route_policies:
        p.used_by = []
    for m in route_maps:
        m.used_by = []
    for ps in prefix_sets:
        ps.referenced_by = []

    for nbr in neighbors:
        label = f"bgp neighbor {nbr.peer}"
        if nbr.vrf:
            label += f" vrf {nbr.vrf}"
        if nbr.route_policy_in and nbr.route_policy_in in rpl_by_name:
            rpl_by_name[nbr.route_policy_in].used_by.append(f"{label} in")
        if nbr.route_policy_out and nbr.route_policy_out in rpl_by_name:
            rpl_by_name[nbr.route_policy_out].used_by.append(f"{label} out")
        if nbr.route_map_in and nbr.route_map_in in rm_by_name:
            rm_by_name[nbr.route_map_in].used_by.append(f"{label} in")
        if nbr.route_map_out and nbr.route_map_out in rm_by_name:
            rm_by_name[nbr.route_map_out].used_by.append(f"{label} out")

    for p in route_policies:
        for ps_name in p.prefix_sets:
            if ps_name in ps_by_name:
                ps_by_name[ps_name].referenced_by.append(f"route-policy {p.name}")
        for child in p.applies:
            if child in rpl_by_name:
                rpl_by_name[child].used_by.append(f"apply from {p.name}")


def attach_acl_applications(acls: list[Acl], text: str) -> None:
    apps = find_acl_applications(text)
    for acl in acls:
        acl.applied_on = apps.get(acl.name, [])