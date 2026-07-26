"""Bundle-Ether / port-channel inventory builder."""

from __future__ import annotations

import re
from collections import defaultdict

from nca.models import Interface, LagBundle

_BUNDLE = re.compile(r"(?i)^Bundle-Ether(\d+)$")
_PO = re.compile(r"(?i)^port-channel(\d+)$")


def build_lags(interfaces: list[Interface]) -> list[LagBundle]:
    """Correlate LAG interfaces with their member links."""
    by_name = {i.name: i for i in interfaces}
    members_of: dict[str, list[Interface]] = defaultdict(list)

    for iface in interfaces:
        if iface.bundle and not iface.is_lag:
            # Normalize target name
            target = _normalize_lag_name(iface.bundle)
            members_of[target].append(iface)

    lag_names: set[str] = set()
    for iface in interfaces:
        if iface.is_lag:
            lag_names.add(_normalize_lag_name(iface.name))
    lag_names.update(members_of.keys())

    lags: list[LagBundle] = []
    for name in sorted(lag_names, key=_lag_sort_key):
        iface = by_name.get(name)
        # Also try original-case lookup
        if iface is None:
            for candidate in by_name:
                if candidate.lower() == name.lower():
                    iface = by_name[candidate]
                    name = candidate
                    break

        members = members_of.get(name, [])
        # fuzzy key match
        if not members:
            for key, vals in members_of.items():
                if key.lower() == name.lower():
                    members = vals
                    break

        modes = {m.name: m.bundle_mode for m in members}
        mode_values = {m for m in modes.values() if m}
        lacp_mode = None
        if mode_values:
            lacp_mode = sorted(mode_values)[0] if len(mode_values) == 1 else "mixed"

        lag_type = "bundle-ether" if _BUNDLE.match(name) else "port-channel"
        min_links = None
        if iface:
            # min links may be stored nowhere yet — parsed into description? skip
            pass

        lags.append(
            LagBundle(
                name=name if iface else name,
                lag_type=lag_type,
                description=iface.description if iface else None,
                vrf=iface.vrf if iface else None,
                ipv4=list(iface.ipv4) if iface else [],
                ipv6=list(iface.ipv6) if iface else [],
                shutdown=iface.shutdown if iface else False,
                members=[m.name for m in members],
                member_modes=modes,
                min_links=min_links,
                lacp_mode=lacp_mode,
                mtu=iface.mtu if iface else None,
                switchport_mode=iface.switchport_mode if iface else None,
                line=iface.line if iface else None,
            )
        )
    return lags


def parse_bundle_fields(obj) -> tuple[str | None, str | None, str | None]:
    """
    Return (bundle_name, bundle_mode, lacp_period) from an interface object.
    """
    from nca.parsers.base import child_value

    # XR: bundle id 10 mode active
    bundle_line = None
    for child in obj.children:
        m = re.match(
            r"(?i)^\s*bundle\s+id\s+(\d+)(?:\s+mode\s+(\S+))?", child.text
        )
        if m:
            mode = m.group(2).lower() if m.group(2) else None
            return f"Bundle-Ether{m.group(1)}", mode, None
        m = re.match(
            r"(?i)^\s*channel-group\s+(\d+)(?:\s+mode\s+(\S+))?", child.text
        )
        if m:
            mode = m.group(2).lower() if m.group(2) else None
            return f"port-channel{m.group(1)}", mode, None

    lacp = child_value(obj, r"(?i)^\s*lacp\s+period\s+(\S+)")
    return None, None, lacp


def parse_lag_min_links(obj) -> str | None:
    from nca.parsers.base import child_value

    # XR: bundle minimum-active links N
    for child in obj.children:
        m = re.match(
            r"(?i)^\s*bundle\s+minimum-active\s+links\s+(\d+)", child.text
        )
        if m:
            return m.group(1)
        m = re.match(r"(?i)^\s*lacp\s+min-links\s+(\d+)", child.text)
        if m:
            return m.group(1)
    return child_value(obj, r"(?i)^\s*minimum-links\s+(\d+)")


def attach_min_links(lags: list[LagBundle], interfaces: list[Interface], parse) -> None:
    """Fill min_links from LAG interface config objects."""
    from nca.parsers.base import child_value, is_top_level_interface

    by_name = {i.name.lower(): i for i in interfaces}
    for obj in parse.find_objects(r"(?i)^\s*interface\s+\S+"):
        if not is_top_level_interface(obj):
            continue
        parts = obj.text.split()
        if len(parts) < 2:
            continue
        name = parts[1]
        if not (_BUNDLE.match(name) or _PO.match(name)):
            continue
        min_links = parse_lag_min_links(obj)
        for lag in lags:
            if lag.name.lower() != name.lower():
                continue
            if min_links is not None:
                lag.min_links = min_links
            mtu = child_value(obj, r"(?i)^\s*mtu\s+(\S+)")
            if mtu:
                lag.mtu = mtu
                if name.lower() in by_name:
                    by_name[name.lower()].mtu = mtu


def _normalize_lag_name(name: str) -> str:
    m = re.match(r"(?i)^bundle-ether(\d+)$", name)
    if m:
        return f"Bundle-Ether{m.group(1)}"
    m = re.match(r"(?i)^port-channel(\d+)$", name)
    if m:
        return f"port-channel{m.group(1)}"
    m = re.match(r"(?i)^Po(\d+)$", name)
    if m:
        return f"port-channel{m.group(1)}"
    return name


def _lag_sort_key(name: str) -> tuple[str, int]:
    m = re.match(r"(?i)^(Bundle-Ether|port-channel)(\d+)$", name)
    if m:
        return m.group(1).lower(), int(m.group(2))
    return name.lower(), 0
