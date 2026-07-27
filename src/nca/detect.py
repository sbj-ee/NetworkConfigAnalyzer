"""Heuristic platform detection for IOS-XR vs NX-OS."""

from __future__ import annotations

import re

from nca.models import Platform

_XR_MARKERS = [
    re.compile(r"(?i)\bRP/\d+"),
    re.compile(r"(?i)^\s*ipv4\s+access-list\s+\S+"),
    re.compile(r"(?i)^\s*prefix-set\s+\S+"),
    re.compile(r"(?i)^\s*route-policy\s+\S+"),
    re.compile(r"(?i)^\s*interface\s+Bundle-Ether\d+"),
    re.compile(r"(?i)^\s*vrf\s+\S+\s*$"),
    re.compile(r"(?i)^\s*address-family\s+ipv4\s+unicast\s*$"),
]

_NX_MARKERS = [
    re.compile(r"(?i)^\s*feature\s+\S+"),
    re.compile(r"(?i)^\s*vrf\s+context\s+\S+"),
    re.compile(r"(?i)^\s*vpc\s+domain\s+\d+"),
    re.compile(r"(?i)^\s*interface\s+port-channel\d+"),
    re.compile(r"(?i)^\s*ip\s+access-list\s+\S+"),
    re.compile(r"(?i)^\s*hardware\s+profile\b"),
    re.compile(r"(?i)^\s*nxos[:\s]", re.MULTILINE),
]


def detect_platform(text: str) -> Platform:
    """Return best-effort platform classification from config text."""
    xr_score = 0
    nx_score = 0
    for line in text.splitlines():
        for pattern in _XR_MARKERS:
            if pattern.search(line):
                xr_score += 1
                break
        for pattern in _NX_MARKERS:
            if pattern.search(line):
                nx_score += 1
                break

    # Strong NX signal: many feature lines
    feature_count = len(re.findall(r"(?im)^\s*feature\s+\S+", text))
    if feature_count >= 2:
        nx_score += feature_count

    if "vrf context" in text.lower():
        nx_score += 3
    if re.search(r"(?i)\bRP/\d+", text):
        xr_score += 3
    if re.search(r"(?im)^\s*route-policy\s+", text):
        xr_score += 2
    if re.search(r"(?im)^\s*prefix-set\s+", text):
        xr_score += 2

    if xr_score == 0 and nx_score == 0:
        return Platform.UNKNOWN
    if xr_score > nx_score:
        return Platform.IOSXR
    if nx_score > xr_score:
        return Platform.NXOS
    # Tie-breaker: prefer NX if feature/vrf context present, else XR
    if feature_count or "vrf context" in text.lower():
        return Platform.NXOS
    return Platform.IOSXR


def detect_flat_config(text: str) -> bool:
    """Detect "flat" grammar dumps (e.g. IOS-XR `show running-config formal`).

    That output repeats the full command path on every line instead of the
    normal indented parent/child block style, e.g.
    `interface FourHundredGigE0/0/0/14 bundle id 14 mode active` on one line
    rather than `bundle id 14 mode active` indented under `interface ...`.
    Parsing relies entirely on indentation to find child commands, so a flat
    dump silently yields empty inventories (no LAG members, BGP neighbor
    address-families, OSPF interfaces, ACL entries, etc.) instead of an error.
    """
    lines = [
        line
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith("!")
    ]
    if len(lines) < 20:
        return False

    indented = sum(1 for line in lines if line[:1] in (" ", "\t"))
    indented_ratio = indented / len(lines)

    flat_interface_hits = len(re.findall(r"(?im)^interface\s+\S+\s+\S+", text))
    flat_bgp_hits = len(re.findall(r"(?im)^router\s+bgp\s+\d+\s+\S+", text))

    return indented_ratio < 0.05 and (flat_interface_hits >= 2 or flat_bgp_hits >= 1)


def resolve_platform(text: str, platform: str = "auto") -> Platform:
    """Resolve CLI platform option to a Platform enum."""
    key = platform.strip().lower()
    if key in {"auto", ""}:
        return detect_platform(text)
    if key in {"iosxr", "ios-xr", "xr"}:
        return Platform.IOSXR
    if key in {"nxos", "nx-os", "nx"}:
        return Platform.NXOS
    raise ValueError(f"Unknown platform '{platform}'. Use auto, iosxr, or nxos.")
