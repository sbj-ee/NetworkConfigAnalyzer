"""Parser protocol and shared helpers."""

from __future__ import annotations

import re
from typing import Protocol

from ciscoconfparse2 import CiscoConfParse

from nca.models import DeviceConfig, Platform


class ConfigParser(Protocol):
    platform: Platform

    def parse(self, text: str, source_path: str | None = None) -> DeviceConfig:
        ...


def make_parse(text: str) -> CiscoConfParse:
    """Build a CiscoConfParse from in-memory redacted text."""
    lines = text.splitlines()
    return CiscoConfParse(lines, syntax="ios", factory=False)


def hostname_from_text(text: str) -> str | None:
    match = re.search(r"(?im)^\s*hostname\s+(\S+)", text)
    return match.group(1) if match else None


def line_has_child(obj, pattern: str) -> bool:
    regex = re.compile(pattern, re.IGNORECASE)
    return any(regex.search(child.text) for child in obj.children)


def child_value(obj, pattern: str, group: int = 1) -> str | None:
    regex = re.compile(pattern, re.IGNORECASE)
    for child in obj.children:
        match = regex.search(child.text)
        if match:
            return match.group(group)
    return None


def child_values(obj, pattern: str, group: int = 1) -> list[str]:
    regex = re.compile(pattern, re.IGNORECASE)
    values: list[str] = []
    for child in obj.children:
        match = regex.search(child.text)
        if match:
            values.append(match.group(group))
    return values


def presence_flags(text: str) -> tuple[bool, bool, bool, int]:
    has_ntp = bool(re.search(r"(?im)^\s*ntp\s+", text))
    has_snmp = bool(re.search(r"(?im)^\s*snmp-server\s+", text))
    has_aaa = bool(re.search(r"(?im)^\s*aaa\s+", text))
    communities = len(re.findall(r"(?im)^\s*snmp-server\s+community\s+", text))
    return has_ntp, has_snmp, has_aaa, communities


def is_top_level_interface(obj) -> bool:
    """True for device interfaces, false for OSPF/BGP nested interface stanzas."""
    text = obj.text or ""
    if not re.match(r"(?i)^\s*interface\s+\S+", text):
        return False
    # Nested under router/area/vrf/address-family etc.
    parent = getattr(obj, "parent", None)
    parent_text = (getattr(parent, "text", None) or "").strip()
    if parent_text and re.match(
        r"(?i)^(router|area|vrf|address-family|policy-map|class-map|l2vpn|"
        r"neighbor|template)\b",
        parent_text,
    ):
        return False
    # Prefer unindented (root) interface lines when present
    indent = len(text) - len(text.lstrip(" \t"))
    if indent > 0 and parent_text:
        return False
    return True
