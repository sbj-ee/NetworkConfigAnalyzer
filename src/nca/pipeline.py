"""Shared load → redact → detect → parse → analyze pipeline."""

from __future__ import annotations

from pathlib import Path

from nca.analyze import analyze
from nca.detect import detect_flat_config, resolve_platform
from nca.models import DeviceConfig, Platform
from nca.parsers import parse_config
from nca.redact import redact_text

FLAT_CONFIG_WARNING = (
    "This config looks like a flat/formal dump (e.g. IOS-XR "
    "'show running-config formal') rather than the normal indented "
    "'show running-config' output. Parsing relies on indentation to find "
    "child commands, so inventories (LAG members, BGP neighbor details, "
    "OSPF interfaces, ACL entries, etc.) may come back empty. Re-collect "
    "with plain 'show running-config' / 'show run' if results look sparse."
)


def load_config_text(path: str | Path) -> str:
    return Path(path).read_text(encoding="utf-8", errors="replace")


def build_device(
    text: str,
    *,
    platform: str = "auto",
    source_path: str | None = None,
    run_analysis: bool = True,
) -> DeviceConfig:
    redacted = redact_text(text)
    resolved = resolve_platform(redacted, platform)
    if resolved == Platform.UNKNOWN:
        raise ValueError(
            "Could not detect platform. Pass --platform iosxr or --platform nxos."
        )
    device = parse_config(redacted, resolved, source_path=source_path)
    if detect_flat_config(redacted):
        device.warnings.append(FLAT_CONFIG_WARNING)
    if run_analysis:
        analyze(device)
    return device


def build_device_from_path(
    path: str | Path,
    *,
    platform: str = "auto",
    run_analysis: bool = True,
) -> DeviceConfig:
    path = Path(path)
    text = load_config_text(path)
    return build_device(
        text,
        platform=platform,
        source_path=str(path),
        run_analysis=run_analysis,
    )
