"""Platform-specific configuration parsers."""

from nca.models import DeviceConfig, Platform
from nca.parsers.iosxr import IosXrParser
from nca.parsers.nxos import NxosParser


def get_parser(platform: Platform):
    if platform == Platform.IOSXR:
        return IosXrParser()
    if platform == Platform.NXOS:
        return NxosParser()
    raise ValueError(
        f"Cannot parse platform '{platform.value}'. "
        "Specify --platform iosxr or --platform nxos."
    )


def parse_config(
    text: str, platform: Platform, source_path: str | None = None
) -> DeviceConfig:
    return get_parser(platform).parse(text, source_path=source_path)
