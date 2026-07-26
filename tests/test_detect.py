from nca.detect import detect_platform, resolve_platform
from nca.models import Platform


def test_detect_iosxr(iosxr_text):
    assert detect_platform(iosxr_text) == Platform.IOSXR


def test_detect_nxos(nxos_text):
    assert detect_platform(nxos_text) == Platform.NXOS


def test_resolve_explicit():
    assert resolve_platform("hostname x", "iosxr") == Platform.IOSXR
    assert resolve_platform("hostname x", "nxos") == Platform.NXOS


def test_resolve_unknown_raises():
    try:
        resolve_platform("hostname x", "junos")
        assert False, "expected ValueError"
    except ValueError as exc:
        assert "Unknown platform" in str(exc)
