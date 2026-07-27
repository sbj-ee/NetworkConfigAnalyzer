from nca.detect import detect_flat_config, detect_platform, resolve_platform
from nca.models import Platform


def test_detect_iosxr(iosxr_text):
    assert detect_platform(iosxr_text) == Platform.IOSXR


def test_detect_nxos(nxos_text):
    assert detect_platform(nxos_text) == Platform.NXOS


def test_detect_flat_config_true_for_formal_dump():
    lines = ["hostname TEST-RTR"]
    for i in (14, 17, 20, 21, 22, 23, 24, 25):
        lines.append(f"interface FourHundredGigE0/0/0/{i}")
        lines.append(f"interface FourHundredGigE0/0/0/{i} bundle id 14 mode active")
        lines.append(f"interface FourHundredGigE0/0/0/{i} mtu 9216")
    lines.append("router bgp 65000")
    lines.append("router bgp 65000 neighbor 10.0.0.2 remote-as 65000")
    text = "\n".join(lines)
    assert detect_flat_config(text) is True


def test_detect_flat_config_false_for_normal_configs(iosxr_text, nxos_text):
    assert detect_flat_config(iosxr_text) is False
    assert detect_flat_config(nxos_text) is False


def test_detect_flat_config_false_for_small_input():
    assert detect_flat_config("hostname x\ninterface Gi0/0/0/0 shutdown\n") is False


def test_resolve_explicit():
    assert resolve_platform("hostname x", "iosxr") == Platform.IOSXR
    assert resolve_platform("hostname x", "nxos") == Platform.NXOS


def test_resolve_unknown_raises():
    try:
        resolve_platform("hostname x", "junos")
        assert False, "expected ValueError"
    except ValueError as exc:
        assert "Unknown platform" in str(exc)
