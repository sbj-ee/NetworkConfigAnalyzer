from nca.pipeline import build_device


def test_build_device_no_warning_for_normal_config(iosxr_text):
    device = build_device(iosxr_text, platform="iosxr")
    assert device.warnings == []


def test_build_device_warns_on_flat_config():
    lines = ["hostname TEST-RTR"]
    for i in (14, 17, 20, 21, 22, 23, 24, 25):
        lines.append(f"interface FourHundredGigE0/0/0/{i}")
        lines.append(f"interface FourHundredGigE0/0/0/{i} bundle id 14 mode active")
        lines.append(f"interface FourHundredGigE0/0/0/{i} mtu 9216")
    lines.append("router bgp 65000")
    lines.append("router bgp 65000 neighbor 10.0.0.2 remote-as 65000")
    text = "\n".join(lines)

    device = build_device(text, platform="iosxr")

    assert len(device.warnings) == 1
    assert "flat/formal dump" in device.warnings[0]
