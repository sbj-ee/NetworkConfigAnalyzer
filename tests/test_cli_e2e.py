import json

from typer.testing import CliRunner

from nca.cli import app
from nca.pipeline import build_device_from_path
from nca.redact import contains_plaintext_secrets

runner = CliRunner()


def test_analyze_iosxr_no_secret_leak(iosxr_path, iosxr_text):
    result = runner.invoke(app, ["analyze", str(iosxr_path)])
    assert result.exit_code == 0, result.output
    assert "xr-pe1" in result.output
    assert "Findings" in result.output
    for secret in [
        "SuperSecretHash",
        "EnableSecretValue",
        "BGPNeighborSecret",
        "VrfPeerSecret",
        "TacacsKeyValue",
        "fakekeymaterial",
    ]:
        assert secret not in result.output
    device = build_device_from_path(iosxr_path)
    assert not contains_plaintext_secrets(device.redacted_text)


def test_analyze_json(nxos_path):
    result = runner.invoke(app, ["analyze", str(nxos_path), "--json"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert data["hostname"] == "nx-leaf1"
    assert data["platform"] == "nxos"
    assert len(data["interfaces"]) >= 1
    assert len(data["findings"]) >= 1
    assert "NxAdminSecret" not in result.output
    assert "NxBgpSecret" not in result.output


def test_ask_cli(iosxr_path):
    result = runner.invoke(
        app, ["ask", str(iosxr_path), "list interfaces in VRF CUST-A"]
    )
    assert result.exit_code == 0, result.output
    assert "Bundle-Ether10" in result.output


def test_redact_cli(tmp_path, iosxr_path):
    out = tmp_path / "redacted.txt"
    result = runner.invoke(app, ["redact", str(iosxr_path), "-o", str(out)])
    assert result.exit_code == 0, result.output
    text = out.read_text(encoding="utf-8")
    assert "hostname xr-pe1" in text
    assert "SuperSecretHash" not in text
    assert "<REDACTED:" in text
