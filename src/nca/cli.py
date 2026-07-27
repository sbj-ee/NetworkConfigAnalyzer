"""Typer CLI entry point for Network Config Analyzer."""

from __future__ import annotations

import json
from enum import Enum
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from nca import __version__
from nca.ask import HELP_TEXT, ask
from nca.pipeline import build_device_from_path, load_config_text
from nca.redact import redact_text

app = typer.Typer(
    name="nca",
    help="Analyze Cisco IOS-XR and NX-OS configurations.",
    no_args_is_help=True,
)
console = Console()
err_console = Console(stderr=True)


class PlatformOption(str, Enum):
    auto = "auto"
    iosxr = "iosxr"
    nxos = "nxos"


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"nca {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Optional[bool] = typer.Option(
        None,
        "--version",
        "-V",
        callback=_version_callback,
        is_eager=True,
        help="Show version and exit.",
    ),
) -> None:
    """Network Config Analyzer CLI."""


@app.command("analyze")
def analyze_cmd(
    config: Path = typer.Argument(..., exists=True, readable=True, dir_okay=False),
    platform: PlatformOption = typer.Option(
        PlatformOption.auto, "--platform", "-p", help="Platform hint."
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit JSON report."),
) -> None:
    """Parse, redact secrets, and print an analysis report."""
    try:
        device = build_device_from_path(config, platform=platform.value)
    except ValueError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    if as_json:
        # Omit full redacted_text from default JSON to keep output focused;
        # include a truncated marker instead.
        payload = device.to_dict()
        payload["redacted_text"] = f"<{len(device.redacted_text)} chars redacted>"
        console.print_json(json.dumps(payload, indent=2))
        return

    _print_warnings(device)
    _print_report(device)


@app.command("ask")
def ask_cmd(
    config: Path = typer.Argument(..., exists=True, readable=True, dir_okay=False),
    question: str = typer.Argument(..., help="Structured question to ask."),
    platform: PlatformOption = typer.Option(
        PlatformOption.auto, "--platform", "-p", help="Platform hint."
    ),
) -> None:
    """Answer a structured question about the configuration."""
    try:
        device = build_device_from_path(config, platform=platform.value)
    except ValueError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    _print_warnings(device)
    answer = ask(device, question)
    console.print(answer)
    if answer.startswith("Unrecognized"):
        raise typer.Exit(code=1)


@app.command("redact")
def redact_cmd(
    config: Path = typer.Argument(..., exists=True, readable=True, dir_okay=False),
    output: Optional[Path] = typer.Option(
        None, "--output", "-o", help="Write redacted config to file."
    ),
) -> None:
    """Obfuscate secrets in a config file."""
    text = load_config_text(config)
    redacted = redact_text(text)
    if output:
        output.write_text(redacted, encoding="utf-8")
        console.print(f"Wrote redacted config to {output}")
    else:
        console.print(redacted, highlight=False)


@app.command("help-ask")
def help_ask_cmd() -> None:
    """Show supported ask query forms."""
    console.print(HELP_TEXT)


def _print_warnings(device) -> None:
    for warning in device.warnings:
        err_console.print(Panel.fit(f"[yellow]{warning}[/yellow]", title="Warning"))


def _print_report(device) -> None:
    title = device.hostname or Path(device.source_path or "config").name
    console.print(
        Panel.fit(
            f"[bold]{title}[/bold]\n"
            f"Platform: {device.platform.value}\n"
            f"Source: {device.source_path or '-'}\n"
            f"BGP AS: {device.bgp_as or '-'}",
            title="Device Summary",
        )
    )

    counts = device.inventory_counts()
    inv = Table(title="Inventory")
    inv.add_column("Item")
    inv.add_column("Count", justify="right")
    for key, value in counts.items():
        inv.add_row(key, str(value))
    if device.platform.value == "nxos" and device.features:
        inv.add_row("features", str(len(device.features)))
    console.print(inv)

    findings = Table(title="Findings")
    findings.add_column("Severity", style="bold")
    findings.add_column("Rule")
    findings.add_column("Title")
    findings.add_column("Detail")
    severity_style = {
        "critical": "bold red",
        "high": "red",
        "medium": "yellow",
        "low": "cyan",
        "info": "dim",
    }
    if not device.findings:
        findings.add_row("-", "-", "None", "No findings.")
    else:
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        for finding in sorted(
            device.findings, key=lambda f: order.get(f.severity.value, 9)
        ):
            findings.add_row(
                f"[{severity_style.get(finding.severity.value, 'white')}]"
                f"{finding.severity.value}[/]",
                finding.rule_id,
                finding.title,
                finding.detail,
            )
    console.print(findings)


if __name__ == "__main__":
    app()
