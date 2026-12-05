"""Zenmap-style Rich Terminal UI renderer & interactive fallback (ghostly white smoke aesthetic)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from nsm.core.models import Severity
from nsm.scanner.engine import (
    GhostScanner,
    ScanResult,
    build_command_preview,
    render_topology_ascii,
)
from nsm.scanner.profiles import SCAN_PROFILES

GHOST_BANNER = r"""
   ██████╗ ██╗  ██╗ ██████╗ ███████╗████████╗    ████████╗ ██████╗  ██████╗ ██╗
  ██╔════╝ ██║  ██║██╔═══██╗██╔════╝╚══██╔══╝    ╚══██╔══╝██╔═══██╗██╔═══██╗██║
  ██║  ███╗███████║██║   ██║███████╗   ██║          ██║   ██║   ██║██║   ██║██║
  ██║   ██║██╔══██║██║   ██║╚════██║   ██║          ██║   ██║   ██║██║   ██║██║
  ╚██████╔╝██║  ██║╚██████╔╝███████║   ██║          ██║   ╚██████╔╝╚██████╔╝███████╗
   ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝   ╚═╝          ╚═╝    ╚═════╝  ╚═════╝ ╚══════╝
"""

RISK_STYLES = {
    Severity.INFO: "grey70",
    Severity.LOW: "sky_blue2",
    Severity.MEDIUM: "yellow3",
    Severity.HIGH: "dark_orange",
    Severity.CRITICAL: "bold red1",
}


def render_scan_result(result: ScanResult, console: Console | None = None) -> None:
    """Render a full Zenmap-style terminal dashboard for a completed ScanResult."""
    c = console or Console()

    # Header banner
    header_text = Text(GHOST_BANNER.strip("\n"), style="bold grey93")
    c.print(
        Panel(
            header_text,
            title="[bold white]◈ GHOST TOOL // SILENT WATCH[/]",
            subtitle="[grey62]OVERWATCH · CH 141 · ZENMAP-GRADE TERMINAL RECON[/]",
            border_style="grey50",
            box=box.ROUNDED,
            padding=(0, 2),
        )
    )

    # Zenmap-style Command & Summary Bar
    meta = Table.grid(expand=True)
    meta.add_column(style="grey62", width=12)
    meta.add_column(style="bold grey93")
    meta.add_column(style="grey62", width=12)
    meta.add_column(style="sky_blue2")
    meta.add_row("Target:", result.target, "Profile:", result.profile_name)
    meta.add_row("Command:", result.command_display, "Engine:", result.engine_used)
    meta.add_row(
        "Summary:",
        f"{len(result.hosts)} host(s) · {result.total_open_ports} open port(s)",
        "Duration:",
        f"{result.duration_sec:.2f}s",
    )
    c.print(Panel(meta, border_style="grey42", box=box.ROUNDED, title="[grey85]Scan Profile[/]"))

    # Hosts & Ports Table
    ports_table = Table(
        title="[bold white]Ports / Hosts & Defensive Risk Audit[/]",
        box=box.SIMPLE_HEAVY,
        border_style="grey42",
        header_style="bold grey93",
        expand=True,
    )
    ports_table.add_column("Host", style="bold white")
    ports_table.add_column("Score", justify="center", width=8)
    ports_table.add_column("Port", justify="right", style="sky_blue2", width=7)
    ports_table.add_column("Service", style="grey89", width=15)
    ports_table.add_column("Banner / Version", style="grey70")
    ports_table.add_column("Risk", justify="center", width=10)
    ports_table.add_column("Hardening Hint", style="grey78")

    for host in result.hosts:
        h_label = f"{host.hostname}\n[grey62]{host.ip}[/]" if host.hostname else host.ip
        score_style = (
            "bold red1" if host.security_score < 50 else ("yellow3" if host.security_score < 80 else "bold grey93")
        )
        score_str = f"[{score_style}]{host.security_score}/100[/]"
        if not host.ports:
            ports_table.add_row(h_label, score_str, "-", "none", "No exposed ports", "[grey62]INFO[/]", "Host quiet.")
            continue
        for idx, pf in enumerate(host.ports):
            r_style = RISK_STYLES[pf.risk]
            ports_table.add_row(
                h_label if idx == 0 else "",
                score_str if idx == 0 else "",
                f"{pf.port}/{pf.protocol.lower()}",
                pf.service,
                pf.banner or "-",
                f"[{r_style}]{pf.risk.value}[/]",
                pf.remediation,
            )

    c.print(ports_table)

    # Topology Panel
    c.print(
        Panel(
            render_topology_ascii(result),
            title="[bold white]Network Topology[/]",
            border_style="grey46",
            box=box.ROUNDED,
            style="grey89",
        )
    )


def run_rich_scan(
    target: str,
    profile_id: str = "quick",
    *,
    use_nmap: bool = False,
    export_json: str = "",
) -> int:
    """Execute a scan and render the Zenmap-style Rich dashboard in the terminal."""
    console = Console()
    scanner = GhostScanner()
    console.print(
        f"[bold grey93]◈ Ghost Tool[/] [grey62]launching[/] "
        f"[bold white]{SCAN_PROFILES.get(profile_id, SCAN_PROFILES['quick']).name}[/] "
        f"[grey62]on[/] [sky_blue2]{target}[/]..."
    )
    result = scanner.scan_sync(
        target, profile_id, use_nmap_if_available=use_nmap
    )
    render_scan_result(result, console=console)

    if export_json:
        out = Path(export_json)
        out.write_text(json.dumps(result.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
        console.print(f"[sky_blue2]Saved scan report to {out}[/]")
    return 0
