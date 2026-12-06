"""Zenmap-style Rich Terminal UI renderer (clear Russian human-friendly presentation)."""

from __future__ import annotations

from pathlib import Path

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from nsm.core.config import AppConfig
from nsm.core.models import Severity
from nsm.scanner.engine import (
    GhostScanner,
    ScanResult,
    diff_scan_payloads,
    export_scan_dossier,
    render_topology_ascii,
)
from nsm.scanner.inspector import detect_local_lan_target
from nsm.scanner.profiles import SCAN_PROFILES, severity_ru
from nsm.storage.database import LocalDatabase

GHOST_BANNER = r"""
   ██████╗ ██╗  ██╗ ██████╗ ███████╗████████╗    ████████╗ ██████╗  ██████╗ ██╗
  ██╔════╝ ██║  ██║██╔═══██╗██╔════╝╚══██╔══╝    ╚══██╔══╝██╔═══██╗██╔═══██╗██║
  ██║  ███╗███████║██║   ██║███████╗   ██║          ██║   ██║   ██║██║   ██║██║
  ██║   ██║██╔══██║██║   ██║╚════██║   ██║          ██║   ██║   ██║██║   ██║██║
  ╚██████╔╝██║  ██║╚██████╔╝███████║   ██║          ██║   ╚██████╔╝╚██████╔╝███████╗
   ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝   ╚═╝          ╚═╝    ╚═════╝  ╚═════╝ ╚══════╝
"""

RISK_STYLES = {
    Severity.INFO: "green3",
    Severity.LOW: "sky_blue2",
    Severity.MEDIUM: "yellow3",
    Severity.HIGH: "dark_orange",
    Severity.CRITICAL: "bold red1",
}


def render_scan_result(
    result: ScanResult,
    console: Console | None = None,
    diff_info: dict | None = None,
) -> None:
    """Render a clear, human-friendly Zenmap-style terminal dashboard in Russian."""
    c = console or Console()

    header_text = Text(GHOST_BANNER.strip("\n"), style="bold grey93")
    c.print(
        Panel(
            header_text,
            title="[bold white]◈ GHOST TOOL // SILENT WATCH[/]",
            subtitle="[grey62]OVERWATCH · CH 141 · ПРОВЕРКА БЕЗОПАСНОСТИ СЕТИ И ПОРТОВ[/]",
            border_style="grey50",
            box=box.ROUNDED,
            padding=(0, 2),
        )
    )

    meta = Table.grid(expand=True)
    meta.add_column(style="grey62", width=16)
    meta.add_column(style="bold grey93")
    meta.add_column(style="grey62", width=16)
    meta.add_column(style="sky_blue2")
    meta.add_row("Цель проверки:", result.target, "Режим:", result.profile_name)
    meta.add_row(
        "Найдено:",
        f"устройств: {len(result.hosts)} · открытых портов: {result.total_open_ports}",
        "Время скана:",
        f"{result.duration_sec:.2f} сек ({result.engine_used})",
    )
    c.print(Panel(meta, border_style="grey42", box=box.ROUNDED, title="[grey85]Сводка проверки[/]"))

    ports_table = Table(
        title="[bold white]Открытые порты и понятный разбор рисков[/]",
        box=box.SIMPLE_HEAVY,
        border_style="grey42",
        header_style="bold grey93",
        expand=True,
    )
    ports_table.add_column("Устройство", style="bold white")
    ports_table.add_column("Защита", justify="center", width=9)
    ports_table.add_column("Порт", justify="right", style="sky_blue2", width=9)
    ports_table.add_column("Что за служба", style="grey89", width=22)
    ports_table.add_column("Опасность", justify="center", width=13)
    ports_table.add_column("Простыми словами: что делать", style="grey85")

    for host in result.hosts:
        h_label = f"{host.hostname}\n[grey62]{host.ip}[/]" if host.hostname else host.ip
        score_style = (
            "bold red1" if host.security_score < 55 else ("yellow3" if host.security_score < 85 else "bold green3")
        )
        score_str = f"[{score_style}]{host.security_score}/100[/]"
        if not host.ports:
            ports_table.add_row(
                h_label,
                score_str,
                "-",
                "нет открытых",
                "[green3]Норма[/]",
                "Ни одного открытого порта не найдено — устройство тихое.",
            )
            continue
        for idx, pf in enumerate(host.ports):
            r_style = RISK_STYLES[pf.risk]
            svc_display = f"{pf.service}\n[grey58]{pf.banner}[/]" if pf.banner else pf.service
            ports_table.add_row(
                h_label if idx == 0 else "",
                score_str if idx == 0 else "",
                f"{pf.port}/{pf.protocol.lower()}",
                svc_display,
                f"[{r_style}]{severity_ru(pf.risk)}[/]",
                pf.remediation,
            )

    c.print(ports_table)

    c.print(
        Panel(
            render_topology_ascii(result),
            title="[bold white]Карта сети (Network Topology)[/]",
            border_style="grey46",
            box=box.ROUNDED,
            style="grey89",
        )
    )

    if diff_info is not None:
        diff_lines: list[str] = []
        if not diff_info["has_changes"]:
            diff_lines.append("[bold green3]✓ С прошлой проверки ничего не изменилось — новых открытых портов нет.[/]")
        else:
            for ip in diff_info["new_hosts"]:
                diff_lines.append(f"[sky_blue2]+ Появилось новое устройство:[/] {ip}")
            for hc in diff_info["host_changes"]:
                diff_lines.append(
                    f"[bold white]{hc['ip']}[/] Защита: {hc['prev_score']} → {hc['curr_score']} ({hc['score_delta']:+d})"
                )
                for op in hc["opened"]:
                    diff_lines.append(f"  [bold red1]+ ОТКРЫЛСЯ ПОРТ {op['port']}/{op['protocol']}[/] ({op['service']})")
                for cp in hc["closed"]:
                    diff_lines.append(f"  [green3]- ЗАКРЫТ ПОРТ {cp['port']}/{cp['protocol']}[/] ({cp['service']})")
        c.print(
            Panel(
                "\n".join(diff_lines),
                title="[bold white]Было / Стало (сравнение с прошлым сканом)[/]",
                border_style="grey42",
                box=box.ROUNDED,
            )
        )


def run_rich_scan(
    target: str,
    profile_id: str = "quick",
    *,
    use_nmap: bool = False,
    export_dir: str = "",
) -> int:
    """Execute a scan and render the Zenmap-style Rich dashboard in the terminal."""
    console = Console()
    resolved_target = target.strip()
    if resolved_target.lower() in ("lan", "auto"):
        local_ip, resolved_target = detect_local_lan_target()
        console.print(f"[grey62]Определён твой IP {local_ip} → проверяем сеть[/] [sky_blue2]{resolved_target}[/]")

    scanner = GhostScanner()
    console.print(
        f"[bold grey93]◈ Ghost Tool[/] [grey62]запускает режим[/] "
        f"[bold white]{SCAN_PROFILES.get(profile_id, SCAN_PROFILES['quick']).name}[/] "
        f"[grey62]для[/] [sky_blue2]{resolved_target}[/]..."
    )
    result = scanner.scan_sync(
        resolved_target, profile_id, use_nmap_if_available=use_nmap
    )

    diff_info = None
    try:
        db = LocalDatabase(AppConfig().db_path)
        try:
            db.save_scan_history(result.to_dict())
            hist = db.get_scan_history(target=result.target, limit=2)
            if len(hist) >= 2:
                diff_info = diff_scan_payloads(hist[1]["payload"], hist[0]["payload"])
        finally:
            db.close()
    except OSError:
        pass

    render_scan_result(result, console=console, diff_info=diff_info)

    if export_dir:
        out_target = Path(export_dir)
        if out_target.suffix.lower() in (".json", ".csv", ".md"):
            paths = export_scan_dossier(result, out_target.parent, base_name=out_target.stem)
        else:
            paths = export_scan_dossier(result, out_target)
        console.print(
            f"[sky_blue2]Отчёт сохранён: {paths['md'].name}, {paths['csv'].name}, {paths['json'].name}[/]"
        )
    return 0
