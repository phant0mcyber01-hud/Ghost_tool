"""Ghost Tool — Zenmap-Style Terminal UI built with Textual."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    Input,
    Label,
    ListItem,
    ListView,
    RichLog,
    Select,
    Static,
    TabbedContent,
    TabPane,
)

from nsm.core.config import AppConfig
from nsm.core.models import Severity
from nsm.scanner.engine import (
    GhostScanner,
    HostScanResult,
    ScanResult,
    build_command_preview,
    render_topology_ascii,
)
from nsm.scanner.profiles import SCAN_PROFILES
from nsm.service.monitor_service import MonitorService


def _risk_markup(sev: Severity) -> str:
    colors = {
        Severity.INFO: "#94a3b8",
        Severity.LOW: "#60a5fa",
        Severity.MEDIUM: "#f59e0b",
        Severity.HIGH: "#fb923c",
        Severity.CRITICAL: "#ef4444",
    }
    c = colors[sev]
    return f"[bold {c}]{sev.value}[/]"


class GhostToolTUI(App):
    """Zenmap-grade terminal interface for Ghost Tool with ghostly white smoke styling."""

    CSS_PATH = "ghost.tcss"
    TITLE = "GHOST TOOL // SILENT WATCH"
    BINDINGS = [
        Binding("f5", "run_scan", "Scan", show=True),
        Binding("f6", "run_demo_recon", "Demo Recon", show=True),
        Binding("ctrl+e", "export_scan", "Export JSON", show=True),
        Binding("ctrl+r", "refresh_nsm", "Refresh NSM", show=True),
        Binding("ctrl+q", "quit", "Quit", show=True),
    ]

    def __init__(self, demo_mode: bool = False, initial_target: str = "127.0.0.1") -> None:
        super().__init__()
        self.demo_mode = demo_mode
        self.initial_target = initial_target
        self.scanner = GhostScanner()
        self.service = MonitorService(config=AppConfig(demo_mode=demo_mode))
        self.last_result: ScanResult | None = None
        self._scanning = False
        self._host_index_map: list[HostScanResult] = []

    def compose(self) -> ComposeResult:
        with Horizontal(id="ghost-banner"):
            yield Static(
                "[bold #f8fafc]◈ GHOST TOOL[/]  [#94a3b8]Zenmap-Grade Defensive Scanner & NSM[/]",
                id="banner-title",
            )
            yield Static("OVERWATCH · CH 141", id="banner-tag")

        with Horizontal(id="toolbar-row"):
            yield Label("Target:")
            yield Input(
                value=self.initial_target,
                placeholder="127.0.0.1 or 192.168.1.0/24",
                id="target-input",
            )
            yield Label("Profile:")
            options = [(p.name, p.profile_id) for p in SCAN_PROFILES.values()]
            default_profile = "demo" if self.demo_mode else "quick"
            yield Select(options, value=default_profile, id="profile-select")
            yield Button("▶ SCAN", id="scan-btn")
            yield Button("Export", id="export-btn")

        with Horizontal(id="cmd-row"):
            yield Static("Command:", id="cmd-label")
            yield Static(
                build_command_preview(
                    self.initial_target,
                    "demo" if self.demo_mode else "quick",
                ),
                id="cmd-preview",
            )

        with Horizontal(id="main-split"):
            with Vertical(id="hosts-pane"):
                yield Static("HOSTS (0)", id="hosts-title")
                yield ListView(id="hosts-list")

            with Vertical(id="workspace-pane"):
                with TabbedContent(initial="tab-output"):
                    with TabPane("Scan Output", id="tab-output"):
                        yield RichLog(id="scan-log", highlight=True, markup=True)
                    with TabPane("Ports / Hosts", id="tab-ports"):
                        yield DataTable(id="ports-table", zebra_stripes=True)
                    with TabPane("Topology", id="tab-topology"):
                        yield Static(
                            "Run a scan (F5) or Demo Recon (F6) to build the tactical topology map.",
                            id="topology-view",
                        )
                    with TabPane("Host Details", id="tab-details"):
                        yield Static(
                            "Select a host in the left panel to inspect its security posture and hardening hints.",
                            id="host-details-view",
                        )
                    with TabPane("NSM Watch", id="tab-nsm"):
                        yield Static("", id="nsm-summary-view")

        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#ports-table", DataTable)
        table.add_columns("Host", "Port", "Proto", "State", "Service", "Banner", "Risk", "Remediation")
        table.cursor_type = "row"

        log = self.query_one("#scan-log", RichLog)
        log.write("[bold #f8fafc]◈ GHOST TOOL — SILENT WATCH INITIALIZED[/]")
        log.write("[#94a3b8]Authorized local/defensive network inspection only. Press F5 to Scan or F6 for Demo Recon.[/]")

        self._refresh_nsm_tab()
        self.set_interval(3.0, self._refresh_nsm_tab)

        if self.demo_mode:
            self.action_run_demo_recon()

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "target-input":
            self._update_command_preview()

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "profile-select":
            self._update_command_preview()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "scan-btn":
            self.action_run_scan()
        elif event.button.id == "export-btn":
            self.action_export_scan()

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        idx = event.list_view.index
        if idx is not None and 0 <= idx < len(self._host_index_map):
            self._show_host_details(self._host_index_map[idx])

    def _update_command_preview(self) -> None:
        target = self.query_one("#target-input", Input).value
        profile_val = self.query_one("#profile-select", Select).value
        profile_id = str(profile_val) if profile_val is not None else "quick"
        preview = build_command_preview(target, profile_id)
        self.query_one("#cmd-preview", Static).update(preview)

    def action_run_scan(self) -> None:
        if self._scanning:
            return
        target = self.query_one("#target-input", Input).value.strip() or "127.0.0.1"
        profile_val = self.query_one("#profile-select", Select).value
        profile_id = str(profile_val) if profile_val is not None else "quick"
        self.run_worker(self._execute_scan(target, profile_id), exclusive=True)

    def action_run_demo_recon(self) -> None:
        if self._scanning:
            return
        self.query_one("#profile-select", Select).value = "demo"
        self._update_command_preview()
        self.run_worker(self._execute_scan("192.168.1.0/24", "demo"), exclusive=True)

    async def _execute_scan(self, target: str, profile_id: str) -> None:
        self._scanning = True
        btn = self.query_one("#scan-btn", Button)
        btn.label = "⏳ SCANNING..."
        log = self.query_one("#scan-log", RichLog)
        log.write("")
        log.write("[bold #e2e8f0]────────────────────────────────────────────────────────────[/]")

        def on_log(line: str) -> None:
            if "[CRITICAL]" in line:
                log.write(f"[bold #ef4444]{line}[/]")
            elif "[HIGH" in line:
                log.write(f"[#fb923c]{line}[/]")
            elif "OPEN" in line:
                log.write(f"[#e2e8f0]{line}[/]")
            elif line.startswith("[DONE]"):
                log.write(f"[bold #60a5fa]{line}[/]")
            else:
                log.write(f"[#94a3b8]{line}[/]")

        try:
            result = await self.scanner.scan(target, profile_id, on_log=on_log)
            self.last_result = result
            self._populate_results(result)
        finally:
            self._scanning = False
            btn.label = "▶ SCAN"

    def _populate_results(self, result: ScanResult) -> None:
        # 1. Populate left Hosts list
        hosts_list = self.query_one("#hosts-list", ListView)
        hosts_list.clear()
        self._host_index_map = list(result.hosts)
        self.query_one("#hosts-title", Static).update(f"HOSTS ({len(result.hosts)})")

        for host in result.hosts:
            dot_color = {
                Severity.INFO: "#94a3b8",
                Severity.LOW: "#60a5fa",
                Severity.MEDIUM: "#f59e0b",
                Severity.HIGH: "#fb923c",
                Severity.CRITICAL: "#ef4444",
            }[host.highest_risk]
            label = host.hostname or host.ip
            hosts_list.append(
                ListItem(
                    Label(
                        f"[{dot_color}]●[/] [bold]{label}[/]\n"
                        f"  [#94a3b8]{host.ip} · {len(host.ports)} ports · {host.security_score}/100[/]"
                    )
                )
            )

        # 2. Populate Ports / Hosts table
        table = self.query_one("#ports-table", DataTable)
        table.clear()
        for host in result.hosts:
            host_label = host.hostname or host.ip
            for p in host.ports:
                table.add_row(
                    host_label,
                    str(p.port),
                    p.protocol,
                    p.state,
                    p.service,
                    p.banner or "-",
                    p.risk.value,
                    p.remediation,
                )

        # 3. Populate Topology
        topo = render_topology_ascii(result)
        self.query_one("#topology-view", Static).update(topo)

        # 4. Show first host details
        if result.hosts:
            self._show_host_details(result.hosts[0])

    def _show_host_details(self, host: HostScanResult) -> None:
        bar_filled = host.security_score // 5
        bar = "█" * bar_filled + "░" * (20 - bar_filled)
        lines = [
            f"[bold #f8fafc]HOST DOSSIER — {host.hostname or host.ip}[/]",
            f"[#94a3b8]IP Address:[/]      {host.ip}",
            f"[#94a3b8]Status:[/]          {host.status.upper()}   |   Latency: {host.latency_ms:.1f} ms",
            f"[#94a3b8]OS Fingerprint:[/]  {host.os_hint}",
            f"[#94a3b8]Security Score:[/]  [bold]{host.security_score}/100[/]  [{bar}]",
            f"[#94a3b8]Highest Risk:[/]    {_risk_markup(host.highest_risk)}",
            "",
            "[bold #e2e8f0]OPEN PORTS & HARDENING CHECKLIST[/]",
        ]
        if not host.ports:
            lines.append("  No exposed TCP ports detected in this profile.")
        else:
            for p in host.ports:
                lines.append(
                    f"  • [bold]{p.port}/{p.protocol}[/] ({p.service}) — {_risk_markup(p.risk)}"
                )
                if p.banner:
                    lines.append(f"      Banner: [#94a3b8]{p.banner}[/]")
                lines.append(f"      Action: [#cbd5e1]{p.remediation}[/]")

        self.query_one("#host-details-view", Static).update("\n".join(lines))

    def _refresh_nsm_tab(self) -> None:
        snap = self.service.poll_once()
        recent_events = self.service.alert_manager.list_events(limit=6)
        lines = [
            "[bold #f8fafc]◈ GHOST TOOL — LIVE DEFENSIVE TELEMETRY (NSM)[/]",
            f"[#94a3b8]Status:[/] {snap.network_status}   |   [#94a3b8]Interface:[/] {snap.active_interface}",
            f"[#94a3b8]Download:[/] {snap.download_bps / 1024:.1f} KB/s   |   [#94a3b8]Upload:[/] {snap.upload_bps / 1024:.1f} KB/s",
            f"[#94a3b8]Active Connections:[/] {snap.active_connections_count}   |   [#94a3b8]Open Alerts:[/] {snap.open_alerts_count}",
            "",
            "[bold #e2e8f0]RECENT DETECTION ENGINE EVENTS[/]",
        ]
        if not recent_events:
            lines.append("  [#94a3b8]No active anomalies detected. Local host quiet.[/]")
        else:
            for ev in recent_events:
                lines.append(
                    f"  • [{ev.timestamp[11:19]}] {_risk_markup(ev.severity)} "
                    f"{ev.event_type}: {ev.description} (conf {ev.confidence_score:.2f})"
                )
        self.query_one("#nsm-summary-view", Static).update("\n".join(lines))

    def action_refresh_nsm(self) -> None:
        self._refresh_nsm_tab()

    def action_export_scan(self) -> None:
        log = self.query_one("#scan-log", RichLog)
        if self.last_result is None:
            log.write("[#f59e0b][EXPORT] Run a scan first before exporting.[/]")
            return
        out_path = Path.cwd() / f"ghost_scan_{self.last_result.profile_id}.json"
        out_path.write_text(
            json.dumps(self.last_result.to_dict(), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        log.write(f"[bold #60a5fa][EXPORT] Saved Zenmap-style scan dossier to {out_path}[/]")

    def on_unmount(self) -> None:
        self.service.close()


def run_tui(demo_mode: bool = False, target: str = "127.0.0.1") -> int:
    app = GhostToolTUI(demo_mode=demo_mode, initial_target=target)
    app.run()
    return 0
