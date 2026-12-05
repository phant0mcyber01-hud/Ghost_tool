"""Ghost Tool — Enhanced Zenmap-Style Terminal UI built with Textual."""

from __future__ import annotations

from collections import defaultdict, deque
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
from nsm.core.models import EventStatus, SecurityEvent, Severity
from nsm.scanner.engine import (
    GhostScanner,
    HostScanResult,
    PortFinding,
    ScanResult,
    build_command_preview,
    diff_scan_payloads,
    export_scan_dossier,
    render_topology_ascii,
)
from nsm.scanner.inspector import detect_local_lan_target
from nsm.scanner.profiles import SCAN_PROFILES
from nsm.service.monitor_service import MonitorService

_SPARK_CHARS = "▁▂▃▄▅▆▇█"


def _sparkline(values: deque[float]) -> str:
    if not values:
        return "▁" * 16
    peak = max(max(values), 1024.0)
    out = []
    for v in values:
        idx = min(len(_SPARK_CHARS) - 1, int((max(0.0, v) / peak) * (len(_SPARK_CHARS) - 1)))
        out.append(_SPARK_CHARS[idx])
    return "".join(out)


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
        Binding("f7", "detect_lan", "Auto LAN", show=True),
        Binding("ctrl+e", "export_scan", "Export Dossier", show=True),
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
        self._sidebar_mode: str = "hosts"  # "hosts" | "services"
        self._selected_host_ip: str = ""
        self._selected_service: str = ""
        self._sidebar_keys: list[str] = []
        self._dl_spark: deque[float] = deque([0.0] * 18, maxlen=18)
        self._current_alerts: list[SecurityEvent] = []

    def compose(self) -> ComposeResult:
        with Horizontal(id="ghost-banner"):
            yield Static(
                "[bold #f8fafc]◈ GHOST TOOL[/]  [#94a3b8]Zenmap-Grade Defensive Scanner, TLS/HTTP Inspector & NSM[/]",
                id="banner-title",
            )
            yield Static("OVERWATCH · CH 141", id="banner-tag")

        with Horizontal(id="kpi-strip"):
            yield Static(
                "Hosts: [bold]0[/]  │  Open Ports: [bold]0[/]  │  Critical/High: [bold]0[/]  │  Avg Posture: [bold]-[/]",
                id="kpi-metrics",
            )
            yield Static("Traffic: ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁ 0.0 KB/s", id="kpi-sparkline")

        with Horizontal(id="toolbar-row"):
            yield Label("Target:")
            yield Input(
                value=self.initial_target,
                placeholder="127.0.0.1 or 192.168.1.0/24",
                id="target-input",
            )
            yield Button("Auto LAN", id="lan-btn")
            yield Label("Profile:")
            options = [(p.name, p.profile_id) for p in SCAN_PROFILES.values()]
            default_profile = "demo" if self.demo_mode else "quick"
            yield Select(options, value=default_profile, id="profile-select")
            yield Button("▶ SCAN", id="scan-btn")
            yield Button("Export All", id="export-btn")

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
                with Horizontal(id="sidebar-mode-row"):
                    yield Button("Hosts", id="mode-hosts-btn", classes="-active-mode")
                    yield Button("Services", id="mode-services-btn")
                yield Static("HOSTS (0)", id="hosts-title")
                yield ListView(id="hosts-list")

            with Vertical(id="workspace-pane"):
                with TabbedContent(initial="tab-output"):
                    with TabPane("Scan Output", id="tab-output"):
                        yield RichLog(id="scan-log", highlight=True, markup=True)
                    with TabPane("Ports / Hosts", id="tab-ports"):
                        with Horizontal(id="ports-toolbar"):
                            yield Input(
                                placeholder="Filter ports, service, banner, host, or risk (e.g. CRITICAL, ssh, 443)...",
                                id="ports-filter-input",
                            )
                        yield DataTable(id="ports-table", zebra_stripes=True)
                    with TabPane("Topology", id="tab-topology"):
                        yield Static(
                            "Run a scan (F5) or Demo Recon (F6) to build the tactical topology map.",
                            id="topology-view",
                        )
                    with TabPane("Host Details", id="tab-details"):
                        yield Static(
                            "Select a host in the left panel to inspect its security posture, TLS/HTTP findings, and hardening checklist.",
                            id="host-details-view",
                        )
                    with TabPane("Scan Diff", id="tab-diff"):
                        yield Static(
                            "Every completed scan is saved locally. Run two scans on the same target to compare newly opened/closed ports and score deltas.",
                            id="diff-view",
                        )
                    with TabPane("Live Connections", id="tab-conns"):
                        yield DataTable(id="conns-table", zebra_stripes=True)
                    with TabPane("NSM Alerts", id="tab-alerts"):
                        with Horizontal(id="alerts-toolbar"):
                            yield Button("Acknowledge", id="ack-alert-btn")
                            yield Button("False Positive", id="fp-alert-btn")
                            yield Button("Resolve", id="res-alert-btn")
                            yield Button("Inject Demo Threat", id="demo-threat-btn")
                        yield DataTable(id="nsm-alerts-table", zebra_stripes=True)

        yield Footer()

    def on_mount(self) -> None:
        ports_table = self.query_one("#ports-table", DataTable)
        ports_table.add_columns("Host", "Port", "Proto", "Service", "Banner / TLS / HTTP", "Risk", "Hardening Hint")
        ports_table.cursor_type = "row"

        conns_table = self.query_one("#conns-table", DataTable)
        conns_table.add_columns("Proto", "Local", "Remote", "Status", "Process", "PID")
        conns_table.cursor_type = "row"

        alerts_table = self.query_one("#nsm-alerts-table", DataTable)
        alerts_table.add_columns("Time", "Severity", "Type", "Description", "Conf", "Status")
        alerts_table.cursor_type = "row"

        log = self.query_one("#scan-log", RichLog)
        log.write("[bold #f8fafc]◈ GHOST TOOL — SILENT WATCH INITIALIZED[/]")
        log.write("[#94a3b8]Shortcuts: F5 Scan · F6 Demo Recon · F7 Auto-LAN · Ctrl+E Export JSON/CSV/MD[/]")
        log.write("[#64748b]Defensive inspection only — zero telemetry leaves this host.[/]")

        self._refresh_nsm_live()
        self.set_interval(2.5, self._refresh_nsm_live)

        if self.demo_mode:
            self.action_run_demo_recon()

    # --- UI Events ---

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "target-input":
            self._update_command_preview()
        elif event.input.id == "ports-filter-input":
            self._refresh_ports_table()

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "profile-select":
            self._update_command_preview()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id
        if bid == "scan-btn":
            self.action_run_scan()
        elif bid == "lan-btn":
            self.action_detect_lan()
        elif bid == "export-btn":
            self.action_export_scan()
        elif bid == "mode-hosts-btn":
            self._set_sidebar_mode("hosts")
        elif bid == "mode-services-btn":
            self._set_sidebar_mode("services")
        elif bid == "ack-alert-btn":
            self._change_selected_alert(EventStatus.ACKNOWLEDGED)
        elif bid == "fp-alert-btn":
            self._change_selected_alert(EventStatus.FALSE_POSITIVE)
        elif bid == "res-alert-btn":
            self._change_selected_alert(EventStatus.RESOLVED)
        elif bid == "demo-threat-btn":
            self._inject_demo_threat()

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        idx = event.list_view.index
        if idx is None or idx < 0 or idx >= len(self._sidebar_keys) or self.last_result is None:
            return
        key = self._sidebar_keys[idx]
        if self._sidebar_mode == "hosts":
            if key == "__ALL__":
                self._selected_host_ip = ""
                self._selected_service = ""
            else:
                self._selected_host_ip = key
                self._selected_service = ""
                host = next((h for h in self.last_result.hosts if h.ip == key), None)
                if host is not None:
                    self._show_host_details(host)
            self._refresh_ports_table()
        else:
            self._selected_service = "" if key == "__ALL__" else key
            self._selected_host_ip = ""
            self._refresh_ports_table()

    def _set_sidebar_mode(self, mode: str) -> None:
        self._sidebar_mode = mode
        h_btn = self.query_one("#mode-hosts-btn", Button)
        s_btn = self.query_one("#mode-services-btn", Button)
        h_btn.set_class(mode == "hosts", "-active-mode")
        s_btn.set_class(mode == "services", "-active-mode")
        self._selected_host_ip = ""
        self._selected_service = ""
        if self.last_result is not None:
            self._populate_sidebar(self.last_result)
            self._refresh_ports_table()

    def _update_command_preview(self) -> None:
        target = self.query_one("#target-input", Input).value
        profile_val = self.query_one("#profile-select", Select).value
        profile_id = str(profile_val) if profile_val is not None else "quick"
        preview = build_command_preview(target, profile_id)
        self.query_one("#cmd-preview", Static).update(preview)

    # --- Actions ---

    def action_detect_lan(self) -> None:
        local_ip, subnet = detect_local_lan_target()
        self.query_one("#target-input", Input).value = subnet
        if self.query_one("#profile-select", Select).value == "demo":
            self.query_one("#profile-select", Select).value = "quick"
        self._update_command_preview()
        self.notify(f"Detected local IP {local_ip} → target set to {subnet}")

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

    def _write_scan_log_line(self, line: str) -> None:
        log = self.query_one("#scan-log", RichLog)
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

    async def _execute_scan(self, target: str, profile_id: str) -> None:
        self._scanning = True
        btn = self.query_one("#scan-btn", Button)
        btn.label = "⏳ SCANNING..."
        log = self.query_one("#scan-log", RichLog)
        log.write("")
        log.write("[bold #e2e8f0]────────────────────────────────────────────────────────────[/]")

        def thread_safe_log(line: str) -> None:
            self.call_from_thread(self._write_scan_log_line, line)

        try:
            result = await self.scanner.scan(target, profile_id, on_log=thread_safe_log)
            self.last_result = result
            self._selected_host_ip = ""
            self._selected_service = ""
            self.service.db.save_scan_history(result.to_dict())
            self._populate_results(result)
            self.notify(
                f"Scan complete: {len(result.hosts)} host(s), {result.total_open_ports} open port(s)"
            )
        finally:
            self._scanning = False
            btn.label = "▶ SCAN"

    def _populate_results(self, result: ScanResult) -> None:
        # Update KPI strip
        crit_high = sum(
            1
            for h in result.hosts
            for p in h.ports
            if p.risk in (Severity.HIGH, Severity.CRITICAL)
        )
        avg_score = (
            int(sum(h.security_score for h in result.hosts) / len(result.hosts))
            if result.hosts
            else 100
        )
        crit_markup = f"[bold #ef4444]{crit_high}[/]" if crit_high else "[bold #e2e8f0]0[/]"
        self.query_one("#kpi-metrics", Static).update(
            f"Hosts: [bold #f8fafc]{len(result.hosts)}[/]  │  "
            f"Open Ports: [bold #60a5fa]{result.total_open_ports}[/]  │  "
            f"Critical/High: {crit_markup}  │  "
            f"Avg Posture: [bold]{avg_score}/100[/]"
        )

        self._populate_sidebar(result)
        self._refresh_ports_table()
        self.query_one("#topology-view", Static).update(render_topology_ascii(result))

        if result.hosts:
            self._show_host_details(result.hosts[0])

        self._refresh_diff_tab(result)

    def _populate_sidebar(self, result: ScanResult) -> None:
        hosts_list = self.query_one("#hosts-list", ListView)
        hosts_list.clear()
        self._sidebar_keys.clear()

        if self._sidebar_mode == "hosts":
            self.query_one("#hosts-title", Static).update(f"HOSTS ({len(result.hosts)})")
            self._sidebar_keys.append("__ALL__")
            hosts_list.append(
                ListItem(Label(f"[bold #f8fafc]◈ All Hosts ({result.total_open_ports} ports)[/]"))
            )
            for host in result.hosts:
                dot_color = {
                    Severity.INFO: "#94a3b8",
                    Severity.LOW: "#60a5fa",
                    Severity.MEDIUM: "#f59e0b",
                    Severity.HIGH: "#fb923c",
                    Severity.CRITICAL: "#ef4444",
                }[host.highest_risk]
                label = host.hostname or host.ip
                self._sidebar_keys.append(host.ip)
                hosts_list.append(
                    ListItem(
                        Label(
                            f"[{dot_color}]●[/] [bold]{label}[/]\n"
                            f"  [#94a3b8]{host.ip} · {len(host.ports)} ports · {host.security_score}/100[/]"
                        )
                    )
                )
        else:
            by_svc: dict[str, list[tuple[HostScanResult, PortFinding]]] = defaultdict(list)
            for h in result.hosts:
                for p in h.ports:
                    by_svc[p.service].append((h, p))
            self.query_one("#hosts-title", Static).update(f"SERVICES ({len(by_svc)})")
            self._sidebar_keys.append("__ALL__")
            hosts_list.append(
                ListItem(Label(f"[bold #f8fafc]◈ All Services ({result.total_open_ports})[/]"))
            )
            for svc_name, items in sorted(by_svc.items(), key=lambda kv: (-len(kv[1]), kv[0])):
                worst = max((pf.risk for _, pf in items), key=lambda r: r.rank)
                dot_color = {
                    Severity.INFO: "#94a3b8",
                    Severity.LOW: "#60a5fa",
                    Severity.MEDIUM: "#f59e0b",
                    Severity.HIGH: "#fb923c",
                    Severity.CRITICAL: "#ef4444",
                }[worst]
                ports_set = ",".join(sorted({str(pf.port) for _, pf in items}))
                self._sidebar_keys.append(svc_name)
                hosts_list.append(
                    ListItem(
                        Label(
                            f"[{dot_color}]●[/] [bold]{svc_name}[/] ({len(items)} host(s))\n"
                            f"  [#94a3b8]port(s): {ports_set}[/]"
                        )
                    )
                )

    def _refresh_ports_table(self) -> None:
        table = self.query_one("#ports-table", DataTable)
        table.clear()
        if self.last_result is None:
            return

        query = self.query_one("#ports-filter-input", Input).value.strip().lower()
        for host in self.last_result.hosts:
            if self._selected_host_ip and host.ip != self._selected_host_ip:
                continue
            host_label = host.hostname or host.ip
            for p in host.ports:
                if self._selected_service and p.service != self._selected_service:
                    continue
                if query:
                    haystack = (
                        f"{host.ip} {host.hostname} {p.port} {p.service} "
                        f"{p.banner} {p.risk.value} {p.remediation}"
                    ).lower()
                    if query not in haystack:
                        continue
                table.add_row(
                    host_label,
                    str(p.port),
                    p.protocol,
                    p.service,
                    p.banner or "-",
                    _risk_markup(p.risk),
                    p.remediation,
                )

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
            "[bold #e2e8f0]OPEN PORTS, TLS/HTTP INSPECTION & HARDENING CHECKLIST[/]",
        ]
        if not host.ports:
            lines.append("  No exposed TCP ports detected in this profile.")
        else:
            for p in host.ports:
                lines.append(
                    f"  • [bold]{p.port}/{p.protocol}[/] ({p.service}) — {_risk_markup(p.risk)}"
                )
                if p.banner:
                    lines.append(f"      Banner / TLS: [#94a3b8]{p.banner}[/]")
                lines.append(f"      Remediation:  [#cbd5e1]{p.remediation}[/]")

        self.query_one("#host-details-view", Static).update("\n".join(lines))

    def _refresh_diff_tab(self, current: ScanResult) -> None:
        history = self.service.db.get_scan_history(target=current.target, limit=6)
        lines = [
            f"[bold #f8fafc]◈ ZENMAP SCAN DIFF — Target: {current.target}[/]",
        ]
        if len(history) < 2:
            lines.append(
                "[#94a3b8]Baseline recorded! Run another scan on this same target later to highlight newly opened/closed ports.[/]"
            )
        else:
            diff = diff_scan_payloads(history[1]["payload"], history[0]["payload"])
            lines.append(
                f"[#94a3b8]Comparing previous ({diff['prev_time'][:19]}) → latest ({diff['curr_time'][:19]})[/]"
            )
            if not diff["has_changes"]:
                lines.append("  [bold #10b981]✓ No surface changes — identical hosts, ports, and security scores.[/]")
            else:
                for ip in diff["new_hosts"]:
                    lines.append(f"  [bold #60a5fa]+ NEW HOST:[/] {ip}")
                for ip in diff["gone_hosts"]:
                    lines.append(f"  [#94a3b8]- HOST OFFLINE:[/] {ip}")
                for hc in diff["host_changes"]:
                    hname = f"{hc['hostname']} ({hc['ip']})" if hc["hostname"] else hc["ip"]
                    delta = hc["score_delta"]
                    d_str = f"{delta:+d}" if delta else "0"
                    lines.append(
                        f"  • [bold]{hname}[/] — Score {hc['prev_score']} → {hc['curr_score']} ({d_str})"
                    )
                    for op in hc["opened"]:
                        lines.append(f"      [bold #ef4444]+ OPENED {op['port']}/{op['protocol']}[/] ({op['service']}) [{op['risk']}]")
                    for cp in hc["closed"]:
                        lines.append(f"      [bold #10b981]- CLOSED {cp['port']}/{cp['protocol']}[/] ({cp['service']})")

        lines.append("")
        lines.append("[bold #e2e8f0]RECENT SCAN HISTORY (SQLITE)[/]")
        for item in self.service.db.get_scan_history(limit=8):
            lines.append(
                f"  #{item['id']}  [{item['timestamp'][:19]}]  "
                f"[bold]{item['target']}[/] ({item['profile_name']}) — "
                f"{item['hosts_count']} host(s), {item['open_ports_count']} open port(s)"
            )
        self.query_one("#diff-view", Static).update("\n".join(lines))

    def _refresh_nsm_live(self) -> None:
        snap = self.service.poll_once()
        self._dl_spark.append(snap.download_bps)
        spark = _sparkline(self._dl_spark)
        self.query_one("#kpi-sparkline", Static).update(
            f"[#94a3b8]{snap.active_interface}[/] {spark} "
            f"[bold #e2e8f0]↓{snap.download_bps / 1024:.1f}[/] [#60a5fa]↑{snap.upload_bps / 1024:.1f} KB/s[/] "
            f"│ Alerts: [bold]{snap.open_alerts_count}[/]"
        )

        # Update Live Connections table
        conns_table = self.query_one("#conns-table", DataTable)
        conns_table.clear()
        for c in snap.connections[:80]:
            conns_table.add_row(
                c.protocol,
                f"{c.local_address}:{c.local_port}",
                f"{c.remote_address}:{c.remote_port}" if c.remote_address else "-",
                c.status,
                c.process_name or "-",
                str(c.pid) if c.pid is not None else "-",
            )

        # Update NSM Alerts table
        self._refresh_alerts_table()

    def _refresh_alerts_table(self) -> None:
        alerts_table = self.query_one("#nsm-alerts-table", DataTable)
        alerts_table.clear()
        self._current_alerts = self.service.alert_manager.list_events(limit=60)
        for ev in self._current_alerts:
            alerts_table.add_row(
                ev.timestamp[11:19],
                _risk_markup(ev.severity),
                ev.event_type,
                ev.description,
                f"{ev.confidence_score:.2f}",
                ev.status.value,
            )

    def _change_selected_alert(self, status: EventStatus) -> None:
        alerts_table = self.query_one("#nsm-alerts-table", DataTable)
        row_idx = alerts_table.cursor_row
        if row_idx is None or row_idx < 0 or row_idx >= len(self._current_alerts):
            self.notify("Select an alert row first.", severity="warning")
            return
        ev = self._current_alerts[row_idx]
        if status == EventStatus.ACKNOWLEDGED:
            self.service.alert_manager.acknowledge(ev.event_id)
        elif status == EventStatus.FALSE_POSITIVE:
            self.service.alert_manager.mark_false_positive(ev.event_id)
        else:
            self.service.alert_manager.resolve(ev.event_id)
        self._refresh_alerts_table()
        self.notify(f"Alert {ev.event_type} marked {status.value}")

    def _inject_demo_threat(self) -> None:
        if not self.service.config.demo_mode:
            self.service.set_demo_mode(True)
        self.service.trigger_demo_scenario("suspicious_process")
        self.service.trigger_demo_scenario("suspicious_dns")
        self._refresh_nsm_live()
        self.notify("Injected simulated threat telemetry into NSM Watch!")

    def action_refresh_nsm(self) -> None:
        self._refresh_nsm_live()

    def action_export_scan(self) -> None:
        log = self.query_one("#scan-log", RichLog)
        if self.last_result is None:
            self.notify("Run a scan first before exporting.", severity="warning")
            return
        paths = export_scan_dossier(self.last_result, Path.cwd())
        log.write(
            f"[bold #60a5fa][EXPORT] Saved JSON, CSV & Markdown dossier → {paths['md'].name}[/]"
        )
        self.notify(f"Exported {paths['json'].name}, .csv, and .md!")

    def on_unmount(self) -> None:
        self.service.close()


def run_tui(demo_mode: bool = False, target: str = "127.0.0.1") -> int:
    app = GhostToolTUI(demo_mode=demo_mode, initial_target=target)
    app.run()
    return 0
