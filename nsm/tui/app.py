"""Ghost Tool — Понятная Zenmap-оболочка в терминале (Ghostly White Smoke TUI)."""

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
    diff_scan_payloads,
    export_scan_dossier,
    render_topology_ascii,
)
from nsm.scanner.inspector import detect_local_lan_target
from nsm.scanner.profiles import SCAN_PROFILES, severity_ru
from nsm.service.monitor_service import MonitorService

_SPARK_CHARS = "▁▂▃▄▅▆▇█"

GHOST_TUI_LOGO = (
    "[bold #ffffff]▄████ █   █ ▄███▄ ▄████ █████[/]   [bold #cbd5e1]█████ ▄███▄ ▄███▄ █    [/]\n"
    "[bold #e2e8f0]█  ▄▄ █▀▀▀█ █   █ ▀█▄▄    █  [/]   [bold #94a3b8]  █   █   █ █   █ █    [/]\n"
    "[bold #cbd5e1]▀███▀ █   █ ▀███▀ ▄▄▄█▀   █  [/]   [bold #64748b]  █   ▀███▀ ▀███▀ ████▄[/]"
)

HELP_GUIDE_TEXT = """\
[bold #f8fafc]◈ СПРАВКА GHOST TOOL — ЧТО ЗДЕСЬ ПРОИСХОДИТ (ПРОСТЫМИ СЛОВАМИ)[/]

[bold #e2e8f0]1. Зачем нужна эта программа?[/]
Ghost Tool проверяет твой компьютер и домашнюю сеть Wi-Fi/LAN: какие устройства подключены, какие сетевые «двери» (порты) у них открыты, и какие программы прямо сейчас выходят в интернет.

[bold #e2e8f0]2. Как запустить проверку за 1 шаг?[/]
  • Хочешь проверить [bold]свой компьютер[/] → оставь цель [bold]127.0.0.1[/] и нажми [bold]«▶ НАЧАТЬ ПРОВЕРКУ»[/] (или клавишу [bold]F5[/]).
  • Хочешь увидеть [bold]все устройства дома (роутер, телефоны, ТВ)[/] → нажми кнопку [bold]«Моя сеть»[/] ([bold]F7[/]), а затем [bold]«▶ НАЧАТЬ ПРОВЕРКУ»[/].
  • Хочешь просто посмотреть, как программа находит угрозы на примере → нажми [bold]F6[/] (Учебная сеть Ghosts).

[bold #e2e8f0]3. Что такое «Порт» и когда нужно волноваться?[/]
  • [bold]Порт[/] — это открытая «дверь», через которую программа принимает подключения по сети.
  • [#94a3b8]🟢 Норма[/] / [#60a5fa]🔵 Низкий риск[/] — обычные безопасные службы (например, защищённый сайт HTTPS 443 или DNS 53 на роутере). Делать ничего не нужно.
  • [#f59e0b]🟡 Внимание[/] — служба требует присмотра (например, общие папки Windows или умный дом без пароля).
  • [#fb923c]🟠 Опасно[/] — база данных или удалённый рабочий стол открыты на всю сеть. Лучше ограничить доступ.
  • [bold #ef4444]🔴 КРИТИЧНО[/] — открыт незашифрованный доступ (Telnet 23, Redis 6379 без пароля) или подозрительный порт (4444 / 31337). В правой колонке таблицы сразу написано, что сделать!

[bold #e2e8f0]4. Что означает «Оценка защиты (0–100)»?[/]
  • [bold #10b981]85–100[/] — отличная защита, опасных дверей наружу нет.
  • [bold #f59e0b]55–84[/]  — есть открытые сетевые службы, проверь список портов.
  • [bold #ef4444]0–54[/]   — найдены критически опасные порты, которые нужно закрыть.

[bold #e2e8f0]5. Что показывают остальные вкладки?[/]
  • [bold]1. Итог проверки[/] — человеческий вывод: всё ли в порядке и какие шаги предпринять.
  • [bold]2. Открытые порты[/] — список всех открытых портов с объяснением простыми словами.
  • [bold]3. Карта сети[/] — схема твоей сети в виде дерева.
  • [bold]4. Разбор устройства[/] — подробная карточка выбранного слева устройства.
  • [bold]5. Было / Стало[/] — показывает, открылись ли новые порты с прошлой проверки.
  • [bold]6. Программы в сети[/] — какие программы на твоём ПК прямо сейчас общаются по сети + тревоги защиты.
"""


def _sparkline(values: deque[float]) -> str:
    if not values:
        return "▁" * 14
    peak = max(max(values), 1024.0)
    out = []
    for v in values:
        idx = min(len(_SPARK_CHARS) - 1, int((max(0.0, v) / peak) * (len(_SPARK_CHARS) - 1)))
        out.append(_SPARK_CHARS[idx])
    return "".join(out)


def _risk_badge_ru(sev: Severity) -> str:
    mapping = {
        Severity.INFO: ("#10b981", "🟢 Норма"),
        Severity.LOW: ("#60a5fa", "🔵 Низкий"),
        Severity.MEDIUM: ("#f59e0b", "🟡 Внимание"),
        Severity.HIGH: ("#fb923c", "🟠 Опасно"),
        Severity.CRITICAL: ("#ef4444", "🔴 КРИТИЧНО"),
    }
    color, text = mapping[sev]
    return f"[bold {color}]{text}[/]"


class GhostToolTUI(App):
    """Понятная Zenmap-оболочка в терминале в стиле призрачного белого дыма."""

    CSS_PATH = "ghost.tcss"
    TITLE = "GHOST TOOL // SILENT WATCH"
    BINDINGS = [
        Binding("f5", "run_scan", "Начать проверку", show=True),
        Binding("f6", "run_demo_recon", "Учебная сеть", show=True),
        Binding("f7", "detect_lan", "Моя сеть", show=True),
        Binding("ctrl+e", "export_scan", "Сохранить отчёт", show=True),
        Binding("f1", "open_help", "Справка", show=True),
        Binding("ctrl+q", "quit", "Выход", show=True),
    ]

    def __init__(self, demo_mode: bool = False, initial_target: str = "127.0.0.1") -> None:
        super().__init__()
        self.demo_mode = demo_mode
        self.initial_target = initial_target
        self.scanner = GhostScanner()
        self.service = MonitorService(config=AppConfig(demo_mode=demo_mode))
        self.last_result: ScanResult | None = None
        self._scanning = False
        self._sidebar_mode: str = "hosts"
        self._selected_host_ip: str = ""
        self._selected_service: str = ""
        self._sidebar_keys: list[str] = []
        self._dl_spark: deque[float] = deque([0.0] * 14, maxlen=14)
        self._current_alerts: list[SecurityEvent] = []

    def compose(self) -> ComposeResult:
        with Horizontal(id="ghost-banner"):
            yield Static(GHOST_TUI_LOGO, id="banner-title")
            yield Static(
                "[bold #e2e8f0]v1.0 · SILENT WATCH[/]\n"
                "[#94a3b8]Проверка сети, портов и программ[/]\n"
                "[#64748b]OVERWATCH · CH 141[/]",
                id="banner-tag",
            )

        with Horizontal(id="kpi-strip"):
            yield Static(
                "⚪ [bold #cbd5e1]Готов к проверке[/] — нажми [bold #f8fafc]«▶ НАЧАТЬ ПРОВЕРКУ»[/] (F5) или [bold #f8fafc]F6[/] для примера",
                id="kpi-metrics",
            )
            yield Static("Трафик ПК: ▁▁▁▁▁▁▁▁▁▁▁▁▁▁ ↓0.0 ↑0.0 КБ/с", id="kpi-sparkline")

        with Horizontal(id="toolbar-row"):
            yield Label("Цель:", classes="toolbar-label")
            yield Input(
                value=self.initial_target,
                placeholder="127.0.0.1 или 192.168.1.0/24",
                id="target-input",
            )
            yield Button("📡 Моя сеть", id="lan-btn")
            yield Label("Режим:", classes="toolbar-label")
            options = [(p.name, p.profile_id) for p in SCAN_PROFILES.values()]
            default_profile = "demo" if self.demo_mode else "quick"
            yield Select(options, value=default_profile, allow_blank=False, id="profile-select")
            yield Button("▶ НАЧАТЬ ПРОВЕРКУ", id="scan-btn")
            yield Button("💾 Отчёт", id="export-btn")

        with Horizontal(id="main-split"):
            with Vertical(id="hosts-pane"):
                with Horizontal(id="sidebar-mode-row"):
                    yield Button("Устройства", id="mode-hosts-btn", classes="-active-mode")
                    yield Button("Службы", id="mode-services-btn")
                yield Static("НАЙДЕНО УСТРОЙСТВ (0)", id="hosts-title")
                yield ListView(id="hosts-list")

            with Vertical(id="workspace-pane"):
                with TabbedContent(initial="tab-output", id="main-tabs"):
                    with TabPane("1. Итог проверки", id="tab-output"):
                        yield RichLog(id="scan-log", highlight=False, markup=True, wrap=True)
                    with TabPane("2. Открытые порты", id="tab-ports"):
                        with Horizontal(id="ports-toolbar"):
                            yield Input(
                                placeholder="Поиск: введи порт (443), службу (ssh), устройство или слово КРИТИЧНО...",
                                id="ports-filter-input",
                            )
                        yield DataTable(id="ports-table", zebra_stripes=True)
                    with TabPane("3. Карта сети", id="tab-topology"):
                        yield Static(
                            "Нажми «▶ НАЧАТЬ ПРОВЕРКУ» (F5) или «Учебная сеть» (F6), чтобы построить наглядную карту устройств.",
                            id="topology-view",
                        )
                    with TabPane("4. Разбор устройства", id="tab-details"):
                        yield Static(
                            "Выбери любое устройство в списке слева — здесь появится его полная карточка, уровень защиты и советы.",
                            id="host-details-view",
                        )
                    with TabPane("5. Было / Стало", id="tab-diff"):
                        yield Static(
                            "Каждая проверка сохраняется локально. При повторной проверке той же цели здесь покажет, какие порты открылись или закрылись.",
                            id="diff-view",
                        )
                    with TabPane("6. Программы в сети", id="tab-conns"):
                        with Vertical(id="conns-split"):
                            with Horizontal(id="alerts-toolbar"):
                                yield Button("✓ Принять тревогу", id="ack-alert-btn")
                                yield Button("Ложная тревога", id="fp-alert-btn")
                                yield Button("Закрыть тревогу", id="res-alert-btn")
                                yield Button("⚡ Тест тревоги", id="demo-threat-btn")
                            yield DataTable(id="conns-table", zebra_stripes=True)
                            yield DataTable(id="nsm-alerts-table", zebra_stripes=True)
                    with TabPane("❓ Справка", id="tab-help"):
                        yield Static(HELP_GUIDE_TEXT, id="help-view")

        yield Footer()

    def on_mount(self) -> None:
        ports_table = self.query_one("#ports-table", DataTable)
        ports_table.add_columns(
            "Устройство",
            "Порт",
            "Что за служба",
            "Опасность",
            "Простыми словами: что это и что делать",
            "Тех. детали (версия)",
        )
        ports_table.cursor_type = "row"

        conns_table = self.query_one("#conns-table", DataTable)
        conns_table.add_columns(
            "Программа на ПК",
            "PID",
            "Тип",
            "Мой адрес",
            "Куда подключена",
            "Состояние",
        )
        conns_table.cursor_type = "row"

        alerts_table = self.query_one("#nsm-alerts-table", DataTable)
        alerts_table.add_columns("Время", "Уровень", "Событие", "Понятное описание", "Статус")
        alerts_table.cursor_type = "row"

        log = self.query_one("#scan-log", RichLog)
        log.write("[bold #f8fafc]◈ ДОБРО ПОЖАЛОВАТЬ В GHOST TOOL[/]")
        log.write("")
        log.write("[bold #e2e8f0]С чего начать (выбери одно действие сверху):[/]")
        log.write("  1. Нажми [bold #ffffff]«▶ НАЧАТЬ ПРОВЕРКУ»[/] ([bold]F5[/]) — проверит указанную цель (по умолчанию твой ПК `127.0.0.1`).")
        log.write("  2. Нажми [bold #ffffff]«📡 Моя сеть»[/] ([bold]F7[/]) и затем [bold]«▶ НАЧАТЬ ПРОВЕРКУ»[/] — найдёт все устройства в твоём Wi-Fi / LAN.")
        log.write("  3. Нажми клавишу [bold #60a5fa]F6[/] — запустит наглядный учебный пример сети из 4 устройств отряда Ghosts.")
        log.write("  4. Открой вкладку [bold #cbd5e1]«❓ Справка»[/] ([bold]F1[/]), если хочешь понять, что значат порты и цвета.")

        self._refresh_nsm_live()
        self.set_interval(2.5, self._refresh_nsm_live)

        if self.demo_mode:
            self.action_run_demo_recon()

    # --- UI Events ---

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "ports-filter-input":
            self._refresh_ports_table()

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
                    self.query_one("#main-tabs", TabbedContent).active = "tab-details"
            self._refresh_ports_table()
        else:
            self._selected_service = "" if key == "__ALL__" else key
            self._selected_host_ip = ""
            self._refresh_ports_table()
            self.query_one("#main-tabs", TabbedContent).active = "tab-ports"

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

    # --- Actions ---

    def action_open_help(self) -> None:
        self.query_one("#main-tabs", TabbedContent).active = "tab-help"

    def action_detect_lan(self) -> None:
        local_ip, subnet = detect_local_lan_target()
        self.query_one("#target-input", Input).value = subnet
        if self.query_one("#profile-select", Select).value == "demo":
            self.query_one("#profile-select", Select).value = "quick"
        self.notify(f"Твой IP: {local_ip} → подставлена домашняя сеть {subnet}")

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
        btn.label = "⏳ ИДЁТ ПРОВЕРКА..."
        log = self.query_one("#scan-log", RichLog)
        log.write("")
        log.write("[bold #e2e8f0]━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━[/]")

        def thread_safe_log(line: str) -> None:
            self.call_from_thread(self._write_scan_log_line, line)

        try:
            result = await self.scanner.scan(target, profile_id, on_log=thread_safe_log)
            self.last_result = result
            self._selected_host_ip = ""
            self._selected_service = ""
            self.service.db.save_scan_history(result.to_dict())
            self._populate_results(result)
            self._write_human_verdict(result)
            self.notify(
                f"Готово: найдено устройств — {len(result.hosts)}, открытых портов — {result.total_open_ports}"
            )
        finally:
            self._scanning = False
            btn.label = "▶ НАЧАТЬ ПРОВЕРКУ"

    def _write_human_verdict(self, result: ScanResult) -> None:
        """Write a crystal-clear plain-Russian summary at the bottom of Scan Output."""
        log = self.query_one("#scan-log", RichLog)
        crit_ports: list[tuple[str, PortFinding]] = []
        high_ports: list[tuple[str, PortFinding]] = []
        for h in result.hosts:
            label = h.hostname or h.ip
            for p in h.ports:
                if p.risk == Severity.CRITICAL:
                    crit_ports.append((label, p))
                elif p.risk == Severity.HIGH:
                    high_ports.append((label, p))

        log.write("")
        log.write("[bold #f8fafc]📌 ПОНЯТНЫЙ ИТОГ ПРОВЕРКИ:[/]")
        if not result.hosts or result.total_open_ports == 0:
            log.write("  [bold #10b981]🟢 Всё отлично![/] Открытых сетевых портов из списка проверки не обнаружено — устройство не торчит открытыми службами наружу.")
            return

        if not crit_ports and not high_ports:
            log.write(
                f"  [bold #10b981]🟢 Опасных уязвимых портов не найдено.[/] "
                f"Обнаружено {result.total_open_ports} обычных рабочих служб (подробности во вкладке «2. Открытые порты»)."
            )
            return

        if crit_ports:
            log.write(f"  [bold #ef4444]🔴 ВНИМАНИЕ! Найдено КРИТИЧЕСКИ опасных портов: {len(crit_ports)}[/]")
            for h_label, pf in crit_ports[:5]:
                log.write(f"     • [bold]{h_label}[/] → порт [bold]{pf.port}[/] ({pf.service}): {pf.remediation}")
        if high_ports:
            log.write(f"  [bold #fb923c]🟠 Требуют защиты (высокий риск): {len(high_ports)}[/]")
            for h_label, pf in high_ports[:5]:
                log.write(f"     • [bold]{h_label}[/] → порт [bold]{pf.port}[/] ({pf.service}): {pf.remediation}")
        log.write("  👉 Перейди на вкладку [bold #ffffff]«2. Открытые порты»[/], чтобы посмотреть полный список, или кликни по устройству слева.")

    def _populate_results(self, result: ScanResult) -> None:
        crit_count = sum(1 for h in result.hosts for p in h.ports if p.risk == Severity.CRITICAL)
        high_count = sum(1 for h in result.hosts for p in h.ports if p.risk == Severity.HIGH)
        avg_score = (
            int(sum(h.security_score for h in result.hosts) / len(result.hosts))
            if result.hosts
            else 100
        )

        if crit_count > 0:
            verdict = f"[bold #ef4444]🔴 ОПАСНОСТЬ: критичных портов — {crit_count}[/]"
        elif high_count > 0:
            verdict = f"[bold #fb923c]🟠 ВНИМАНИЕ: рискованных портов — {high_count}[/]"
        else:
            verdict = "[bold #10b981]🟢 БЕЗОПАСНО[/]"

        self.query_one("#kpi-metrics", Static).update(
            f"{verdict}  │  Устройств: [bold #f8fafc]{len(result.hosts)}[/]  │  "
            f"Открытых портов: [bold #60a5fa]{result.total_open_ports}[/]  │  "
            f"Защита: [bold]{avg_score}/100[/]"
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
            self.query_one("#hosts-title", Static).update(f"НАЙДЕНО УСТРОЙСТВ ({len(result.hosts)})")
            self._sidebar_keys.append("__ALL__")
            hosts_list.append(
                ListItem(Label(f"[bold #f8fafc]◈ Все устройства ({result.total_open_ports} порт.)[/]"))
            )
            for host in result.hosts:
                dot = {
                    Severity.INFO: "[#10b981]🟢[/]",
                    Severity.LOW: "[#60a5fa]🔵[/]",
                    Severity.MEDIUM: "[#f59e0b]🟡[/]",
                    Severity.HIGH: "[#fb923c]🟠[/]",
                    Severity.CRITICAL: "[#ef4444]🔴[/]",
                }[host.highest_risk]
                label = host.hostname or host.ip
                self._sidebar_keys.append(host.ip)
                hosts_list.append(
                    ListItem(
                        Label(
                            f"{dot} [bold]{label}[/]\n"
                            f"   [#94a3b8]{host.ip} · портов: {len(host.ports)} · защита {host.security_score}/100[/]"
                        )
                    )
                )
        else:
            by_svc: dict[str, list[tuple[HostScanResult, PortFinding]]] = defaultdict(list)
            for h in result.hosts:
                for p in h.ports:
                    by_svc[p.service].append((h, p))
            self.query_one("#hosts-title", Static).update(f"НАЙДЕНО СЛУЖБ ({len(by_svc)})")
            self._sidebar_keys.append("__ALL__")
            hosts_list.append(
                ListItem(Label(f"[bold #f8fafc]◈ Все службы ({result.total_open_ports})[/]"))
            )
            for svc_name, items in sorted(by_svc.items(), key=lambda kv: (-len(kv[1]), kv[0])):
                worst = max((pf.risk for _, pf in items), key=lambda r: r.rank)
                dot = {
                    Severity.INFO: "[#10b981]🟢[/]",
                    Severity.LOW: "[#60a5fa]🔵[/]",
                    Severity.MEDIUM: "[#f59e0b]🟡[/]",
                    Severity.HIGH: "[#fb923c]🟠[/]",
                    Severity.CRITICAL: "[#ef4444]🔴[/]",
                }[worst]
                ports_set = ",".join(sorted({str(pf.port) for _, pf in items}))
                self._sidebar_keys.append(svc_name)
                hosts_list.append(
                    ListItem(
                        Label(
                            f"{dot} [bold]{svc_name}[/]\n"
                            f"   [#94a3b8]порт {ports_set} · устр.: {len(items)}[/]"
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
                ru_sev = severity_ru(p.risk)
                if query:
                    haystack = (
                        f"{host.ip} {host.hostname} {p.port} {p.service} "
                        f"{p.banner} {p.risk.value} {ru_sev} {p.remediation}"
                    ).lower()
                    if query not in haystack:
                        continue
                table.add_row(
                    host_label,
                    f"{p.port}/{p.protocol.lower()}",
                    p.service,
                    _risk_badge_ru(p.risk),
                    p.remediation,
                    p.banner or "-",
                )

    def _show_host_details(self, host: HostScanResult) -> None:
        bar_filled = host.security_score // 5
        bar = "█" * bar_filled + "░" * (20 - bar_filled)
        lines = [
            f"[bold #f8fafc]🛡 КАРТОЧКА УСТРОЙСТВА — {host.hostname or host.ip}[/]",
            "",
            f"  [#94a3b8]IP-адрес:[/]         [bold]{host.ip}[/]",
            f"  [#94a3b8]Отклик сети:[/]      {host.latency_ms:.1f} мс   |   [#94a3b8]Система:[/] {host.os_hint}",
            f"  [#94a3b8]Уровень защиты:[/]   [bold]{host.security_score} из 100[/]  [{bar}]",
            f"  [#94a3b8]Общая оценка:[/]     {_risk_badge_ru(host.highest_risk)}",
            "",
            "[bold #e2e8f0]ЧТО ОТКРЫТО НА ЭТОМ УСТРОЙСТВЕ И ЧТО С ЭТИМ ДЕЛАТЬ:[/]",
        ]
        if not host.ports:
            lines.append("  🟢 Ни одного открытого порта не найдено. Устройство отлично защищено.")
        else:
            for p in host.ports:
                lines.append("")
                lines.append(
                    f"  • Порт [bold #f8fafc]{p.port}/{p.protocol.lower()}[/] — [bold]{p.service}[/]  ({_risk_badge_ru(p.risk)})"
                )
                if p.banner:
                    lines.append(f"    [#94a3b8]Что ответила служба:[/] {p.banner}")
                lines.append(f"    [#e2e8f0]Что делать:[/] {p.remediation}")

        self.query_one("#host-details-view", Static).update("\n".join(lines))

    def _refresh_diff_tab(self, current: ScanResult) -> None:
        history = self.service.db.get_scan_history(target=current.target, limit=6)
        lines = [
            f"[bold #f8fafc]🔄 СРАВНЕНИЕ С ПРОШЛОЙ ПРОВЕРКОЙ — Цель: {current.target}[/]",
            "",
        ]
        if len(history) < 2:
            lines.append(
                "  [#94a3b8]Это первая сохранённая проверка для этой цели. Запусти проверку ещё раз позже — и программа покажет, открылись ли новые порты.[/]"
            )
        else:
            diff = diff_scan_payloads(history[1]["payload"], history[0]["payload"])
            lines.append(
                f"  [#94a3b8]Сравниваем: было ({diff['prev_time'][:19]})  ──►  стало ({diff['curr_time'][:19]})[/]"
            )
            if not diff["has_changes"]:
                lines.append("  [bold #10b981]🟢 Ничего не изменилось — новых открытых портов или чужих устройств не появилось.[/]")
            else:
                for ip in diff["new_hosts"]:
                    lines.append(f"  [bold #60a5fa]+ ПОЯВИЛОСЬ НОВОЕ УСТРОЙСТВО:[/] {ip}")
                for ip in diff["gone_hosts"]:
                    lines.append(f"  [#94a3b8]- УСТРОЙСТВО ВЫКЛЮЧЕНО:[/] {ip}")
                for hc in diff["host_changes"]:
                    hname = f"{hc['hostname']} ({hc['ip']})" if hc["hostname"] else hc["ip"]
                    delta = hc["score_delta"]
                    d_str = f"{delta:+d}" if delta else "0"
                    lines.append(
                        f"  • [bold]{hname}[/] — Защита изменилась: {hc['prev_score']} → {hc['curr_score']} ({d_str})"
                    )
                    for op in hc["opened"]:
                        lines.append(f"      [bold #ef4444]+ ОТКРЫЛСЯ НОВЫЙ ПОРТ {op['port']}/{op['protocol']}[/] ({op['service']})")
                    for cp in hc["closed"]:
                        lines.append(f"      [bold #10b981]- ЗАКРЫТ ПОРТ {cp['port']}/{cp['protocol']}[/] ({cp['service']})")

        lines.append("")
        lines.append("[bold #e2e8f0]ИСТОРИЯ ПОСЛЕДНИХ ПРОВЕРОК:[/]")
        for item in self.service.db.get_scan_history(limit=8):
            lines.append(
                f"  #{item['id']}  [{item['timestamp'][:19]}]  "
                f"Цель: [bold]{item['target']}[/] ({item['profile_name']}) — "
                f"устройств: {item['hosts_count']}, открытых портов: {item['open_ports_count']}"
            )
        self.query_one("#diff-view", Static).update("\n".join(lines))

    def _refresh_nsm_live(self) -> None:
        snap = self.service.poll_once()
        self._dl_spark.append(snap.download_bps)
        spark = _sparkline(self._dl_spark)
        self.query_one("#kpi-sparkline", Static).update(
            f"[#94a3b8]Сеть ({snap.active_interface}):[/] {spark} "
            f"[bold #e2e8f0]↓{snap.download_bps / 1024:.1f}[/] [#60a5fa]↑{snap.upload_bps / 1024:.1f} КБ/с[/] "
            f"│ Соед.: [bold]{snap.active_connections_count}[/]"
        )

        conns_table = self.query_one("#conns-table", DataTable)
        conns_table.clear()
        for c in snap.connections[:60]:
            conns_table.add_row(
                c.process_name or "системный процесс",
                str(c.pid) if c.pid is not None else "-",
                c.protocol,
                f"{c.local_address}:{c.local_port}",
                f"{c.remote_address}:{c.remote_port}" if c.remote_address else "ожидание (слушает порт)",
                c.status,
            )

        self._refresh_alerts_table()

    def _refresh_alerts_table(self) -> None:
        alerts_table = self.query_one("#nsm-alerts-table", DataTable)
        alerts_table.clear()
        self._current_alerts = self.service.alert_manager.list_events(limit=40)
        for ev in self._current_alerts:
            alerts_table.add_row(
                ev.timestamp[11:19],
                _risk_badge_ru(ev.severity),
                ev.event_type,
                ev.description,
                ev.status.value,
            )

    def _change_selected_alert(self, status: EventStatus) -> None:
        alerts_table = self.query_one("#nsm-alerts-table", DataTable)
        row_idx = alerts_table.cursor_row
        if row_idx is None or row_idx < 0 or row_idx >= len(self._current_alerts):
            self.notify("Сначала выбери строку тревоги в нижней таблице.", severity="warning")
            return
        ev = self._current_alerts[row_idx]
        if status == EventStatus.ACKNOWLEDGED:
            self.service.alert_manager.acknowledge(ev.event_id)
        elif status == EventStatus.FALSE_POSITIVE:
            self.service.alert_manager.mark_false_positive(ev.event_id)
        else:
            self.service.alert_manager.resolve(ev.event_id)
        self._refresh_alerts_table()
        self.notify(f"Статус тревоги обновлён: {status.value}")

    def _inject_demo_threat(self) -> None:
        if not self.service.config.demo_mode:
            self.service.set_demo_mode(True)
        self.service.trigger_demo_scenario("suspicious_process")
        self.service.trigger_demo_scenario("suspicious_dns")
        self._refresh_nsm_live()
        self.notify("Добавлена учебная тревога — посмотри нижнюю таблицу!")

    def action_export_scan(self) -> None:
        log = self.query_one("#scan-log", RichLog)
        if self.last_result is None:
            self.notify("Сначала запусти проверку (F5), чтобы было что сохранять.", severity="warning")
            return
        paths = export_scan_dossier(self.last_result, Path.cwd())
        log.write(
            f"[bold #60a5fa][ОТЧЁТ СОХРАНЁН] Файлы отчёта: {paths['md'].name}, {paths['csv'].name}, {paths['json'].name}[/]"
        )
        self.notify(f"Отчёт сохранён: {paths['md'].name}")

    def on_unmount(self) -> None:
        self.service.close()


def run_tui(demo_mode: bool = False, target: str = "127.0.0.1") -> int:
    app = GhostToolTUI(demo_mode=demo_mode, initial_target=target)
    app.run()
    return 0
