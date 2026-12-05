"""Main PySide6 Desktop Window, 9-page navigation, and Linux System Tray."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QAction, QColor, QIcon, QPainter, QPixmap
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QStackedWidget,
    QSystemTrayIcon,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
    QMenu,
)

from nsm.core.demo import DemoScenario
from nsm.core.models import DashboardSnapshot, EventStatus, Severity
from nsm.reports.exporter import ExportFormat, ReportType
from nsm.service.monitor_service import MonitorService
from nsm.ui.theme import DARK_STYLESHEET
from nsm.ui.widgets import (
    GhostEmblemWidget,
    KpiCard,
    TrafficChartWidget,
    format_bytes,
    format_speed,
)


def _create_tray_icon() -> QIcon:
    pixmap = QPixmap(32, 32)
    pixmap.fill(Qt.GlobalColor.transparent)
    p = QPainter(pixmap)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setBrush(QColor("#14181F"))
    p.setPen(QColor("#E8EEF2"))
    p.drawRoundedRect(2, 2, 28, 28, 8, 8)
    p.setPen(QColor("#F8FAFC"))
    p.drawText(pixmap.rect(), Qt.AlignmentFlag.AlignCenter, "G")
    p.end()
    return QIcon(pixmap)


def _table_item(text: str) -> QTableWidgetItem:
    item = QTableWidgetItem(text)
    item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
    return item


class MainWindow(QMainWindow):
    """Primary desktop interface for Network Security Monitor."""

    NAV_ITEMS = [
        "Overview",
        "Network",
        "Connections",
        "Processes",
        "Devices",
        "Threat Detection",
        "Alerts",
        "Reports",
        "Settings",
    ]

    def __init__(self, service: MonitorService) -> None:
        super().__init__()
        self.service = service
        self._force_quit = False
        self._last_snapshot: DashboardSnapshot | None = None

        self.setWindowTitle("Ghost Tool — Network Security Monitor")
        self.resize(1240, 780)
        self.setStyleSheet(DARK_STYLESHEET)

        self._nav_buttons: list[QPushButton] = []
        self._build_ui()
        self._setup_tray()

        self.service.notifier.set_tray_callback(self._show_tray_notification)

        self._timer = QTimer(self)
        self._timer.timeout.connect(self._on_poll_tick)
        self._timer.start(int(self.service.config.poll_interval_sec * 1000))
        self._on_poll_tick()

    def _build_ui(self) -> None:
        root = QWidget()
        self.setCentralWidget(root)
        main_layout = QHBoxLayout(root)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        # Sidebar
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(220)
        sb_layout = QVBoxLayout(sidebar)
        sb_layout.setContentsMargins(14, 18, 14, 14)
        sb_layout.setSpacing(6)

        brand_row = QHBoxLayout()
        brand_row.setSpacing(10)
        self.emblem = GhostEmblemWidget()
        self.emblem.easter_egg_triggered.connect(self._on_ghost_easter_egg)
        brand_row.addWidget(self.emblem)

        brand_text = QVBoxLayout()
        brand_text.setSpacing(0)
        title = QLabel("GHOST TOOL")
        title.setObjectName("AppTitle")
        subtitle = QLabel("Silent Watch // Linux")
        subtitle.setObjectName("AppSubtitle")
        brand_text.addWidget(title)
        brand_text.addWidget(subtitle)
        brand_row.addLayout(brand_text)
        brand_row.addStretch()

        sb_layout.addLayout(brand_row)
        sb_layout.addSpacing(12)

        for idx, name in enumerate(self.NAV_ITEMS):
            btn = QPushButton(name)
            btn.setObjectName("NavButton")
            btn.setProperty("active", idx == 0)
            btn.clicked.connect(lambda checked=False, i=idx: self._switch_page(i))
            self._nav_buttons.append(btn)
            sb_layout.addWidget(btn)

        sb_layout.addStretch()

        self.pause_btn = QPushButton("Pause Monitoring")
        self.pause_btn.clicked.connect(self._toggle_monitoring)
        sb_layout.addWidget(self.pause_btn)

        self.demo_badge = QLabel("DEMO MODE" if self.service.config.demo_mode else "LIVE MODE")
        self.demo_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.demo_badge.setStyleSheet(
            "padding: 5px; border-radius: 5px; "
            "background-color: rgba(226, 232, 240, 0.10); "
            "border: 1px solid rgba(226, 232, 240, 0.18); "
            "color: #E2E8F0; font-size: 11px; font-weight: 600; letter-spacing: 0.8px;"
        )
        sb_layout.addWidget(self.demo_badge)

        self.ghost_footer = QLabel("OVERWATCH · CH 141")
        self.ghost_footer.setObjectName("GhostFooter")
        self.ghost_footer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        sb_layout.addWidget(self.ghost_footer)

        main_layout.addWidget(sidebar)

        # Pages stack
        self.stack = QStackedWidget()
        main_layout.addWidget(self.stack, 1)

        self.stack.addWidget(self._build_overview_page())
        self.stack.addWidget(self._build_network_page())
        self.stack.addWidget(self._build_connections_page())
        self.stack.addWidget(self._build_processes_page())
        self.stack.addWidget(self._build_devices_page())
        self.stack.addWidget(self._build_detection_page())
        self.stack.addWidget(self._build_alerts_page())
        self.stack.addWidget(self._build_reports_page())
        self.stack.addWidget(self._build_settings_page())

    def _switch_page(self, index: int) -> None:
        self.stack.setCurrentIndex(index)
        for i, btn in enumerate(self._nav_buttons):
            btn.setProperty("active", i == index)
            btn.style().unpolish(btn)
            btn.style().polish(btn)
        if index == 6:
            self._refresh_alerts_table()

    # --- Page 1: Overview ---

    def _build_overview_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(14)

        header = QLabel("Overview")
        header.setObjectName("PageHeader")
        layout.addWidget(header)

        grid = QGridLayout()
        grid.setSpacing(10)
        self.kpi_status = KpiCard("Network Status")
        self.kpi_iface = KpiCard("Active Interface")
        self.kpi_dl_speed = KpiCard("Download Speed")
        self.kpi_ul_speed = KpiCard("Upload Speed")
        self.kpi_total_dl = KpiCard("Total Downloaded")
        self.kpi_total_ul = KpiCard("Total Uploaded")
        self.kpi_conns = KpiCard("Active Connections")
        self.kpi_events = KpiCard("Detected Events")
        self.kpi_alerts = KpiCard("Open Alerts")
        self.kpi_activity = KpiCard("Last Activity")

        cards = [
            self.kpi_status,
            self.kpi_iface,
            self.kpi_dl_speed,
            self.kpi_ul_speed,
            self.kpi_total_dl,
            self.kpi_total_ul,
            self.kpi_conns,
            self.kpi_events,
            self.kpi_alerts,
            self.kpi_activity,
        ]
        for idx, card in enumerate(cards):
            grid.addWidget(card, idx // 5, idx % 5)
        layout.addLayout(grid)

        chart_card = QFrame()
        chart_card.setObjectName("Card")
        chart_layout = QVBoxLayout(chart_card)
        chart_title = QLabel("Real-Time Network Throughput")
        chart_title.setObjectName("CardTitle")
        self.traffic_chart = TrafficChartWidget()
        chart_layout.addWidget(chart_title)
        chart_layout.addWidget(self.traffic_chart)
        layout.addWidget(chart_card, 1)

        recent_card = QFrame()
        recent_card.setObjectName("Card")
        recent_layout = QVBoxLayout(recent_card)
        recent_header = QHBoxLayout()
        recent_title = QLabel("Recent Security Events (Latest 5)")
        recent_title.setObjectName("CardTitle")
        open_alerts_btn = QPushButton("Open Alerts Center")
        open_alerts_btn.clicked.connect(lambda: self._switch_page(6))
        recent_header.addWidget(recent_title)
        recent_header.addStretch()
        recent_header.addWidget(open_alerts_btn)
        recent_layout.addLayout(recent_header)

        self.overview_events_table = QTableWidget(0, 5)
        self.overview_events_table.setHorizontalHeaderLabels(
            ["Time", "Severity", "Type", "Description", "Status"]
        )
        self.overview_events_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.overview_events_table.setAlternatingRowColors(True)
        self.overview_events_table.setMaximumHeight(175)
        recent_layout.addWidget(self.overview_events_table)
        layout.addWidget(recent_card)
        return page

    # --- Page 2: Network ---

    def _build_network_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        top = QHBoxLayout()
        header = QLabel("Network Interfaces & History")
        header.setObjectName("PageHeader")
        top.addWidget(header)
        top.addStretch()
        top.addWidget(QLabel("Selected Interface:"))
        self.iface_combo = QComboBox()
        self.iface_combo.addItem("auto")
        self.iface_combo.currentTextChanged.connect(self._on_interface_selected)
        top.addWidget(self.iface_combo)
        layout.addLayout(top)

        self.iface_table = QTableWidget(0, 7)
        self.iface_table.setHorizontalHeaderLabels(
            ["Interface", "State", "IPv4", "MAC", "Download/s", "Upload/s", "Total Recv / Sent"]
        )
        self.iface_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.iface_table.setAlternatingRowColors(True)
        layout.addWidget(self.iface_table, 1)

        hist_label = QLabel("Recent Network Usage History")
        hist_label.setObjectName("CardTitle")
        layout.addWidget(hist_label)

        self.net_history_table = QTableWidget(0, 5)
        self.net_history_table.setHorizontalHeaderLabels(
            ["Timestamp", "Interface", "Download/s", "Upload/s", "Active Connections"]
        )
        self.net_history_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.net_history_table.setAlternatingRowColors(True)
        layout.addWidget(self.net_history_table, 1)
        return page

    # --- Page 3: Connections ---

    def _build_connections_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        top = QHBoxLayout()
        header = QLabel("Active Connections")
        header.setObjectName("PageHeader")
        top.addWidget(header)
        top.addStretch()

        self.conn_search = QLineEdit()
        self.conn_search.setPlaceholderText("Filter by IP, port, process...")
        self.conn_search.textChanged.connect(self._refresh_connections_table)
        top.addWidget(self.conn_search)

        self.conn_proto_filter = QComboBox()
        self.conn_proto_filter.addItems(["ALL", "TCP", "UDP"])
        self.conn_proto_filter.currentTextChanged.connect(self._refresh_connections_table)
        top.addWidget(self.conn_proto_filter)
        layout.addLayout(top)

        self.conn_table = QTableWidget(0, 8)
        self.conn_table.setHorizontalHeaderLabels(
            ["Protocol", "Local Address", "Local Port", "Remote Address", "Remote Port", "Status", "Process", "PID"]
        )
        self.conn_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.conn_table.setAlternatingRowColors(True)
        layout.addWidget(self.conn_table, 1)
        return page

    # --- Page 4: Processes ---

    def _build_processes_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        header = QLabel("Process Network Activity")
        header.setObjectName("PageHeader")
        layout.addWidget(header)

        self.proc_table = QTableWidget(0, 6)
        self.proc_table.setHorizontalHeaderLabels(
            ["Process", "PID", "User", "Connections", "Remote Endpoints", "Application Path"]
        )
        self.proc_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.proc_table.setAlternatingRowColors(True)
        layout.addWidget(self.proc_table, 1)
        return page

    # --- Page 5: Devices ---

    def _build_devices_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        header = QLabel("Observed Devices (Passive Telemetry)")
        header.setObjectName("PageHeader")
        layout.addWidget(header)

        self.dev_table = QTableWidget(0, 6)
        self.dev_table.setHorizontalHeaderLabels(
            ["IP Address", "MAC Address", "Device Name", "Last Seen", "Traffic Volume", "Event Count"]
        )
        self.dev_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.dev_table.setAlternatingRowColors(True)
        layout.addWidget(self.dev_table, 1)
        return page

    # --- Page 6: Threat Detection ---

    def _build_detection_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        header = QLabel("Threat Detection Rules & Demo Scenarios")
        header.setObjectName("PageHeader")
        layout.addWidget(header)

        self.rules_table = QTableWidget(0, 4)
        self.rules_table.setHorizontalHeaderLabels(
            ["Enabled", "Rule", "Category", "Description"]
        )
        self.rules_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.rules_table.setAlternatingRowColors(True)
        layout.addWidget(self.rules_table, 1)
        self._populate_rules_table()

        cfg_card = QFrame()
        cfg_card.setObjectName("Card")
        cfg_form = QFormLayout(cfg_card)
        self.spike_mult_spin = QDoubleSpinBox()
        self.spike_mult_spin.setRange(1.5, 50.0)
        self.spike_mult_spin.setValue(self.service.config.traffic_spike_multiplier)
        self.spike_mult_spin.setToolTip("Alert when speed exceeds rolling baseline by this multiplier.")

        self.spike_mb_spin = QDoubleSpinBox()
        self.spike_mb_spin.setRange(0.1, 1000.0)
        self.spike_mb_spin.setValue(self.service.config.traffic_spike_min_bps / 1_000_000.0)
        self.spike_mb_spin.setToolTip("Minimum speed in MB/s required before a traffic spike alert triggers.")

        self.fanout_spin = QSpinBox()
        self.fanout_spin.setRange(5, 500)
        self.fanout_spin.setValue(self.service.config.fanout_threshold)
        self.fanout_spin.setToolTip("Alert when one process connects to at least this many unique remote IPs.")

        self.custom_ports_edit = QLineEdit(
            ", ".join(str(p) for p in self.service.config.custom_watched_ports)
        )
        self.custom_ports_edit.setPlaceholderText("e.g. 2222, 8443")

        self.custom_iocs_edit = QLineEdit(
            ", ".join(self.service.config.custom_ioc_ips)
        )
        self.custom_iocs_edit.setPlaceholderText("e.g. 203.0.113.10, 198.51.100.99")

        save_rules_btn = QPushButton("Save Rule Settings")
        save_rules_btn.setObjectName("PrimaryButton")
        save_rules_btn.clicked.connect(self._save_rule_settings)

        cfg_form.addRow("Traffic Spike Multiplier (x):", self.spike_mult_spin)
        cfg_form.addRow("Minimum Spike Rate (MB/s):", self.spike_mb_spin)
        cfg_form.addRow("Connection Fan-Out Threshold:", self.fanout_spin)
        cfg_form.addRow("Custom Watched Ports:", self.custom_ports_edit)
        cfg_form.addRow("Custom Local IOC IPs:", self.custom_iocs_edit)
        cfg_form.addRow("", save_rules_btn)
        layout.addWidget(cfg_card)

        demo_card = QFrame()
        demo_card.setObjectName("Card")
        demo_layout = QHBoxLayout(demo_card)
        demo_layout.addWidget(QLabel("Demo Scenario Injection:"))

        scenarios: list[tuple[str, DemoScenario]] = [
            ("Traffic Spike", "traffic_spike"),
            ("Suspicious Process (/tmp)", "suspicious_process"),
            ("Suspicious DNS", "suspicious_dns"),
            ("New LAN Device", "new_device"),
        ]
        for label, key in scenarios:
            btn = QPushButton(label)
            btn.clicked.connect(lambda checked=False, s=key: self._inject_demo_scenario(s))
            demo_layout.addWidget(btn)
        demo_layout.addStretch()
        layout.addWidget(demo_card)
        return page

    def _populate_rules_table(self) -> None:
        rules = self.service.detection_engine.rules
        disabled = set(self.service.config.disabled_rules)
        self.rules_table.setRowCount(len(rules))
        for row, rule in enumerate(rules):
            chk = QCheckBox()
            chk.setChecked(rule.rule_id not in disabled)
            chk.stateChanged.connect(
                lambda state, rid=rule.rule_id: self._toggle_rule(rid, state == Qt.CheckState.Checked.value)
            )
            self.rules_table.setCellWidget(row, 0, chk)
            self.rules_table.setItem(row, 1, _table_item(rule.name))
            self.rules_table.setItem(row, 2, _table_item(rule.category.value))
            self.rules_table.setItem(row, 3, _table_item(rule.description))

    # --- Page 7: Alerts ---

    def _build_alerts_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        top = QHBoxLayout()
        header = QLabel("Security Alerts Center")
        header.setObjectName("PageHeader")
        top.addWidget(header)
        top.addStretch()

        self.alert_search = QLineEdit()
        self.alert_search.setPlaceholderText("Search alerts...")
        self.alert_search.textChanged.connect(self._refresh_alerts_table)
        top.addWidget(self.alert_search)

        self.alert_sev_filter = QComboBox()
        self.alert_sev_filter.addItems(["ALL", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"])
        self.alert_sev_filter.currentTextChanged.connect(self._refresh_alerts_table)
        top.addWidget(self.alert_sev_filter)

        self.alert_status_filter = QComboBox()
        self.alert_status_filter.addItems(["ALL", "NEW", "ACKNOWLEDGED", "FALSE_POSITIVE", "RESOLVED"])
        self.alert_status_filter.currentTextChanged.connect(self._refresh_alerts_table)
        top.addWidget(self.alert_status_filter)
        layout.addLayout(top)

        self.alerts_table = QTableWidget(0, 6)
        self.alerts_table.setHorizontalHeaderLabels(
            ["Time", "Severity", "Type", "Description", "Confidence", "Status"]
        )
        self.alerts_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.alerts_table.setAlternatingRowColors(True)
        self.alerts_table.itemSelectionChanged.connect(self._on_alert_selected)
        layout.addWidget(self.alerts_table, 1)

        self.alert_details = QTextEdit()
        self.alert_details.setReadOnly(True)
        self.alert_details.setMaximumHeight(140)
        layout.addWidget(self.alert_details)

        actions = QHBoxLayout()
        ack_btn = QPushButton("Acknowledge")
        ack_btn.clicked.connect(lambda: self._update_selected_alert(EventStatus.ACKNOWLEDGED))
        fp_btn = QPushButton("Mark False Positive")
        fp_btn.clicked.connect(lambda: self._update_selected_alert(EventStatus.FALSE_POSITIVE))
        res_btn = QPushButton("Resolve")
        res_btn.setObjectName("PrimaryButton")
        res_btn.clicked.connect(lambda: self._update_selected_alert(EventStatus.RESOLVED))
        actions.addWidget(ack_btn)
        actions.addWidget(fp_btn)
        actions.addWidget(res_btn)
        actions.addStretch()
        layout.addLayout(actions)
        return page

    # --- Page 8: Reports ---

    def _build_reports_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        header = QLabel("Local Security & Network Reports")
        header.setObjectName("PageHeader")
        layout.addWidget(header)

        card = QFrame()
        card.setObjectName("Card")
        form = QFormLayout(card)

        self.report_type_combo = QComboBox()
        self.report_type_combo.addItem("Daily Network Report", "daily")
        self.report_type_combo.addItem("Weekly Network Report", "weekly")
        self.report_type_combo.addItem("Security Events Report", "security_events")
        self.report_type_combo.addItem("Application Network Activity Report", "application_activity")

        self.report_fmt_combo = QComboBox()
        self.report_fmt_combo.addItems(["json", "csv", "pdf"])

        export_btn = QPushButton("Export Report...")
        export_btn.setObjectName("PrimaryButton")
        export_btn.clicked.connect(self._export_report)

        form.addRow("Report Type:", self.report_type_combo)
        form.addRow("Format:", self.report_fmt_combo)
        form.addRow("", export_btn)
        layout.addWidget(card)

        self.report_status_label = QLabel("")
        layout.addWidget(self.report_status_label)
        layout.addStretch()
        return page

    # --- Page 9: Settings ---

    def _build_settings_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        header = QLabel("Settings")
        header.setObjectName("PageHeader")
        layout.addWidget(header)

        card = QFrame()
        card.setObjectName("Card")
        form = QFormLayout(card)

        self.poll_spin = QDoubleSpinBox()
        self.poll_spin.setRange(1.0, 60.0)
        self.poll_spin.setValue(self.service.config.poll_interval_sec)

        self.retention_spin = QSpinBox()
        self.retention_spin.setRange(1, 365)
        self.retention_spin.setValue(self.service.config.retention_days)

        self.notif_check = QCheckBox("Enable Desktop Notifications")
        self.notif_check.setChecked(self.service.config.notifications_enabled)

        self.min_sev_combo = QComboBox()
        self.min_sev_combo.addItems(["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"])
        self.min_sev_combo.setCurrentText(self.service.config.min_notification_severity)

        self.tray_check = QCheckBox("Keep monitoring in System Tray when window closes")
        self.tray_check.setChecked(self.service.config.minimize_to_tray)

        self.demo_check = QCheckBox("Enable Demo Mode (offline simulated telemetry)")
        self.demo_check.setChecked(self.service.config.demo_mode)

        self.zeek_dir_edit = QLineEdit(self.service.config.zeek_log_dir)
        self.zeek_dir_edit.setPlaceholderText("Optional: /var/log/zeek/current")

        save_btn = QPushButton("Save Settings")
        save_btn.setObjectName("PrimaryButton")
        save_btn.clicked.connect(self._save_settings)

        clear_btn = QPushButton("Clear Telemetry & Event History")
        clear_btn.setObjectName("DangerButton")
        clear_btn.clicked.connect(self._clear_history)

        form.addRow("Poll Interval (sec):", self.poll_spin)
        form.addRow("History Retention (days):", self.retention_spin)
        form.addRow("Notifications:", self.notif_check)
        form.addRow("Minimum Notification Severity:", self.min_sev_combo)
        form.addRow("Background Tray:", self.tray_check)
        form.addRow("Demo Mode:", self.demo_check)
        form.addRow("Zeek Log Directory:", self.zeek_dir_edit)
        form.addRow("", save_btn)
        form.addRow("", clear_btn)

        layout.addWidget(card)
        layout.addStretch()
        return page

    # --- System Tray ---

    def _setup_tray(self) -> None:
        self.tray_icon = QSystemTrayIcon(_create_tray_icon(), self)
        menu = QMenu()

        open_act = QAction("Open Dashboard", self)
        open_act.triggered.connect(self._restore_from_tray)
        menu.addAction(open_act)

        self.tray_status_act = QAction("Status: Active | Alerts: 0", self)
        self.tray_status_act.setEnabled(False)
        menu.addAction(self.tray_status_act)

        self.tray_toggle_act = QAction("Pause Monitoring", self)
        self.tray_toggle_act.triggered.connect(self._toggle_monitoring)
        menu.addAction(self.tray_toggle_act)

        menu.addSeparator()
        quit_act = QAction("Quit", self)
        quit_act.triggered.connect(self._quit_app)
        menu.addAction(quit_act)

        self.tray_icon.setContextMenu(menu)
        self.tray_icon.activated.connect(
            lambda reason: self._restore_from_tray()
            if reason == QSystemTrayIcon.ActivationReason.Trigger
            else None
        )
        self.tray_icon.show()

    def _show_tray_notification(self, title: str, body: str, severity: Severity) -> None:
        icon = (
            QSystemTrayIcon.MessageIcon.Critical
            if severity in (Severity.HIGH, Severity.CRITICAL)
            else QSystemTrayIcon.MessageIcon.Information
        )
        self.tray_icon.showMessage(title, body, icon, 5000)

    def _restore_from_tray(self) -> None:
        self.showNormal()
        self.activateWindow()

    def _quit_app(self) -> None:
        self._force_quit = True
        self.close()

    def closeEvent(self, event) -> None:  # type: ignore[override]
        if not self._force_quit and self.service.config.minimize_to_tray and self.tray_icon.isVisible():
            event.ignore()
            self.hide()
            return
        self._timer.stop()
        self.service.close()
        event.accept()

    # --- Actions & Refresh ---

    def _on_poll_tick(self) -> None:
        snap = self.service.poll_once()
        self._last_snapshot = snap

        self.kpi_status.set_value(
            snap.network_status,
            "#10B981" if snap.monitoring_active else "#F59E0B",
        )
        self.kpi_iface.set_value(snap.active_interface)
        self.kpi_dl_speed.set_value(format_speed(snap.download_bps), "#3B82F6")
        self.kpi_ul_speed.set_value(format_speed(snap.upload_bps), "#10B981")
        self.kpi_total_dl.set_value(format_bytes(snap.total_downloaded))
        self.kpi_total_ul.set_value(format_bytes(snap.total_uploaded))
        self.kpi_conns.set_value(str(snap.active_connections_count))
        self.kpi_events.set_value(str(snap.detected_events_count))
        self.kpi_alerts.set_value(
            str(snap.open_alerts_count),
            "#EF4444" if snap.open_alerts_count > 0 else "#10B981",
        )
        self.kpi_activity.set_value(snap.last_activity[11:19] + " UTC")

        self.traffic_chart.append_sample(snap.download_bps, snap.upload_bps)

        self.tray_status_act.setText(
            f"Status: {'Active' if snap.monitoring_active else 'Paused'} | Alerts: {snap.open_alerts_count}"
        )

        # Update interface combo options without resetting user choice
        known_ifaces = {self.iface_combo.itemText(i) for i in range(self.iface_combo.count())}
        for iface in snap.interfaces:
            if iface.name not in known_ifaces:
                self.iface_combo.addItem(iface.name)

        self._refresh_interfaces_table(snap)
        self._refresh_connections_table()
        self._refresh_processes_table(snap)
        self._refresh_devices_table(snap)
        self._refresh_overview_recent_events()
        if snap.new_events:
            self._refresh_alerts_table()

    def _refresh_overview_recent_events(self) -> None:
        recent = self.service.alert_manager.list_events(limit=5)
        self.overview_events_table.setRowCount(len(recent))
        for r, ev in enumerate(recent):
            self.overview_events_table.setItem(r, 0, _table_item(ev.timestamp[:19]))
            sev_item = _table_item(ev.severity.value)
            if ev.severity == Severity.CRITICAL:
                sev_item.setForeground(QColor("#EF4444"))
            elif ev.severity == Severity.HIGH:
                sev_item.setForeground(QColor("#F59E0B"))
            self.overview_events_table.setItem(r, 1, sev_item)
            self.overview_events_table.setItem(r, 2, _table_item(ev.event_type))
            self.overview_events_table.setItem(r, 3, _table_item(ev.description))
            self.overview_events_table.setItem(r, 4, _table_item(ev.status.value))

    def _refresh_interfaces_table(self, snap: DashboardSnapshot) -> None:
        self.iface_table.setRowCount(len(snap.interfaces))
        for r, iface in enumerate(snap.interfaces):
            self.iface_table.setItem(r, 0, _table_item(iface.name))
            self.iface_table.setItem(r, 1, _table_item("UP" if iface.is_up else "DOWN"))
            self.iface_table.setItem(r, 2, _table_item(iface.ipv4 or "-"))
            self.iface_table.setItem(r, 3, _table_item(iface.mac or "-"))
            self.iface_table.setItem(r, 4, _table_item(format_speed(iface.download_bps)))
            self.iface_table.setItem(r, 5, _table_item(format_speed(iface.upload_bps)))
            self.iface_table.setItem(
                r, 6, _table_item(f"{format_bytes(iface.bytes_recv)} / {format_bytes(iface.bytes_sent)}")
            )

        history = self.service.db.get_recent_network_stats(
            self.service.config.selected_interface, limit=30
        )
        self.net_history_table.setRowCount(len(history))
        for r, row in enumerate(reversed(history)):
            self.net_history_table.setItem(r, 0, _table_item(str(row["timestamp"])[:19]))
            self.net_history_table.setItem(r, 1, _table_item(str(row["interface"])))
            self.net_history_table.setItem(r, 2, _table_item(format_speed(float(row["download_bps"]))))
            self.net_history_table.setItem(r, 3, _table_item(format_speed(float(row["upload_bps"]))))
            self.net_history_table.setItem(r, 4, _table_item(str(row["active_connections"])))

    def _refresh_connections_table(self) -> None:
        if self._last_snapshot is None:
            return
        q = self.conn_search.text().strip().lower()
        proto = self.conn_proto_filter.currentText()
        rows = [
            c
            for c in self._last_snapshot.connections
            if (proto == "ALL" or c.protocol == proto)
            and (
                not q
                or q in c.local_address.lower()
                or q in c.remote_address.lower()
                or q in c.process_name.lower()
                or q in str(c.remote_port)
            )
        ]
        self.conn_table.setRowCount(len(rows))
        for r, c in enumerate(rows):
            self.conn_table.setItem(r, 0, _table_item(c.protocol))
            self.conn_table.setItem(r, 1, _table_item(c.local_address))
            self.conn_table.setItem(r, 2, _table_item(str(c.local_port)))
            self.conn_table.setItem(r, 3, _table_item(c.remote_address or "-"))
            self.conn_table.setItem(r, 4, _table_item(str(c.remote_port) if c.remote_port else "-"))
            self.conn_table.setItem(r, 5, _table_item(c.status))
            self.conn_table.setItem(r, 6, _table_item(c.process_name or "-"))
            self.conn_table.setItem(r, 7, _table_item(str(c.pid) if c.pid is not None else "-"))

    def _refresh_processes_table(self, snap: DashboardSnapshot) -> None:
        self.proc_table.setRowCount(len(snap.processes))
        for r, p in enumerate(snap.processes):
            self.proc_table.setItem(r, 0, _table_item(p.name))
            self.proc_table.setItem(r, 1, _table_item(str(p.pid)))
            self.proc_table.setItem(r, 2, _table_item(p.username or "-"))
            self.proc_table.setItem(r, 3, _table_item(str(p.connection_count)))
            self.proc_table.setItem(r, 4, _table_item(", ".join(p.remote_endpoints[:4]) or "-"))
            self.proc_table.setItem(r, 5, _table_item(p.exe_path or "-"))

    def _refresh_devices_table(self, snap: DashboardSnapshot) -> None:
        self.dev_table.setRowCount(len(snap.devices))
        for r, d in enumerate(snap.devices):
            self.dev_table.setItem(r, 0, _table_item(d.ip_address))
            self.dev_table.setItem(r, 1, _table_item(d.mac_address or "-"))
            self.dev_table.setItem(r, 2, _table_item(d.device_name or "-"))
            self.dev_table.setItem(r, 3, _table_item(d.last_seen[:19]))
            self.dev_table.setItem(r, 4, _table_item(format_bytes(d.bytes_total)))
            self.dev_table.setItem(r, 5, _table_item(str(d.event_count)))

    def _refresh_alerts_table(self) -> None:
        sev_txt = self.alert_sev_filter.currentText()
        st_txt = self.alert_status_filter.currentText()
        sev = Severity(sev_txt) if sev_txt != "ALL" else None
        st = EventStatus(st_txt) if st_txt != "ALL" else None
        events = self.service.alert_manager.list_events(
            severity=sev,
            status=st,
            search=self.alert_search.text().strip(),
        )
        self._current_alerts = events
        self.alerts_table.setRowCount(len(events))
        for r, ev in enumerate(events):
            self.alerts_table.setItem(r, 0, _table_item(ev.timestamp[:19]))
            sev_item = _table_item(ev.severity.value)
            if ev.severity == Severity.CRITICAL:
                sev_item.setForeground(QColor("#EF4444"))
            elif ev.severity == Severity.HIGH:
                sev_item.setForeground(QColor("#F59E0B"))
            self.alerts_table.setItem(r, 1, sev_item)
            self.alerts_table.setItem(r, 2, _table_item(ev.event_type))
            self.alerts_table.setItem(r, 3, _table_item(ev.description))
            self.alerts_table.setItem(r, 4, _table_item(f"{ev.confidence_score:.2f}"))
            self.alerts_table.setItem(r, 5, _table_item(ev.status.value))

    def _on_alert_selected(self) -> None:
        rows = self.alerts_table.selectionModel().selectedRows()
        if not rows or not hasattr(self, "_current_alerts"):
            return
        idx = rows[0].row()
        if 0 <= idx < len(self._current_alerts):
            ev = self._current_alerts[idx]
            self.alert_details.setPlainText(
                f"Event ID: {ev.event_id}\n"
                f"Category: {ev.category.value} | Severity: {ev.severity.value} | Status: {ev.status.value}\n"
                f"Process: {ev.related_process or '-'} (PID {ev.related_pid or '-'})\n"
                f"Remote Address: {ev.remote_address or '-'}\n"
                f"Detection Reason: {ev.detection_reason}\n"
                f"Recommended Investigation: {ev.recommended_investigation}"
            )

    def _update_selected_alert(self, status: EventStatus) -> None:
        rows = self.alerts_table.selectionModel().selectedRows()
        if not rows or not hasattr(self, "_current_alerts"):
            return
        idx = rows[0].row()
        if 0 <= idx < len(self._current_alerts):
            ev = self._current_alerts[idx]
            if status == EventStatus.ACKNOWLEDGED:
                self.service.alert_manager.acknowledge(ev.event_id)
            elif status == EventStatus.FALSE_POSITIVE:
                self.service.alert_manager.mark_false_positive(ev.event_id)
            else:
                self.service.alert_manager.resolve(ev.event_id)
            self._refresh_alerts_table()

    def _toggle_monitoring(self) -> None:
        new_state = not self.service.monitoring_active
        self.service.set_monitoring_active(new_state)
        self.pause_btn.setText("Pause Monitoring" if new_state else "Resume Monitoring")
        self.tray_toggle_act.setText("Pause Monitoring" if new_state else "Resume Monitoring")
        self._on_poll_tick()

    def _on_interface_selected(self, iface_name: str) -> None:
        self.service.config.selected_interface = iface_name
        self.service.save_config()

    def _toggle_rule(self, rule_id: str, enabled: bool) -> None:
        disabled = set(self.service.config.disabled_rules)
        if enabled:
            disabled.discard(rule_id)
        else:
            disabled.add(rule_id)
        self.service.config.disabled_rules = sorted(disabled)
        self.service.save_config()

    def _save_rule_settings(self) -> None:
        cfg = self.service.config
        cfg.traffic_spike_multiplier = float(self.spike_mult_spin.value())
        cfg.traffic_spike_min_bps = float(self.spike_mb_spin.value()) * 1_000_000.0
        cfg.fanout_threshold = int(self.fanout_spin.value())

        ports: list[int] = []
        for token in self.custom_ports_edit.text().split(","):
            token = token.strip()
            if token.isdigit():
                ports.append(int(token))
        cfg.custom_watched_ports = ports

        cfg.custom_ioc_ips = [
            ip.strip() for ip in self.custom_iocs_edit.text().split(",") if ip.strip()
        ]
        self.service.save_config()
        QMessageBox.information(self, "Threat Detection", "Detection rule settings saved.")

    def _inject_demo_scenario(self, scenario: DemoScenario) -> None:
        if not self.service.config.demo_mode:
            self.service.set_demo_mode(True)
            self.demo_check.setChecked(True)
            self.demo_badge.setText("DEMO MODE")
        self.service.trigger_demo_scenario(scenario)
        self._on_poll_tick()

    def _export_report(self) -> None:
        rtype: ReportType = self.report_type_combo.currentData()
        fmt: ExportFormat = self.report_fmt_combo.currentText()  # type: ignore[assignment]
        default_name = f"nsm_{rtype}_report.{fmt}"
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Report",
            str(Path.home() / default_name),
            f"*.{fmt}",
        )
        if not path:
            return
        procs = self._last_snapshot.processes if self._last_snapshot else []
        out = self.service.report_exporter.export(rtype, fmt, path, processes=procs)
        self.report_status_label.setText(f"Report exported successfully: {out}")

    def _save_settings(self) -> None:
        cfg = self.service.config
        cfg.poll_interval_sec = float(self.poll_spin.value())
        cfg.retention_days = int(self.retention_spin.value())
        cfg.notifications_enabled = self.notif_check.isChecked()
        cfg.min_notification_severity = self.min_sev_combo.currentText()
        cfg.minimize_to_tray = self.tray_check.isChecked()
        cfg.demo_mode = self.demo_check.isChecked()
        cfg.zeek_log_dir = self.zeek_dir_edit.text().strip()
        self.service.save_config()
        self.service.run_retention_cleanup()
        self._timer.setInterval(int(cfg.poll_interval_sec * 1000))
        self.demo_badge.setText("DEMO MODE" if cfg.demo_mode else "LIVE MODE")
        QMessageBox.information(self, "Settings", "Settings saved locally.")

    def _on_ghost_easter_egg(self) -> None:
        self.ghost_footer.setText("IN THE MIST · ZERO TELEMETRY")
        QMessageBox.information(
            self,
            "Ghost Tool // Silent Watch",
            "\"We're all that's left.\"\n\n"
            "Local-only telemetry verified. Zero outbound beacons, zero cloud dependencies.",
        )

    def _clear_history(self) -> None:
        reply = QMessageBox.question(
            self,
            "Clear History",
            "Delete all locally stored statistics, connections, devices, and security events?",
        )
        if reply == QMessageBox.StandardButton.Yes:
            self.service.db.clear_history()
            self._refresh_alerts_table()
            self._on_poll_tick()
