"""Core backend orchestrator tying collectors, analysis, detection, alerts, and storage."""

from __future__ import annotations

from nsm.alerts.manager import AlertManager
from nsm.alerts.notifier import NotificationManager
from nsm.analysis.traffic import TrafficAnalyzer
from nsm.collectors.devices import DeviceCollector
from nsm.collectors.network import NetworkCollector
from nsm.collectors.processes import ProcessCollector
from nsm.collectors.zeek_adapter import ZeekAdapter
from nsm.core.config import AppConfig
from nsm.core.demo import DemoDataGenerator, DemoScenario
from nsm.core.models import DashboardSnapshot, utc_now_iso
from nsm.detection.engine import DetectionEngine
from nsm.helper.client import HelperClient
from nsm.reports.exporter import ReportExporter
from nsm.storage.database import LocalDatabase


class MonitorService:
    """Single-responsibility backend coordinator used by the GUI and headless CLI."""

    def __init__(self, config: AppConfig | None = None) -> None:
        initial_cfg = config or AppConfig()
        self.db = LocalDatabase(initial_cfg.db_path)
        self.config = self.db.load_config(initial_cfg)
        if config is not None and config.demo_mode:
            self.config.demo_mode = True

        self.network_collector = NetworkCollector()
        self.process_collector = ProcessCollector()
        self.device_collector = DeviceCollector()
        self.zeek_adapter = ZeekAdapter(self.config.zeek_log_dir)
        self.helper_client = HelperClient()
        self.traffic_analyzer = TrafficAnalyzer()
        self.detection_engine = DetectionEngine()
        self.notifier = NotificationManager()
        self.alert_manager = AlertManager(self.db, self.notifier)
        self.report_exporter = ReportExporter(self.db)
        self.demo_generator = DemoDataGenerator()

        self.monitoring_active: bool = True
        self.last_snapshot: DashboardSnapshot | None = None

    def set_monitoring_active(self, active: bool) -> None:
        self.monitoring_active = active

    def set_demo_mode(self, enabled: bool) -> None:
        self.config.demo_mode = enabled
        self.save_config()

    def trigger_demo_scenario(self, scenario: DemoScenario) -> None:
        self.demo_generator.trigger_scenario(scenario)

    def save_config(self) -> None:
        self.zeek_adapter.set_log_dir(self.config.zeek_log_dir)
        self.db.save_config(self.config)

    def run_retention_cleanup(self) -> int:
        return self.db.cleanup_old_records(self.config.retention_days)

    def poll_once(self) -> DashboardSnapshot:
        now = utc_now_iso()
        if not self.monitoring_active and self.last_snapshot is not None:
            return DashboardSnapshot(
                timestamp=now,
                monitoring_active=False,
                demo_mode=self.config.demo_mode,
                active_interface=self.last_snapshot.active_interface,
                network_status="Paused",
                download_bps=0.0,
                upload_bps=0.0,
                total_downloaded=self.last_snapshot.total_downloaded,
                total_uploaded=self.last_snapshot.total_uploaded,
                active_connections_count=len(self.last_snapshot.connections),
                detected_events_count=self.alert_manager.total_count(),
                open_alerts_count=self.alert_manager.open_count(),
                last_activity=self.last_snapshot.last_activity,
                interfaces=self.last_snapshot.interfaces,
                connections=self.last_snapshot.connections,
                processes=self.last_snapshot.processes,
                devices=self.last_snapshot.devices,
                new_events=[],
            )

        if self.config.demo_mode:
            interfaces, connections, processes, devices, dns_queries = (
                self.demo_generator.next_tick()
            )
            # Feed demo rates into traffic analyzer history so baseline rules work
            for iface in interfaces:
                dl_hist = self.traffic_analyzer._download_history.setdefault(
                    iface.name,
                    self.traffic_analyzer._download_history.get(iface.name)
                    or __import__("collections").deque(maxlen=60),
                )
                ul_hist = self.traffic_analyzer._upload_history.setdefault(
                    iface.name,
                    self.traffic_analyzer._upload_history.get(iface.name)
                    or __import__("collections").deque(maxlen=60),
                )
                dl_hist.append(iface.download_bps)
                ul_hist.append(iface.upload_bps)
        else:
            interfaces = self.network_collector.collect_interfaces()
            self.traffic_analyzer.update_rates(interfaces)
            helper_conns = self.helper_client.get_connections()
            connections = (
                helper_conns
                if helper_conns is not None
                else self.network_collector.collect_connections()
            )
            zeek_conns = self.zeek_adapter.read_new_connections()
            if zeek_conns:
                connections.extend(zeek_conns)
            processes = self.process_collector.collect_process_activity(connections)
            helper_devices = self.helper_client.get_neighbors()
            devices = (
                helper_devices
                if helper_devices is not None
                else self.device_collector.collect_devices(connections)
            )
            dns_queries = self.zeek_adapter.read_new_dns_queries()

        primary = self.network_collector.select_primary_interface(
            interfaces, self.config.selected_interface
        )

        if primary is not None:
            self.db.record_network_stat(primary, len(connections))
        if connections:
            self.db.upsert_connections(connections)
        if devices:
            self.db.upsert_devices(devices)

        new_events = self.detection_engine.evaluate(
            interfaces=interfaces,
            connections=connections,
            processes=processes,
            devices=devices,
            dns_queries=dns_queries,
            traffic_analyzer=self.traffic_analyzer,
            config=self.config,
        )
        if new_events:
            self.alert_manager.process_events(new_events, self.config)

        stored_devices = self.db.get_devices()
        snapshot = DashboardSnapshot(
            timestamp=now,
            monitoring_active=self.monitoring_active,
            demo_mode=self.config.demo_mode,
            active_interface=primary.name if primary else "none",
            network_status="Online (Demo)"
            if self.config.demo_mode
            else ("Online" if primary and primary.is_up else "Offline / Limited"),
            download_bps=primary.download_bps if primary else 0.0,
            upload_bps=primary.upload_bps if primary else 0.0,
            total_downloaded=primary.bytes_recv if primary else 0,
            total_uploaded=primary.bytes_sent if primary else 0,
            active_connections_count=len(connections),
            detected_events_count=self.alert_manager.total_count(),
            open_alerts_count=self.alert_manager.open_count(),
            last_activity=now,
            interfaces=interfaces,
            connections=connections,
            processes=processes,
            devices=stored_devices or devices,
            new_events=new_events,
        )
        self.last_snapshot = snapshot
        return snapshot

    def close(self) -> None:
        self.db.close()
