"""Unit tests for LocalDatabase (SQLite WAL storage, retention, and CRUD)."""

from datetime import datetime, timedelta, timezone

from nsm.core.config import AppConfig
from nsm.core.models import (
    ConnectionInfo,
    DetectionCategory,
    DeviceInfo,
    EventStatus,
    InterfaceStats,
    SecurityEvent,
    Severity,
)
from nsm.storage.database import LocalDatabase


def test_network_stats_and_connections(tmp_path) -> None:
    db = LocalDatabase(tmp_path / "test.db")
    try:
        stat = InterfaceStats(
            name="eth0",
            is_up=True,
            bytes_sent=1000,
            bytes_recv=5000,
            packets_sent=10,
            packets_recv=25,
            download_bps=2500.0,
            upload_bps=500.0,
        )
        db.record_network_stat(stat, active_connections=3)
        recent = db.get_recent_network_stats("eth0")
        assert len(recent) == 1
        assert recent[0]["download_bps"] == 2500.0

        conn = ConnectionInfo(
            protocol="TCP",
            local_address="192.168.1.10",
            local_port=50000,
            remote_address="93.184.216.34",
            remote_port=443,
            status="ESTABLISHED",
            process_name="firefox",
            pid=1234,
        )
        db.upsert_connections([conn])
        active = db.get_connections(active_only=True)
        assert len(active) == 1
        assert active[0].process_name == "firefox"

        # Next poll without conn marks it inactive
        db.upsert_connections([])
        assert len(db.get_connections(active_only=True)) == 0
        assert len(db.get_connections(active_only=False)) == 1
    finally:
        db.close()


def test_config_persistence_and_retention(tmp_path) -> None:
    db = LocalDatabase(tmp_path / "test.db")
    try:
        cfg = AppConfig(poll_interval_sec=5.0, retention_days=7, demo_mode=True)
        db.save_config(cfg)
        loaded = db.load_config()
        assert loaded.poll_interval_sec == 5.0
        assert loaded.retention_days == 7
        assert loaded.demo_mode is True

        old_ts = (datetime.now(timezone.utc) - timedelta(days=20)).isoformat()
        db.record_network_stat(
            InterfaceStats(
                name="eth0",
                is_up=True,
                bytes_sent=10,
                bytes_recv=20,
                packets_sent=1,
                packets_recv=1,
                timestamp=old_ts,
            ),
            active_connections=0,
        )
        deleted = db.cleanup_old_records(retention_days=7)
        assert deleted == 1

        db.insert_security_event(
            SecurityEvent(
                event_type="TEST",
                category=DetectionCategory.TRAFFIC_ANOMALIES,
                severity=Severity.LOW,
                description="test event",
                detection_reason="unit test",
                confidence_score=0.5,
                recommended_investigation="none",
            )
        )
        db.upsert_devices([DeviceInfo(ip_address="192.168.1.50")])
        db.clear_history()
        assert db.count_total_events() == 0
        assert db.get_devices() == []
    finally:
        db.close()
