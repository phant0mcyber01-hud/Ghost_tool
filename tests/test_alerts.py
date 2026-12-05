"""Unit tests for AlertManager and NotificationManager."""

from nsm.alerts.manager import AlertManager
from nsm.alerts.notifier import NotificationManager
from nsm.core.config import AppConfig
from nsm.core.models import DetectionCategory, EventStatus, SecurityEvent, Severity
from nsm.storage.database import LocalDatabase


def test_alert_lifecycle_and_notifications(tmp_path) -> None:
    db = LocalDatabase(tmp_path / "alerts.db")
    received: list[tuple[str, Severity]] = []
    notifier = NotificationManager(tray_callback=lambda t, b, s: received.append((t, s)))
    manager = AlertManager(db, notifier)
    cfg = AppConfig(notifications_enabled=True, min_notification_severity="MEDIUM")

    try:
        low_ev = SecurityEvent(
            event_type="LOW_EVENT",
            category=DetectionCategory.UNEXPECTED_NETWORK_CHANGES,
            severity=Severity.LOW,
            description="low",
            detection_reason="test",
            confidence_score=0.5,
            recommended_investigation="none",
        )
        high_ev = SecurityEvent(
            event_type="HIGH_EVENT",
            category=DetectionCategory.KNOWN_MALICIOUS_INDICATORS,
            severity=Severity.HIGH,
            description="high",
            detection_reason="test",
            confidence_score=0.9,
            recommended_investigation="check",
        )

        manager.process_events([low_ev, high_ev], cfg)
        assert len(received) == 1  # Only HIGH meets MEDIUM threshold
        assert manager.open_count() == 2

        assert manager.acknowledge(low_ev.event_id)
        assert manager.mark_false_positive(high_ev.event_id)
        assert manager.open_count() == 0

        fps = manager.list_events(status=EventStatus.FALSE_POSITIVE)
        assert len(fps) == 1
        assert fps[0].event_id == high_ev.event_id

        assert manager.resolve(low_ev.event_id)
        resolved = manager.list_events(status=EventStatus.RESOLVED)
        assert len(resolved) == 1
    finally:
        db.close()
