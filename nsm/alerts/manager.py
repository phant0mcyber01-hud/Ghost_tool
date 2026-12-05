"""Alert lifecycle manager (create, filter, acknowledge, false positive, resolve)."""

from __future__ import annotations

from nsm.alerts.notifier import NotificationManager
from nsm.core.config import AppConfig
from nsm.core.models import EventStatus, SecurityEvent, Severity
from nsm.storage.database import LocalDatabase


class AlertManager:
    """Coordinates alert persistence, status transitions, and desktop notifications."""

    def __init__(
        self,
        db: LocalDatabase,
        notifier: NotificationManager | None = None,
    ) -> None:
        self.db = db
        self.notifier = notifier or NotificationManager()

    def process_events(
        self, events: list[SecurityEvent], config: AppConfig
    ) -> list[SecurityEvent]:
        for event in events:
            self.db.insert_security_event(event)
            self.notifier.notify(event, config)
        return events

    def list_events(
        self,
        severity: Severity | None = None,
        status: EventStatus | None = None,
        search: str = "",
        limit: int = 500,
    ) -> list[SecurityEvent]:
        return self.db.get_security_events(
            severity=severity,
            status=status,
            search=search,
            limit=limit,
        )

    def acknowledge(self, event_id: str) -> bool:
        return self.db.update_event_status(event_id, EventStatus.ACKNOWLEDGED)

    def mark_false_positive(self, event_id: str) -> bool:
        return self.db.update_event_status(event_id, EventStatus.FALSE_POSITIVE)

    def resolve(self, event_id: str) -> bool:
        return self.db.update_event_status(event_id, EventStatus.RESOLVED)

    def open_count(self) -> int:
        return self.db.count_open_alerts()

    def total_count(self) -> int:
        return self.db.count_total_events()
