"""Linux desktop notification dispatcher with Qt tray fallback."""

from __future__ import annotations

import platform
import shutil
import subprocess
from typing import Callable

from nsm.core.config import AppConfig
from nsm.core.models import SecurityEvent, Severity


class NotificationManager:
    """Sends desktop notifications when severity meets user configuration."""

    def __init__(
        self,
        tray_callback: Callable[[str, str, Severity], None] | None = None,
    ) -> None:
        self._tray_callback = tray_callback

    def set_tray_callback(
        self, cb: Callable[[str, str, Severity], None] | None
    ) -> None:
        self._tray_callback = cb

    def notify(self, event: SecurityEvent, config: AppConfig) -> bool:
        if not config.notifications_enabled:
            return False

        try:
            min_sev = Severity(config.min_notification_severity)
        except ValueError:
            min_sev = Severity.MEDIUM

        if event.severity.rank < min_sev.rank:
            return False

        title = f"NSM [{event.severity.value}]: {event.event_type}"
        body = f"{event.description}\n{event.detection_reason}"

        if self._tray_callback is not None:
            try:
                self._tray_callback(title, body, event.severity)
                return True
            except Exception:
                pass

        if platform.system().lower() == "linux" and shutil.which("notify-send"):
            urgency = "critical" if event.severity in (Severity.HIGH, Severity.CRITICAL) else "normal"
            try:
                subprocess.Popen(
                    ["notify-send", "-u", urgency, "-a", "Network Security Monitor", title, body],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                return True
            except OSError:
                return False

        return False
