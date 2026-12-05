"""Application configuration and XDG-compliant local paths."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
import os
from pathlib import Path
from typing import Any


def default_data_dir() -> Path:
    """Return XDG_DATA_HOME/nsm on Linux or ~/.local/share/nsm fallback."""
    xdg_data = os.environ.get("XDG_DATA_HOME")
    if xdg_data:
        return Path(xdg_data) / "nsm"
    return Path.home() / ".local" / "share" / "nsm"


def default_config_dir() -> Path:
    """Return XDG_CONFIG_HOME/nsm on Linux or ~/.config/nsm fallback."""
    xdg_config = os.environ.get("XDG_CONFIG_HOME")
    if xdg_config:
        return Path(xdg_config) / "nsm"
    return Path.home() / ".config" / "nsm"


@dataclass
class AppConfig:
    poll_interval_sec: float = 2.0
    selected_interface: str = "auto"
    retention_days: int = 30
    notifications_enabled: bool = True
    min_notification_severity: str = "MEDIUM"
    minimize_to_tray: bool = True
    demo_mode: bool = False
    zeek_log_dir: str = ""
    traffic_spike_multiplier: float = 5.0
    traffic_spike_min_bps: float = 1_000_000.0  # 1 MB/s
    fanout_threshold: int = 40
    custom_watched_ports: list[int] = field(default_factory=list)
    custom_ioc_ips: list[str] = field(default_factory=list)
    disabled_rules: list[str] = field(default_factory=list)
    db_path: str = field(default_factory=lambda: str(default_data_dir() / "nsm.db"))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AppConfig:
        valid_fields = {f for f in cls.__dataclass_fields__}
        filtered = {k: v for k, v in data.items() if k in valid_fields}
        return cls(**filtered)
