"""Core domain models and enumerations for Network Security Monitor."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any
import uuid


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]


class EventStatus(str, Enum):
    NEW = "NEW"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    RESOLVED = "RESOLVED"


class DetectionCategory(str, Enum):
    TRAFFIC_ANOMALIES = "Traffic Anomalies"
    UNUSUAL_CONNECTION_PATTERNS = "Unusual Connection Patterns"
    SUSPICIOUS_DNS_METADATA = "Suspicious DNS Metadata"
    UNEXPECTED_NETWORK_CHANGES = "Unexpected Network Changes"
    KNOWN_MALICIOUS_INDICATORS = "Known Malicious Indicators"
    UNUSUAL_APP_ACTIVITY = "Unusual Application Network Activity"


@dataclass(slots=True)
class InterfaceStats:
    name: str
    is_up: bool
    bytes_sent: int
    bytes_recv: int
    packets_sent: int
    packets_recv: int
    download_bps: float = 0.0
    upload_bps: float = 0.0
    ipv4: str = ""
    mac: str = ""
    timestamp: str = field(default_factory=utc_now_iso)


@dataclass(slots=True)
class ConnectionInfo:
    protocol: str
    local_address: str
    local_port: int
    remote_address: str
    remote_port: int
    status: str
    process_name: str = ""
    pid: int | None = None
    first_seen: str = field(default_factory=utc_now_iso)
    last_seen: str = field(default_factory=utc_now_iso)
    is_active: bool = True

    @property
    def conn_key(self) -> str:
        pid_part = str(self.pid) if self.pid is not None else "none"
        return (
            f"{self.protocol}|{self.local_address}:{self.local_port}|"
            f"{self.remote_address}:{self.remote_port}|{pid_part}"
        )


@dataclass(slots=True)
class ProcessNetInfo:
    pid: int
    name: str
    username: str = ""
    exe_path: str = ""
    connection_count: int = 0
    bytes_sent: int = 0
    bytes_recv: int = 0
    remote_endpoints: list[str] = field(default_factory=list)


@dataclass(slots=True)
class DeviceInfo:
    ip_address: str
    mac_address: str = ""
    device_name: str = ""
    first_seen: str = field(default_factory=utc_now_iso)
    last_seen: str = field(default_factory=utc_now_iso)
    bytes_total: int = 0
    event_count: int = 0


@dataclass(slots=True)
class DnsQueryMetadata:
    query_name: str
    query_type: str = "A"
    process_name: str = ""
    pid: int | None = None
    timestamp: str = field(default_factory=utc_now_iso)


@dataclass(slots=True)
class SecurityEvent:
    event_type: str
    category: DetectionCategory
    severity: Severity
    description: str
    detection_reason: str
    confidence_score: float
    recommended_investigation: str
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = field(default_factory=utc_now_iso)
    related_process: str = ""
    related_pid: int | None = None
    remote_address: str = ""
    status: EventStatus = EventStatus.NEW
    updated_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["category"] = self.category.value
        data["severity"] = self.severity.value
        data["status"] = self.status.value
        return data


@dataclass(slots=True)
class DashboardSnapshot:
    timestamp: str
    monitoring_active: bool
    demo_mode: bool
    active_interface: str
    network_status: str
    download_bps: float
    upload_bps: float
    total_downloaded: int
    total_uploaded: int
    active_connections_count: int
    detected_events_count: int
    open_alerts_count: int
    last_activity: str
    interfaces: list[InterfaceStats] = field(default_factory=list)
    connections: list[ConnectionInfo] = field(default_factory=list)
    processes: list[ProcessNetInfo] = field(default_factory=list)
    devices: list[DeviceInfo] = field(default_factory=list)
    new_events: list[SecurityEvent] = field(default_factory=list)
