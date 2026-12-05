"""Local SQLite storage with WAL mode, thread safety, and retention cleanup."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any

from nsm.core.config import AppConfig
from nsm.core.models import (
    ConnectionInfo,
    DetectionCategory,
    DeviceInfo,
    EventStatus,
    InterfaceStats,
    SecurityEvent,
    Severity,
    utc_now_iso,
)


class LocalDatabase:
    """Thread-safe local SQLite repository for NSM telemetry and alerts."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute("PRAGMA foreign_keys=ON;")

            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS network_stats (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    interface TEXT NOT NULL,
                    bytes_sent INTEGER NOT NULL,
                    bytes_recv INTEGER NOT NULL,
                    download_bps REAL NOT NULL,
                    upload_bps REAL NOT NULL,
                    active_connections INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_network_stats_ts_iface
                    ON network_stats(timestamp, interface);

                CREATE TABLE IF NOT EXISTS connections (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    conn_key TEXT UNIQUE NOT NULL,
                    protocol TEXT NOT NULL,
                    local_address TEXT NOT NULL,
                    local_port INTEGER NOT NULL,
                    remote_address TEXT NOT NULL,
                    remote_port INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    process_name TEXT,
                    pid INTEGER,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 1
                );
                CREATE INDEX IF NOT EXISTS idx_connections_active
                    ON connections(is_active, last_seen);

                CREATE TABLE IF NOT EXISTS devices (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_address TEXT UNIQUE NOT NULL,
                    mac_address TEXT,
                    device_name TEXT,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    bytes_total INTEGER NOT NULL DEFAULT 0,
                    event_count INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS security_events (
                    event_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    category TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    description TEXT NOT NULL,
                    detection_reason TEXT NOT NULL,
                    confidence_score REAL NOT NULL,
                    related_process TEXT,
                    related_pid INTEGER,
                    remote_address TEXT,
                    recommended_investigation TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'NEW',
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_events_sev_status
                    ON security_events(severity, status);
                CREATE INDEX IF NOT EXISTS idx_events_ts
                    ON security_events(timestamp);

                CREATE TABLE IF NOT EXISTS app_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS scan_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    target TEXT NOT NULL,
                    profile_id TEXT NOT NULL,
                    profile_name TEXT NOT NULL,
                    hosts_count INTEGER NOT NULL,
                    open_ports_count INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_scan_history_target_ts
                    ON scan_history(target, timestamp DESC);
                """
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # --- Network Stats ---

    def record_network_stat(
        self, stat: InterfaceStats, active_connections: int
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO network_stats (
                    timestamp, interface, bytes_sent, bytes_recv,
                    download_bps, upload_bps, active_connections
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    stat.timestamp,
                    stat.name,
                    stat.bytes_sent,
                    stat.bytes_recv,
                    stat.download_bps,
                    stat.upload_bps,
                    active_connections,
                ),
            )

    def get_recent_network_stats(
        self, interface: str | None = None, limit: int = 120
    ) -> list[dict[str, Any]]:
        with self._lock:
            if interface and interface != "auto":
                rows = self._conn.execute(
                    """
                    SELECT * FROM network_stats
                    WHERE interface = ?
                    ORDER BY id DESC LIMIT ?
                    """,
                    (interface, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT * FROM network_stats
                    ORDER BY id DESC LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            return [dict(r) for r in reversed(rows)]

    # --- Connections ---

    def upsert_connections(self, connections: list[ConnectionInfo]) -> None:
        now = utc_now_iso()
        with self._lock:
            self._conn.execute("BEGIN")
            try:
                self._conn.execute("UPDATE connections SET is_active = 0")
                for c in connections:
                    self._conn.execute(
                        """
                        INSERT INTO connections (
                            conn_key, protocol, local_address, local_port,
                            remote_address, remote_port, status, process_name,
                            pid, first_seen, last_seen, is_active
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                        ON CONFLICT(conn_key) DO UPDATE SET
                            status = excluded.status,
                            process_name = COALESCE(NULLIF(excluded.process_name, ''), connections.process_name),
                            last_seen = ?,
                            is_active = 1
                        """,
                        (
                            c.conn_key,
                            c.protocol,
                            c.local_address,
                            c.local_port,
                            c.remote_address,
                            c.remote_port,
                            c.status,
                            c.process_name,
                            c.pid,
                            c.first_seen,
                            now,
                            now,
                        ),
                    )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def get_connections(
        self, active_only: bool = True, limit: int = 500
    ) -> list[ConnectionInfo]:
        with self._lock:
            query = "SELECT * FROM connections"
            if active_only:
                query += " WHERE is_active = 1"
            query += " ORDER BY last_seen DESC LIMIT ?"
            rows = self._conn.execute(query, (limit,)).fetchall()
            return [
                ConnectionInfo(
                    protocol=r["protocol"],
                    local_address=r["local_address"],
                    local_port=r["local_port"],
                    remote_address=r["remote_address"],
                    remote_port=r["remote_port"],
                    status=r["status"],
                    process_name=r["process_name"] or "",
                    pid=r["pid"],
                    first_seen=r["first_seen"],
                    last_seen=r["last_seen"],
                    is_active=bool(r["is_active"]),
                )
                for r in rows
            ]

    # --- Devices ---

    def upsert_devices(self, devices: list[DeviceInfo]) -> None:
        with self._lock:
            self._conn.execute("BEGIN")
            try:
                for d in devices:
                    self._conn.execute(
                        """
                        INSERT INTO devices (
                            ip_address, mac_address, device_name,
                            first_seen, last_seen, bytes_total, event_count
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(ip_address) DO UPDATE SET
                            mac_address = COALESCE(NULLIF(excluded.mac_address, ''), devices.mac_address),
                            device_name = COALESCE(NULLIF(excluded.device_name, ''), devices.device_name),
                            last_seen = excluded.last_seen,
                            bytes_total = MAX(devices.bytes_total, excluded.bytes_total)
                        """,
                        (
                            d.ip_address,
                            d.mac_address,
                            d.device_name,
                            d.first_seen,
                            d.last_seen,
                            d.bytes_total,
                            d.event_count,
                        ),
                    )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def get_devices(self) -> list[DeviceInfo]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM devices ORDER BY last_seen DESC"
            ).fetchall()
            return [
                DeviceInfo(
                    ip_address=r["ip_address"],
                    mac_address=r["mac_address"] or "",
                    device_name=r["device_name"] or "",
                    first_seen=r["first_seen"],
                    last_seen=r["last_seen"],
                    bytes_total=r["bytes_total"],
                    event_count=r["event_count"],
                )
                for r in rows
            ]

    # --- Security Events ---

    def insert_security_event(self, event: SecurityEvent) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO security_events (
                    event_id, timestamp, category, event_type, severity,
                    description, detection_reason, confidence_score,
                    related_process, related_pid, remote_address,
                    recommended_investigation, status, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.event_id,
                    event.timestamp,
                    event.category.value,
                    event.event_type,
                    event.severity.value,
                    event.description,
                    event.detection_reason,
                    event.confidence_score,
                    event.related_process,
                    event.related_pid,
                    event.remote_address,
                    event.recommended_investigation,
                    event.status.value,
                    event.updated_at,
                ),
            )
            if event.remote_address:
                self._conn.execute(
                    """
                    UPDATE devices SET event_count = event_count + 1
                    WHERE ip_address = ?
                    """,
                    (event.remote_address,),
                )

    def get_security_events(
        self,
        severity: Severity | None = None,
        status: EventStatus | None = None,
        search: str = "",
        limit: int = 500,
    ) -> list[SecurityEvent]:
        with self._lock:
            clauses: list[str] = []
            params: list[Any] = []
            if severity is not None:
                clauses.append("severity = ?")
                params.append(severity.value)
            if status is not None:
                clauses.append("status = ?")
                params.append(status.value)
            if search:
                clauses.append(
                    "(description LIKE ? OR detection_reason LIKE ? OR related_process LIKE ? OR remote_address LIKE ?)"
                )
                like = f"%{search}%"
                params.extend([like, like, like, like])

            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            params.append(limit)
            rows = self._conn.execute(
                f"SELECT * FROM security_events {where} ORDER BY timestamp DESC LIMIT ?",
                params,
            ).fetchall()
            return [self._row_to_event(r) for r in rows]

    def update_event_status(self, event_id: str, status: EventStatus) -> bool:
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE security_events
                SET status = ?, updated_at = ?
                WHERE event_id = ?
                """,
                (status.value, utc_now_iso(), event_id),
            )
            return cur.rowcount > 0

    def count_open_alerts(self) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM security_events WHERE status = 'NEW'"
            ).fetchone()
            return int(row["cnt"]) if row else 0

    def count_total_events(self) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM security_events"
            ).fetchone()
            return int(row["cnt"]) if row else 0

    @staticmethod
    def _row_to_event(r: sqlite3.Row) -> SecurityEvent:
        return SecurityEvent(
            event_id=r["event_id"],
            timestamp=r["timestamp"],
            category=DetectionCategory(r["category"]),
            event_type=r["event_type"],
            severity=Severity(r["severity"]),
            description=r["description"],
            detection_reason=r["detection_reason"],
            confidence_score=float(r["confidence_score"]),
            related_process=r["related_process"] or "",
            related_pid=r["related_pid"],
            remote_address=r["remote_address"] or "",
            recommended_investigation=r["recommended_investigation"],
            status=EventStatus(r["status"]),
            updated_at=r["updated_at"],
        )

    # --- Scan History ---

    def save_scan_history(self, scan_dict: dict[str, Any]) -> int:
        hosts = scan_dict.get("hosts", [])
        open_ports = sum(len(h.get("ports", [])) for h in hosts)
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO scan_history (
                    timestamp, target, profile_id, profile_name,
                    hosts_count, open_ports_count, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_dict.get("finished_at") or utc_now_iso(),
                    scan_dict.get("target", ""),
                    scan_dict.get("profile_id", "quick"),
                    scan_dict.get("profile_name", ""),
                    len(hosts),
                    open_ports,
                    json.dumps(scan_dict, ensure_ascii=False),
                ),
            )
            return int(cur.lastrowid or 0)

    def get_scan_history(
        self, target: str | None = None, limit: int = 25
    ) -> list[dict[str, Any]]:
        with self._lock:
            if target:
                rows = self._conn.execute(
                    """
                    SELECT * FROM scan_history
                    WHERE target = ?
                    ORDER BY id DESC LIMIT ?
                    """,
                    (target, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM scan_history ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [
                {
                    "id": r["id"],
                    "timestamp": r["timestamp"],
                    "target": r["target"],
                    "profile_id": r["profile_id"],
                    "profile_name": r["profile_name"],
                    "hosts_count": r["hosts_count"],
                    "open_ports_count": r["open_ports_count"],
                    "payload": json.loads(r["payload_json"]),
                }
                for r in rows
            ]

    # --- Settings ---

    def save_config(self, config: AppConfig) -> None:
        now = utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO app_settings (key, value, updated_at)
                VALUES ('app_config', ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (json.dumps(config.to_dict()), now),
            )

    def load_config(self, default_config: AppConfig | None = None) -> AppConfig:
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM app_settings WHERE key = 'app_config'"
            ).fetchone()
            if row:
                data = json.loads(row["value"])
                return AppConfig.from_dict(data)
            return default_config or AppConfig(db_path=str(self.db_path))

    # --- Maintenance ---

    def cleanup_old_records(self, retention_days: int) -> int:
        """Delete historical stats, inactive connections, and resolved events older than retention_days."""
        cutoff = (
            datetime.now(timezone.utc) - timedelta(days=max(1, retention_days))
        ).isoformat()
        deleted = 0
        with self._lock:
            self._conn.execute("BEGIN")
            try:
                c1 = self._conn.execute(
                    "DELETE FROM network_stats WHERE timestamp < ?", (cutoff,)
                )
                c2 = self._conn.execute(
                    "DELETE FROM connections WHERE is_active = 0 AND last_seen < ?",
                    (cutoff,),
                )
                c3 = self._conn.execute(
                    "DELETE FROM security_events WHERE status != 'NEW' AND timestamp < ?",
                    (cutoff,),
                )
                c4 = self._conn.execute(
                    "DELETE FROM scan_history WHERE timestamp < ?",
                    (cutoff,),
                )
                deleted = c1.rowcount + c2.rowcount + c3.rowcount + c4.rowcount
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return deleted

    def clear_history(self) -> None:
        """Clear all telemetry and event history while preserving settings."""
        with self._lock:
            self._conn.execute("BEGIN")
            try:
                self._conn.execute("DELETE FROM network_stats")
                self._conn.execute("DELETE FROM connections")
                self._conn.execute("DELETE FROM devices")
                self._conn.execute("DELETE FROM security_events")
                self._conn.execute("DELETE FROM scan_history")
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
