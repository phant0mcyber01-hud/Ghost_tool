"""Optional Zeek log adapter for passive DNS metadata and connection enrichment."""

from __future__ import annotations

import json
from pathlib import Path

from nsm.core.models import ConnectionInfo, DnsQueryMetadata, utc_now_iso


class ZeekAdapter:
    """Reads new lines from Zeek dns.log and conn.log (JSON or TSV) when configured."""

    def __init__(self, log_dir: str = "") -> None:
        self.log_dir = Path(log_dir) if log_dir else None
        self._dns_offset: int = 0
        self._conn_offset: int = 0

    def set_log_dir(self, log_dir: str) -> None:
        new_path = Path(log_dir) if log_dir else None
        if new_path != self.log_dir:
            self.log_dir = new_path
            self._dns_offset = 0
            self._conn_offset = 0

    def is_configured(self) -> bool:
        return bool(self.log_dir and self.log_dir.exists() and self.log_dir.is_dir())

    def read_new_dns_queries(self) -> list[DnsQueryMetadata]:
        if not self.is_configured() or self.log_dir is None:
            return []

        dns_log = self.log_dir / "dns.log"
        if not dns_log.exists():
            return []

        results: list[DnsQueryMetadata] = []
        try:
            size = dns_log.stat().st_size
            if size < self._dns_offset:
                self._dns_offset = 0
            with dns_log.open("r", encoding="utf-8", errors="replace") as f:
                f.seek(self._dns_offset)
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parsed = self._parse_dns_line(line)
                    if parsed is not None:
                        results.append(parsed)
                self._dns_offset = f.tell()
        except OSError:
            return []
        return results

    def read_new_connections(self) -> list[ConnectionInfo]:
        if not self.is_configured() or self.log_dir is None:
            return []

        conn_log = self.log_dir / "conn.log"
        if not conn_log.exists():
            return []

        results: list[ConnectionInfo] = []
        try:
            size = conn_log.stat().st_size
            if size < self._conn_offset:
                self._conn_offset = 0
            with conn_log.open("r", encoding="utf-8", errors="replace") as f:
                f.seek(self._conn_offset)
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parsed = self._parse_conn_line(line)
                    if parsed is not None:
                        results.append(parsed)
                self._conn_offset = f.tell()
        except OSError:
            return []
        return results

    @staticmethod
    def _parse_dns_line(line: str) -> DnsQueryMetadata | None:
        if line.startswith("{"):
            try:
                obj = json.loads(line)
                qname = str(obj.get("query", "")).strip()
                if not qname:
                    return None
                return DnsQueryMetadata(
                    query_name=qname,
                    query_type=str(obj.get("qtype_name", "A")),
                    timestamp=utc_now_iso(),
                )
            except json.JSONDecodeError:
                return None

        parts = line.split("\t")
        if len(parts) >= 10:
            qname = parts[9].strip()
            if qname and qname != "-":
                qtype = parts[13].strip() if len(parts) > 13 and parts[13] != "-" else "A"
                return DnsQueryMetadata(
                    query_name=qname,
                    query_type=qtype,
                    timestamp=utc_now_iso(),
                )
        return None

    @staticmethod
    def _parse_conn_line(line: str) -> ConnectionInfo | None:
        now = utc_now_iso()
        if line.startswith("{"):
            try:
                obj = json.loads(line)
                orig_h = str(obj.get("id.orig_h", "")).strip()
                resp_h = str(obj.get("id.resp_h", "")).strip()
                if not orig_h or not resp_h:
                    return None
                return ConnectionInfo(
                    protocol=str(obj.get("proto", "tcp")).upper(),
                    local_address=orig_h,
                    local_port=int(obj.get("id.orig_p", 0)),
                    remote_address=resp_h,
                    remote_port=int(obj.get("id.resp_p", 0)),
                    status=str(obj.get("conn_state", "ZEEK")),
                    process_name="zeek",
                    first_seen=now,
                    last_seen=now,
                )
            except (json.JSONDecodeError, ValueError, TypeError):
                return None

        parts = line.split("\t")
        # Standard Zeek conn.log TSV: ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto ... conn_state(11)
        if len(parts) >= 12:
            try:
                return ConnectionInfo(
                    protocol=parts[6].strip().upper(),
                    local_address=parts[2].strip(),
                    local_port=int(parts[3]),
                    remote_address=parts[4].strip(),
                    remote_port=int(parts[5]),
                    status=parts[11].strip(),
                    process_name="zeek",
                    first_seen=now,
                    last_seen=now,
                )
            except ValueError:
                return None
        return None
