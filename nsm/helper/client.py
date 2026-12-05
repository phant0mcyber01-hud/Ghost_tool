"""Unprivileged client for querying the optional read-only Linux nsm-helper socket."""

from __future__ import annotations

import json
import os
import platform
import socket
from typing import Any

from nsm.core.models import ConnectionInfo, DeviceInfo, utc_now_iso
from nsm.helper.nsm_helper import DEFAULT_SOCKET_PATH


class HelperClient:
    """Queries nsm-helper over Unix Domain Socket when available on Linux."""

    def __init__(
        self,
        socket_path: str = DEFAULT_SOCKET_PATH,
        timeout_sec: float = 1.0,
    ) -> None:
        self.socket_path = socket_path
        self.timeout_sec = timeout_sec

    def is_available(self) -> bool:
        return (
            platform.system().lower() == "linux"
            and os.path.exists(self.socket_path)
        )

    def _query(self, action: str) -> dict[str, Any] | None:
        if not self.is_available():
            return None
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout_sec)
                sock.connect(self.socket_path)
                sock.sendall((json.dumps({"action": action}) + "\n").encode("utf-8"))
                chunks: list[bytes] = []
                while True:
                    chunk = sock.recv(8192)
                    if not chunk:
                        break
                    chunks.append(chunk)
            if not chunks:
                return None
            return json.loads(b"".join(chunks).decode("utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            return None

    def ping(self) -> bool:
        resp = self._query("ping")
        return bool(resp and resp.get("ok"))

    def get_connections(self) -> list[ConnectionInfo] | None:
        resp = self._query("get_connections")
        if not resp or not resp.get("ok"):
            return None
        now = utc_now_iso()
        return [
            ConnectionInfo(
                protocol=str(c.get("protocol", "TCP")),
                local_address=str(c.get("local_address", "")),
                local_port=int(c.get("local_port", 0)),
                remote_address=str(c.get("remote_address", "")),
                remote_port=int(c.get("remote_port", 0)),
                status=str(c.get("status", "UNKNOWN")),
                process_name=str(c.get("process_name", "")),
                pid=c.get("pid"),
                first_seen=now,
                last_seen=now,
                is_active=True,
            )
            for c in resp.get("connections", [])
        ]

    def get_neighbors(self) -> list[DeviceInfo] | None:
        resp = self._query("get_neighbors")
        if not resp or not resp.get("ok"):
            return None
        now = utc_now_iso()
        return [
            DeviceInfo(
                ip_address=str(d.get("ip_address", "")),
                mac_address=str(d.get("mac_address", "")),
                first_seen=now,
                last_seen=str(d.get("last_seen", now)),
            )
            for d in resp.get("devices", [])
            if d.get("ip_address")
        ]
