"""Restricted read-only helper daemon for Linux.

Only exposes whitelisted, read-only telemetry queries over a Unix Domain Socket
with SO_PEERCRED UID verification. Never mutates system or network state.
"""

from __future__ import annotations

import json
import os
import platform
import socket
import struct
from typing import Any

from nsm.collectors.devices import DeviceCollector
from nsm.collectors.network import NetworkCollector

ALLOWED_ACTIONS = frozenset({"ping", "get_neighbors", "get_connections"})
DEFAULT_SOCKET_PATH = "/run/nsm-helper.sock"


def handle_request(raw_payload: str) -> str:
    """Process a single JSON request and return a JSON response."""
    try:
        req = json.loads(raw_payload)
    except json.JSONDecodeError:
        return json.dumps({"ok": False, "error": "invalid_json"})

    if not isinstance(req, dict):
        return json.dumps({"ok": False, "error": "invalid_request_type"})

    action = req.get("action")
    if action not in ALLOWED_ACTIONS:
        return json.dumps({"ok": False, "error": "action_not_allowed"})

    if action == "ping":
        return json.dumps({"ok": True, "status": "alive", "pid": os.getpid()})

    if action == "get_neighbors":
        devices = DeviceCollector().collect_devices()
        return json.dumps(
            {
                "ok": True,
                "devices": [
                    {
                        "ip_address": d.ip_address,
                        "mac_address": d.mac_address,
                        "last_seen": d.last_seen,
                    }
                    for d in devices
                ],
            }
        )

    if action == "get_connections":
        conns = NetworkCollector().collect_connections()
        return json.dumps(
            {
                "ok": True,
                "connections": [
                    {
                        "protocol": c.protocol,
                        "local_address": c.local_address,
                        "local_port": c.local_port,
                        "remote_address": c.remote_address,
                        "remote_port": c.remote_port,
                        "status": c.status,
                        "process_name": c.process_name,
                        "pid": c.pid,
                    }
                    for c in conns
                ],
            }
        )

    return json.dumps({"ok": False, "error": "unhandled_action"})


def _get_peer_uid(conn: socket.socket) -> int | None:
    """Return peer UID via SO_PEERCRED on Linux."""
    if platform.system().lower() != "linux" or not hasattr(socket, "SO_PEERCRED"):
        return None
    creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _pid, uid, _gid = struct.unpack("3i", creds)
    return uid


def serve_unix_socket(
    socket_path: str = DEFAULT_SOCKET_PATH,
    allowed_uid: int | None = None,
) -> None:  # pragma: no cover - Linux daemon loop
    if platform.system().lower() != "linux":
        raise RuntimeError("nsm_helper Unix socket daemon is only supported on Linux.")

    if os.path.exists(socket_path):
        os.unlink(socket_path)

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(socket_path)
    os.chmod(socket_path, 0o660)
    srv.listen(8)

    try:
        while True:
            conn, _ = srv.accept()
            with conn:
                peer_uid = _get_peer_uid(conn)
                if allowed_uid is not None and peer_uid not in (allowed_uid, 0):
                    conn.sendall(json.dumps({"ok": False, "error": "unauthorized_uid"}).encode("utf-8"))
                    continue
                data = conn.recv(4096).decode("utf-8", errors="replace").strip()
                resp = handle_request(data)
                conn.sendall(resp.encode("utf-8"))
    finally:
        srv.close()
        if os.path.exists(socket_path):
            os.unlink(socket_path)


if __name__ == "__main__":  # pragma: no cover
    serve_unix_socket()
