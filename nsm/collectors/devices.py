"""Passive local device inventory collector (no active network scanning)."""

from __future__ import annotations

import ipaddress
import platform
import re
import subprocess

from nsm.core.models import ConnectionInfo, DeviceInfo, utc_now_iso

_MAC_RE = re.compile(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


class DeviceCollector:
    """Passively discovers devices from OS neighbor cache and active connections."""

    def collect_devices(
        self, connections: list[ConnectionInfo] | None = None
    ) -> list[DeviceInfo]:
        now = utc_now_iso()
        devices: dict[str, DeviceInfo] = {}

        for ip, mac in self._read_neighbor_table():
            devices[ip] = DeviceInfo(
                ip_address=ip,
                mac_address=mac,
                first_seen=now,
                last_seen=now,
            )

        if connections:
            for c in connections:
                ip = c.remote_address
                if not ip or ip in ("0.0.0.0", "::", "127.0.0.1", "::1"):
                    continue
                if ip not in devices and self._is_private_ip(ip):
                    devices[ip] = DeviceInfo(
                        ip_address=ip,
                        first_seen=now,
                        last_seen=now,
                    )

        return list(devices.values())

    @staticmethod
    def _is_private_ip(ip: str) -> bool:
        try:
            return ipaddress.ip_address(ip).is_private
        except ValueError:
            return False

    @staticmethod
    def _read_neighbor_table() -> list[tuple[str, str]]:
        system = platform.system().lower()
        entries: list[tuple[str, str]] = []
        try:
            if system == "linux":
                out = subprocess.check_output(
                    ["ip", "neigh", "show"],
                    text=True,
                    stderr=subprocess.DEVNULL,
                    timeout=2,
                )
                for line in out.splitlines():
                    if "FAILED" in line or "INCOMPLETE" in line:
                        continue
                    ip_m = _IPV4_RE.search(line)
                    mac_m = _MAC_RE.search(line)
                    if ip_m and mac_m:
                        entries.append((ip_m.group(0), mac_m.group(0).lower()))
            else:
                out = subprocess.check_output(
                    ["arp", "-a"],
                    text=True,
                    stderr=subprocess.DEVNULL,
                    timeout=2,
                )
                for line in out.splitlines():
                    ip_m = _IPV4_RE.search(line)
                    mac_m = _MAC_RE.search(line)
                    if ip_m and mac_m:
                        entries.append(
                            (ip_m.group(0), mac_m.group(0).replace("-", ":").lower())
                        )
        except (OSError, subprocess.SubprocessError):
            pass
        return entries
