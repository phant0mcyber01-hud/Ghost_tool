"""Network interface and socket connection collector using psutil."""

from __future__ import annotations

import socket
from typing import Any

from nsm.core.models import ConnectionInfo, InterfaceStats, utc_now_iso

try:
    import psutil
except ImportError:  # pragma: no cover - fallback when psutil is absent
    psutil = None  # type: ignore[assignment]


class NetworkCollector:
    """Collects interface counters and active TCP/UDP connections without root."""

    def __init__(self) -> None:
        self._proc_name_cache: dict[int, str] = {}

    @staticmethod
    def is_available() -> bool:
        return psutil is not None

    def collect_interfaces(self) -> list[InterfaceStats]:
        if psutil is None:
            return []

        now = utc_now_iso()
        io_counters = psutil.net_io_counters(pernic=True)
        if_stats = psutil.net_if_stats()
        if_addrs = psutil.net_if_addrs()

        results: list[InterfaceStats] = []
        for name, counters in io_counters.items():
            stat_obj = if_stats.get(name)
            is_up = bool(stat_obj.isup) if stat_obj else True

            ipv4 = ""
            mac = ""
            for addr in if_addrs.get(name, []):
                if addr.family == socket.AF_INET and not ipv4:
                    ipv4 = addr.address
                elif getattr(psutil, "AF_LINK", -1) == addr.family and not mac:
                    mac = addr.address

            results.append(
                InterfaceStats(
                    name=name,
                    is_up=is_up,
                    bytes_sent=int(counters.bytes_sent),
                    bytes_recv=int(counters.bytes_recv),
                    packets_sent=int(counters.packets_sent),
                    packets_recv=int(counters.packets_recv),
                    ipv4=ipv4,
                    mac=mac,
                    timestamp=now,
                )
            )
        return results

    def collect_connections(self) -> list[ConnectionInfo]:
        if psutil is None:
            return []

        now = utc_now_iso()
        connections: list[ConnectionInfo] = []
        try:
            raw_conns = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError, OSError):
            raw_conns = []

        for c in raw_conns:
            proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
            laddr = c.laddr.ip if c.laddr else ""
            lport = int(c.laddr.port) if c.laddr else 0
            raddr = c.raddr.ip if c.raddr else ""
            rport = int(c.raddr.port) if c.raddr else 0
            pid = c.pid
            proc_name = self._resolve_process_name(pid)
            status = getattr(c, "status", "") or ("NONE" if proto == "UDP" else "UNKNOWN")

            connections.append(
                ConnectionInfo(
                    protocol=proto,
                    local_address=laddr,
                    local_port=lport,
                    remote_address=raddr,
                    remote_port=rport,
                    status=str(status),
                    process_name=proc_name,
                    pid=pid,
                    first_seen=now,
                    last_seen=now,
                    is_active=True,
                )
            )
        return connections

    def _resolve_process_name(self, pid: int | None) -> str:
        if pid is None or psutil is None:
            return ""
        if pid in self._proc_name_cache:
            return self._proc_name_cache[pid]
        try:
            name = psutil.Process(pid).name()
            self._proc_name_cache[pid] = name
            if len(self._proc_name_cache) > 2048:
                self._proc_name_cache.clear()
            return name
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return ""

    @staticmethod
    def select_primary_interface(
        interfaces: list[InterfaceStats], preferred: str = "auto"
    ) -> InterfaceStats | None:
        if not interfaces:
            return None
        if preferred and preferred != "auto":
            for iface in interfaces:
                if iface.name == preferred:
                    return iface

        non_loopback_up = [
            i for i in interfaces
            if i.is_up and not i.name.startswith("lo") and "loopback" not in i.name.lower()
        ]
        if non_loopback_up:
            return max(non_loopback_up, key=lambda i: i.bytes_recv + i.bytes_sent)
        up_ifaces = [i for i in interfaces if i.is_up]
        return up_ifaces[0] if up_ifaces else interfaces[0]
