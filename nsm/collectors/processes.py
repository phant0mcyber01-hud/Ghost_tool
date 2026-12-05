"""Process network activity collector using psutil without root."""

from __future__ import annotations

from collections import defaultdict

from nsm.core.models import ConnectionInfo, ProcessNetInfo

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore[assignment]


class ProcessCollector:
    """Aggregates active network connections per running process."""

    def collect_process_activity(
        self, connections: list[ConnectionInfo]
    ) -> list[ProcessNetInfo]:
        by_pid: dict[int, list[ConnectionInfo]] = defaultdict(list)
        for conn in connections:
            if conn.pid is not None:
                by_pid[conn.pid].append(conn)

        results: list[ProcessNetInfo] = []
        for pid, conns in by_pid.items():
            name = conns[0].process_name or f"pid-{pid}"
            username = ""
            exe_path = ""
            if psutil is not None:
                try:
                    proc = psutil.Process(pid)
                    name = proc.name() or name
                    username = proc.username()
                    exe_path = proc.exe()
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    pass

            endpoints = sorted(
                {
                    f"{c.remote_address}:{c.remote_port}"
                    for c in conns
                    if c.remote_address
                }
            )
            results.append(
                ProcessNetInfo(
                    pid=pid,
                    name=name,
                    username=username,
                    exe_path=exe_path,
                    connection_count=len(conns),
                    remote_endpoints=endpoints,
                )
            )

        results.sort(key=lambda p: p.connection_count, reverse=True)
        return results
