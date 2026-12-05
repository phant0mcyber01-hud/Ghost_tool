"""Traffic analyzer for throughput calculation and rolling baselines."""

from __future__ import annotations

from collections import deque
import time

from nsm.core.models import InterfaceStats


class TrafficAnalyzer:
    """Computes download/upload speeds (B/s) and maintains rolling baselines."""

    def __init__(self, baseline_window: int = 60) -> None:
        self._prev_counters: dict[str, tuple[float, int, int]] = {}
        self._download_history: dict[str, deque[float]] = {}
        self._upload_history: dict[str, deque[float]] = {}
        self._baseline_window = baseline_window

    def update_rates(self, interfaces: list[InterfaceStats]) -> list[InterfaceStats]:
        now_mono = time.monotonic()
        for iface in interfaces:
            prev = self._prev_counters.get(iface.name)
            if prev is not None:
                prev_t, prev_sent, prev_recv = prev
                dt = max(0.05, now_mono - prev_t)
                dl_bps = max(0.0, (iface.bytes_recv - prev_recv) / dt)
                ul_bps = max(0.0, (iface.bytes_sent - prev_sent) / dt)
                iface.download_bps = dl_bps
                iface.upload_bps = ul_bps

                dl_hist = self._download_history.setdefault(
                    iface.name, deque(maxlen=self._baseline_window)
                )
                ul_hist = self._upload_history.setdefault(
                    iface.name, deque(maxlen=self._baseline_window)
                )
                dl_hist.append(dl_bps)
                ul_hist.append(ul_bps)

            self._prev_counters[iface.name] = (
                now_mono,
                iface.bytes_sent,
                iface.bytes_recv,
            )
        return interfaces

    def get_baseline_download_bps(self, interface_name: str) -> tuple[float, int]:
        hist = self._download_history.get(interface_name)
        if not hist or len(hist) < 2:
            return 0.0, 0
        # Exclude the latest sample from baseline so a spike doesn't dilute itself
        prior = list(hist)[:-1]
        return sum(prior) / len(prior), len(prior)

    def get_baseline_upload_bps(self, interface_name: str) -> tuple[float, int]:
        hist = self._upload_history.get(interface_name)
        if not hist or len(hist) < 2:
            return 0.0, 0
        prior = list(hist)[:-1]
        return sum(prior) / len(prior), len(prior)
