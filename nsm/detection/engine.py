"""DetectionEngine orchestrating transparent rules with cooldown deduplication."""

from __future__ import annotations

import time

from nsm.analysis.traffic import TrafficAnalyzer
from nsm.core.config import AppConfig
from nsm.core.models import (
    ConnectionInfo,
    DeviceInfo,
    DnsQueryMetadata,
    InterfaceStats,
    ProcessNetInfo,
    SecurityEvent,
)
from nsm.detection.rules import DetectionContext, DetectionRule, build_default_rules


class DetectionEngine:
    """Runs enabled detection rules and suppresses duplicate alerts during cooldown."""

    def __init__(self, rules: list[DetectionRule] | None = None) -> None:
        self.rules: list[DetectionRule] = rules if rules is not None else build_default_rules()
        self._last_fired: dict[str, float] = {}
        self._known_device_ips: set[str] = set()
        self._known_interface_states: dict[str, bool] = {}

    def evaluate(
        self,
        *,
        interfaces: list[InterfaceStats],
        connections: list[ConnectionInfo],
        processes: list[ProcessNetInfo],
        devices: list[DeviceInfo],
        dns_queries: list[DnsQueryMetadata],
        traffic_analyzer: TrafficAnalyzer,
        config: AppConfig,
    ) -> list[SecurityEvent]:
        ctx = DetectionContext(
            interfaces=interfaces,
            connections=connections,
            processes=processes,
            devices=devices,
            dns_queries=dns_queries,
            traffic_analyzer=traffic_analyzer,
            config=config,
            known_device_ips=self._known_device_ips,
            known_interface_states=self._known_interface_states,
        )

        now = time.monotonic()
        disabled = set(config.disabled_rules)
        emitted: list[SecurityEvent] = []

        for rule in self.rules:
            if rule.rule_id in disabled:
                continue
            candidates = rule.evaluate(ctx)
            for event in candidates:
                dedup_key = (
                    f"{rule.rule_id}|{event.event_type}|"
                    f"{event.related_process}|{event.remote_address}"
                )
                last_t = self._last_fired.get(dedup_key)
                if last_t is not None and (now - last_t) < rule.cooldown_seconds:
                    continue
                self._last_fired[dedup_key] = now
                emitted.append(event)

        return emitted
