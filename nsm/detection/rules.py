"""Transparent, explainable detection rules across all 6 NSM categories."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
import math
from typing import Protocol

from nsm.analysis.traffic import TrafficAnalyzer
from nsm.core.config import AppConfig
from nsm.core.models import (
    ConnectionInfo,
    DetectionCategory,
    DeviceInfo,
    DnsQueryMetadata,
    InterfaceStats,
    ProcessNetInfo,
    SecurityEvent,
    Severity,
)


@dataclass(slots=True)
class DetectionContext:
    interfaces: list[InterfaceStats]
    connections: list[ConnectionInfo]
    processes: list[ProcessNetInfo]
    devices: list[DeviceInfo]
    dns_queries: list[DnsQueryMetadata]
    traffic_analyzer: TrafficAnalyzer
    config: AppConfig
    known_device_ips: set[str]
    known_interface_states: dict[str, bool]


class DetectionRule(Protocol):
    rule_id: str
    name: str
    category: DetectionCategory
    description: str
    cooldown_seconds: int

    def evaluate(self, ctx: DetectionContext) -> list[SecurityEvent]:
        ...


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


class TrafficSpikeRule:
    rule_id = "traffic_spike"
    name = "Traffic Throughput Spike"
    category = DetectionCategory.TRAFFIC_ANOMALIES
    description = "Detects sudden download/upload spikes well above the rolling baseline."
    cooldown_seconds = 30

    def evaluate(self, ctx: DetectionContext) -> list[SecurityEvent]:
        events: list[SecurityEvent] = []
        mult = ctx.config.traffic_spike_multiplier
        min_bps = ctx.config.traffic_spike_min_bps

        for iface in ctx.interfaces:
            if not iface.is_up:
                continue
            dl_base, dl_samples = ctx.traffic_analyzer.get_baseline_download_bps(iface.name)
            if (
                dl_samples >= 3
                and iface.download_bps >= min_bps
                and (dl_base == 0 or iface.download_bps >= dl_base * mult)
            ):
                ratio = iface.download_bps / max(dl_base, 1.0)
                sev = Severity.HIGH if ratio >= mult * 2 and iface.download_bps >= 10_000_000 else Severity.MEDIUM
                events.append(
                    SecurityEvent(
                        event_type="TRAFFIC_SPIKE",
                        category=self.category,
                        severity=sev,
                        description=(
                            f"Download spike on {iface.name}: "
                            f"{iface.download_bps / 1_000_000:.2f} MB/s"
                        ),
                        detection_reason=(
                            f"Current download rate ({iface.download_bps:.0f} B/s) exceeded "
                            f"{mult:.1f}x rolling baseline ({dl_base:.0f} B/s over {dl_samples} samples)."
                        ),
                        confidence_score=min(0.92, 0.55 + min(ratio / 20.0, 0.37)),
                        recommended_investigation=(
                            "Check the Processes tab for active downloads, package updates, or backups."
                        ),
                    )
                )

            ul_base, ul_samples = ctx.traffic_analyzer.get_baseline_upload_bps(iface.name)
            if (
                ul_samples >= 3
                and iface.upload_bps >= min_bps
                and (ul_base == 0 or iface.upload_bps >= ul_base * mult)
            ):
                ratio = iface.upload_bps / max(ul_base, 1.0)
                events.append(
                    SecurityEvent(
                        event_type="UPLOAD_SPIKE",
                        category=self.category,
                        severity=Severity.HIGH if ratio >= mult * 2 else Severity.MEDIUM,
                        description=(
                            f"Upload spike on {iface.name}: "
                            f"{iface.upload_bps / 1_000_000:.2f} MB/s"
                        ),
                        detection_reason=(
                            f"Current upload rate ({iface.upload_bps:.0f} B/s) exceeded "
                            f"{mult:.1f}x rolling baseline ({ul_base:.0f} B/s over {ul_samples} samples)."
                        ),
                        confidence_score=min(0.90, 0.55 + min(ratio / 20.0, 0.35)),
                        recommended_investigation=(
                            "Verify which application is uploading data in Processes and Connections."
                        ),
                    )
                )
        return events


class SuspiciousPortRule:
    rule_id = "suspicious_port"
    name = "Unusual Remote Port Connection"
    category = DetectionCategory.UNUSUAL_CONNECTION_PATTERNS
    description = "Flags outbound connections to commonly abused C2/reverse-shell ports."
    cooldown_seconds = 60

    SUSPICIOUS_PORTS = {4444, 5555, 6667, 1337, 31337, 9001}

    def evaluate(self, ctx: DetectionContext) -> list[SecurityEvent]:
        events: list[SecurityEvent] = []
        watched = self.SUSPICIOUS_PORTS | set(ctx.config.custom_watched_ports)
        for c in ctx.connections:
            if c.remote_port in watched and c.remote_address:
                events.append(
                    SecurityEvent(
                        event_type="SENSITIVE_PORT_CONNECTION",
                        category=self.category,
                        severity=Severity.HIGH,
                        description=(
                            f"Outbound connection to uncommon port {c.remote_port} "
                            f"({c.remote_address})"
                        ),
                        detection_reason=(
                            f"Process '{c.process_name or 'unknown'}' (PID {c.pid}) connected to "
                            f"{c.remote_address}:{c.remote_port}, which is in the monitored port watchlist."
                        ),
                        confidence_score=0.78,
                        related_process=c.process_name,
                        related_pid=c.pid,
                        remote_address=c.remote_address,
                        recommended_investigation=(
                            "Verify the binary path in Processes and confirm whether this service is intentional."
                        ),
                    )
                )
        return events


class HighFanoutRule:
    rule_id = "high_fanout"
    name = "High Connection Fan-Out"
    category = DetectionCategory.UNUSUAL_CONNECTION_PATTERNS
    description = "Detects a single process contacting an unusually high number of distinct remote IPs."
    cooldown_seconds = 90

    def evaluate(self, ctx: DetectionContext) -> list[SecurityEvent]:
        by_pid: dict[int, set[str]] = defaultdict(set)
        proc_names: dict[int, str] = {}
        for c in ctx.connections:
            if c.pid is not None and c.remote_address:
                by_pid[c.pid].add(c.remote_address)
                if c.process_name:
                    proc_names[c.pid] = c.process_name

        events: list[SecurityEvent] = []
        threshold = ctx.config.fanout_threshold
        for pid, ips in by_pid.items():
            if len(ips) >= threshold:
                pname = proc_names.get(pid, f"pid-{pid}")
                events.append(
                    SecurityEvent(
                        event_type="HIGH_CONNECTION_FANOUT",
                        category=self.category,
                        severity=Severity.MEDIUM,
                        description=f"Process '{pname}' connected to {len(ips)} unique remote IPs",
                        detection_reason=(
                            f"PID {pid} ({pname}) has {len(ips)} distinct remote addresses, "
                            f"exceeding threshold {threshold}."
                        ),
                        confidence_score=0.72,
                        related_process=pname,
                        related_pid=pid,
                        recommended_investigation=(
                            "Normal for browsers/P2P clients; investigate if seen on background system utilities."
                        ),
                    )
                )
        return events


class SuspiciousDnsRule:
    rule_id = "suspicious_dns"
    name = "Suspicious DNS Metadata"
    category = DetectionCategory.SUSPICIOUS_DNS_METADATA
    description = "Detects high-entropy or unusually long DNS query labels (DGA/tunneling heuristic)."
    cooldown_seconds = 60

    def evaluate(self, ctx: DetectionContext) -> list[SecurityEvent]:
        events: list[SecurityEvent] = []
        for q in ctx.dns_queries:
            labels = [lbl for lbl in q.query_name.split(".") if lbl]
            if not labels:
                continue
            longest = max(labels, key=len)
            entropy = _shannon_entropy(longest)
            if len(longest) >= 24 and entropy >= 3.6:
                events.append(
                    SecurityEvent(
                        event_type="SUSPICIOUS_DNS_PATTERN",
                        category=self.category,
                        severity=Severity.MEDIUM,
                        description=f"High-entropy DNS query: {q.query_name}",
                        detection_reason=(
                            f"Subdomain label length={len(longest)}, Shannon entropy={entropy:.2f} "
                            "(threshold: length>=24, entropy>=3.6)."
                        ),
                        confidence_score=0.74,
                        related_process=q.process_name,
                        related_pid=q.pid,
                        recommended_investigation=(
                            "Check whether this domain belongs to a CDN/telemetry service or an unexpected script."
                        ),
                    )
                )
        return events


class NetworkChangeRule:
    rule_id = "network_changes"
    name = "Unexpected Network Changes"
    category = DetectionCategory.UNEXPECTED_NETWORK_CHANGES
    description = "Alerts when a new local device appears or an interface changes state."
    cooldown_seconds = 30

    def evaluate(self, ctx: DetectionContext) -> list[SecurityEvent]:
        events: list[SecurityEvent] = []

        for iface in ctx.interfaces:
            prev_state = ctx.known_interface_states.get(iface.name)
            if prev_state is not None and prev_state != iface.is_up:
                state_label = "UP" if iface.is_up else "DOWN"
                events.append(
                    SecurityEvent(
                        event_type="INTERFACE_STATE_CHANGE",
                        category=self.category,
                        severity=Severity.INFO,
                        description=f"Interface {iface.name} changed state to {state_label}",
                        detection_reason=f"Interface {iface.name} transitioned from {'UP' if prev_state else 'DOWN'} to {state_label}.",
                        confidence_score=0.95,
                        recommended_investigation="Confirm if you plugged/unplugged a cable or switched Wi-Fi.",
                    )
                )
            ctx.known_interface_states[iface.name] = iface.is_up

        # Only alert on newly observed devices after initial baseline population
        if ctx.known_device_ips:
            for d in ctx.devices:
                if d.ip_address not in ctx.known_device_ips:
                    events.append(
                        SecurityEvent(
                            event_type="NEW_LOCAL_DEVICE",
                            category=self.category,
                            severity=Severity.LOW,
                            description=f"New local device observed: {d.ip_address}",
                            detection_reason=(
                                f"Device {d.ip_address} (MAC: {d.mac_address or 'unknown'}) "
                                "appeared in passive neighbor telemetry for the first time this session."
                            ),
                            confidence_score=0.80,
                            remote_address=d.ip_address,
                            recommended_investigation="Verify that this device belongs to your local network.",
                        )
                    )
        for d in ctx.devices:
            ctx.known_device_ips.add(d.ip_address)

        return events


class KnownIndicatorRule:
    rule_id = "known_ioc"
    name = "Known Malicious Indicators (Local)"
    category = DetectionCategory.KNOWN_MALICIOUS_INDICATORS
    description = "Matches remote endpoints against a local offline indicator list."
    cooldown_seconds = 120

    # Includes RFC 5737 TEST-NET-2 indicator (198.51.100.77) for offline Demo Mode verification
    LOCAL_IOC_IPS = {
        "198.51.100.77": "Demo/Test C2 Indicator (RFC 5737 TEST-NET-2)",
    }

    def evaluate(self, ctx: DetectionContext) -> list[SecurityEvent]:
        events: list[SecurityEvent] = []
        iocs = dict(self.LOCAL_IOC_IPS)
        for custom_ip in ctx.config.custom_ioc_ips:
            if custom_ip and custom_ip not in iocs:
                iocs[custom_ip] = "User-Configured Local IOC"
        for c in ctx.connections:
            if c.remote_address in iocs:
                note = iocs[c.remote_address]
                events.append(
                    SecurityEvent(
                        event_type="IOC_MATCH",
                        category=self.category,
                        severity=Severity.CRITICAL,
                        description=f"Connection matched local indicator: {c.remote_address}",
                        detection_reason=(
                            f"Remote address {c.remote_address} matched local IOC entry ({note})."
                        ),
                        confidence_score=0.95,
                        related_process=c.process_name,
                        related_pid=c.pid,
                        remote_address=c.remote_address,
                        recommended_investigation=(
                            "Inspect the associated process executable and verify why this endpoint was contacted."
                        ),
                    )
                )
        return events


class UntrustedPathProcessRule:
    rule_id = "untrusted_process_path"
    name = "Unusual Application Network Activity"
    category = DetectionCategory.UNUSUAL_APP_ACTIVITY
    description = "Flags network-active binaries executing from temporary directories (/tmp, /dev/shm, /var/tmp)."
    cooldown_seconds = 120

    TEMP_PREFIXES = ("/tmp/", "/dev/shm/", "/var/tmp/")

    def evaluate(self, ctx: DetectionContext) -> list[SecurityEvent]:
        events: list[SecurityEvent] = []
        for proc in ctx.processes:
            exe = proc.exe_path.replace("\\", "/")
            if any(exe.startswith(prefix) for prefix in self.TEMP_PREFIXES):
                events.append(
                    SecurityEvent(
                        event_type="UNEXPECTED_PROCESS_PATH",
                        category=self.category,
                        severity=Severity.HIGH,
                        description=f"Network activity from temporary path: {proc.exe_path}",
                        detection_reason=(
                            f"Process '{proc.name}' (PID {proc.pid}) is running from '{proc.exe_path}' "
                            f"with {proc.connection_count} active network connection(s)."
                        ),
                        confidence_score=0.86,
                        related_process=proc.name,
                        related_pid=proc.pid,
                        remote_address=proc.remote_endpoints[0].split(":")[0] if proc.remote_endpoints else "",
                        recommended_investigation=(
                            "Inspect the binary in the temporary directory and check how it was launched."
                        ),
                    )
                )
        return events


def build_default_rules() -> list[DetectionRule]:
    return [
        TrafficSpikeRule(),
        SuspiciousPortRule(),
        HighFanoutRule(),
        SuspiciousDnsRule(),
        NetworkChangeRule(),
        KnownIndicatorRule(),
        UntrustedPathProcessRule(),
    ]
