"""Unit tests for DetectionEngine and all 6 detection categories."""

from nsm.analysis.traffic import TrafficAnalyzer
from nsm.core.config import AppConfig
from nsm.core.models import (
    ConnectionInfo,
    DetectionCategory,
    DeviceInfo,
    DnsQueryMetadata,
    InterfaceStats,
    ProcessNetInfo,
)
from nsm.detection.engine import DetectionEngine


def test_detection_rules_and_cooldown() -> None:
    engine = DetectionEngine()
    analyzer = TrafficAnalyzer()
    cfg = AppConfig(fanout_threshold=3, traffic_spike_multiplier=3.0, traffic_spike_min_bps=1_000_000.0)

    # Seed baseline traffic (4 samples of 100 KB/s)
    for _ in range(4):
        analyzer._download_history.setdefault("eth0", __import__("collections").deque(maxlen=60)).append(100_000.0)
        analyzer._upload_history.setdefault("eth0", __import__("collections").deque(maxlen=60)).append(20_000.0)

    # Add a spike sample
    analyzer._download_history["eth0"].append(15_000_000.0)
    interfaces = [
        InterfaceStats(
            name="eth0",
            is_up=True,
            bytes_sent=1000,
            bytes_recv=2000,
            packets_sent=10,
            packets_recv=20,
            download_bps=15_000_000.0,
            upload_bps=20_000.0,
        )
    ]

    conns = [
        ConnectionInfo("TCP", "192.168.1.2", 50001, "198.51.100.77", 4444, "ESTABLISHED", "badbin", 999),
        ConnectionInfo("TCP", "192.168.1.2", 50002, "1.1.1.1", 443, "ESTABLISHED", "badbin", 999),
        ConnectionInfo("TCP", "192.168.1.2", 50003, "8.8.8.8", 443, "ESTABLISHED", "badbin", 999),
    ]
    procs = [
        ProcessNetInfo(pid=999, name="badbin", exe_path="/tmp/badbin", connection_count=3, remote_endpoints=["198.51.100.77:4444"])
    ]
    dns = [
        DnsQueryMetadata(query_name="a9k2m8p1q7z4v3n6b5c2a8w4e7r1t9y.example.invalid", process_name="badbin", pid=999)
    ]

    # First pass seeds known devices
    events = engine.evaluate(
        interfaces=interfaces,
        connections=conns,
        processes=procs,
        devices=[DeviceInfo(ip_address="192.168.1.1")],
        dns_queries=dns,
        traffic_analyzer=analyzer,
        config=cfg,
    )
    types = {e.event_type for e in events}
    assert "TRAFFIC_SPIKE" in types
    assert "SENSITIVE_PORT_CONNECTION" in types
    assert "HIGH_CONNECTION_FANOUT" in types
    assert "SUSPICIOUS_DNS_PATTERN" in types
    assert "IOC_MATCH" in types
    assert "UNEXPECTED_PROCESS_PATH" in types

    # Second immediate pass should be deduplicated by cooldown, except new device
    events2 = engine.evaluate(
        interfaces=interfaces,
        connections=conns,
        processes=procs,
        devices=[DeviceInfo(ip_address="192.168.1.1"), DeviceInfo(ip_address="192.168.1.99")],
        dns_queries=dns,
        traffic_analyzer=analyzer,
        config=cfg,
    )
    types2 = {e.event_type for e in events2}
    assert "NEW_LOCAL_DEVICE" in types2
    assert "IOC_MATCH" not in types2


def test_disabled_rule_is_skipped() -> None:
    engine = DetectionEngine()
    analyzer = TrafficAnalyzer()
    cfg = AppConfig(disabled_rules=["known_ioc"])
    conns = [ConnectionInfo("TCP", "192.168.1.2", 50001, "198.51.100.77", 443, "ESTABLISHED", "curl", 100)]
    events = engine.evaluate(
        interfaces=[],
        connections=conns,
        processes=[],
        devices=[],
        dns_queries=[],
        traffic_analyzer=analyzer,
        config=cfg,
    )
    assert all(e.category != DetectionCategory.KNOWN_MALICIOUS_INDICATORS for e in events)


def test_custom_watched_ports_and_custom_iocs() -> None:
    engine = DetectionEngine()
    analyzer = TrafficAnalyzer()
    cfg = AppConfig(custom_watched_ports=[2222], custom_ioc_ips=["203.0.113.55"])
    conns = [
        ConnectionInfo("TCP", "192.168.1.2", 50010, "203.0.113.55", 2222, "ESTABLISHED", "nc", 321),
    ]
    events = engine.evaluate(
        interfaces=[],
        connections=conns,
        processes=[],
        devices=[],
        dns_queries=[],
        traffic_analyzer=analyzer,
        config=cfg,
    )
    types = {e.event_type for e in events}
    assert "SENSITIVE_PORT_CONNECTION" in types
    assert "IOC_MATCH" in types
