"""Deterministic Demo Mode generator for offline testing and UI demonstration."""

from __future__ import annotations

import math
from typing import Literal

from nsm.core.models import (
    ConnectionInfo,
    DeviceInfo,
    DnsQueryMetadata,
    InterfaceStats,
    ProcessNetInfo,
    utc_now_iso,
)

DemoScenario = Literal[
    "traffic_spike",
    "suspicious_process",
    "suspicious_dns",
    "new_device",
]


class DemoDataGenerator:
    """Produces realistic local telemetry and injectable security anomalies."""

    def __init__(self) -> None:
        self._tick: int = 0
        self._eth_recv: int = 1_450_000_000
        self._eth_sent: int = 320_000_000
        self._wlan_recv: int = 120_000_000
        self._wlan_sent: int = 24_000_000
        self._pending_scenarios: list[DemoScenario] = []

    def trigger_scenario(self, scenario: DemoScenario) -> None:
        self._pending_scenarios.append(scenario)

    def next_tick(
        self,
    ) -> tuple[
        list[InterfaceStats],
        list[ConnectionInfo],
        list[ProcessNetInfo],
        list[DeviceInfo],
        list[DnsQueryMetadata],
    ]:
        self._tick += 1
        now = utc_now_iso()

        # Smooth realistic wave
        wave = 0.5 + 0.5 * math.sin(self._tick * 0.45)
        dl_rate = 180_000 + int(wave * 240_000)  # ~180-420 KB/s
        ul_rate = 45_000 + int(wave * 60_000)

        active_scenarios = list(self._pending_scenarios)
        self._pending_scenarios.clear()

        if "traffic_spike" in active_scenarios:
            dl_rate = 18_500_000  # 18.5 MB/s spike
            ul_rate = 6_200_000

        self._eth_recv += dl_rate * 2
        self._eth_sent += ul_rate * 2
        self._wlan_recv += 12_000
        self._wlan_sent += 4_000

        interfaces = [
            InterfaceStats(
                name="eth0",
                is_up=True,
                bytes_sent=self._eth_sent,
                bytes_recv=self._eth_recv,
                packets_sent=self._eth_sent // 900,
                packets_recv=self._eth_recv // 1100,
                download_bps=float(dl_rate),
                upload_bps=float(ul_rate),
                ipv4="192.168.1.42",
                mac="d4:3d:7e:12:4a:90",
                timestamp=now,
            ),
            InterfaceStats(
                name="wlan0",
                is_up=True,
                bytes_sent=self._wlan_sent,
                bytes_recv=self._wlan_recv,
                packets_sent=self._wlan_sent // 800,
                packets_recv=self._wlan_recv // 1000,
                download_bps=6000.0,
                upload_bps=2000.0,
                ipv4="192.168.1.43",
                mac="a0:51:0b:88:1c:22",
                timestamp=now,
            ),
        ]

        connections = [
            ConnectionInfo(
                protocol="TCP",
                local_address="192.168.1.42",
                local_port=48210,
                remote_address="93.184.216.34",
                remote_port=443,
                status="ESTABLISHED",
                process_name="firefox",
                pid=2410,
                first_seen=now,
                last_seen=now,
            ),
            ConnectionInfo(
                protocol="UDP",
                local_address="192.168.1.42",
                local_port=53120,
                remote_address="192.168.1.1",
                remote_port=53,
                status="NONE",
                process_name="systemd-resolved",
                pid=712,
                first_seen=now,
                last_seen=now,
            ),
            ConnectionInfo(
                protocol="TCP",
                local_address="192.168.1.42",
                local_port=51904,
                remote_address="151.101.1.69",
                remote_port=443,
                status="ESTABLISHED",
                process_name="code",
                pid=3812,
                first_seen=now,
                last_seen=now,
            ),
        ]

        processes = [
            ProcessNetInfo(
                pid=2410,
                name="firefox",
                username="user",
                exe_path="/usr/lib/firefox/firefox",
                connection_count=1,
                bytes_sent=12_400_000,
                bytes_recv=95_200_000,
                remote_endpoints=["93.184.216.34:443"],
            ),
            ProcessNetInfo(
                pid=712,
                name="systemd-resolved",
                username="systemd-resolve",
                exe_path="/usr/lib/systemd/systemd-resolved",
                connection_count=1,
                bytes_sent=420_000,
                bytes_recv=890_000,
                remote_endpoints=["192.168.1.1:53"],
            ),
            ProcessNetInfo(
                pid=3812,
                name="code",
                username="user",
                exe_path="/usr/share/code/code",
                connection_count=1,
                bytes_sent=3_100_000,
                bytes_recv=18_400_000,
                remote_endpoints=["151.101.1.69:443"],
            ),
        ]

        if "suspicious_process" in active_scenarios:
            connections.append(
                ConnectionInfo(
                    protocol="TCP",
                    local_address="192.168.1.42",
                    local_port=59912,
                    remote_address="198.51.100.77",
                    remote_port=4444,
                    status="ESTABLISHED",
                    process_name="update_helper",
                    pid=9941,
                    first_seen=now,
                    last_seen=now,
                )
            )
            processes.append(
                ProcessNetInfo(
                    pid=9941,
                    name="update_helper",
                    username="user",
                    exe_path="/tmp/update_helper",
                    connection_count=1,
                    bytes_sent=250_000,
                    bytes_recv=18_000,
                    remote_endpoints=["198.51.100.77:4444"],
                )
            )

        devices = [
            DeviceInfo(
                ip_address="192.168.1.1",
                mac_address="00:11:22:33:44:55",
                device_name="hesh-gateway.local",
                first_seen=now,
                last_seen=now,
                bytes_total=520_000_000,
            ),
            DeviceInfo(
                ip_address="192.168.1.15",
                mac_address="b8:27:eb:44:12:09",
                device_name="riley-node.local",
                first_seen=now,
                last_seen=now,
                bytes_total=45_000_000,
            ),
        ]
        if "new_device" in active_scenarios:
            devices.append(
                DeviceInfo(
                    ip_address="192.168.1.214",
                    mac_address="de:ad:be:ef:00:42",
                    device_name="keegan-relay.local",
                    first_seen=now,
                    last_seen=now,
                    bytes_total=120_000,
                )
            )

        dns_queries: list[DnsQueryMetadata] = [
            DnsQueryMetadata(query_name="cdn.debian.org", process_name="apt", pid=1100),
        ]
        if "suspicious_dns" in active_scenarios:
            dns_queries.append(
                DnsQueryMetadata(
                    query_name="x9k2m8p1q7z4v3n6b5c2a8w4e7r1t9y.example.invalid",
                    query_type="TXT",
                    process_name="curl",
                    pid=9950,
                    timestamp=now,
                )
            )

        return interfaces, connections, processes, devices, dns_queries
