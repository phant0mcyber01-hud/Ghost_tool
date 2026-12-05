"""Zenmap-style scan profiles and defensive port risk knowledge base."""

from __future__ import annotations

from dataclasses import dataclass

from nsm.core.models import Severity


@dataclass(frozen=True, slots=True)
class ScanProfile:
    profile_id: str
    name: str
    description: str
    ports: tuple[int, ...]
    concurrency: int
    timeout_sec: float
    grab_banners: bool
    nmap_args: str
    is_demo: bool = False


COMMON_PORTS_QUICK: tuple[int, ...] = (
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
    443, 445, 587, 993, 995, 1433, 1883, 2375, 3000,
    3306, 3389, 4444, 5000, 5432, 5900, 6379, 8000,
    8080, 8443, 8888, 9000, 9090, 9200, 27017, 31337,
)

COMMON_PORTS_INTENSE: tuple[int, ...] = tuple(
    sorted(
        set(COMMON_PORTS_QUICK)
        | {
            67, 68, 69, 111, 123, 161, 389, 514, 631, 636,
            873, 1080, 1194, 1521, 2049, 2181, 2222, 2376,
            3128, 4000, 4200, 5001, 5353, 5555, 5601, 5672,
            6443, 6667, 7001, 8008, 8081, 8181, 8500, 9001,
            9100, 9443, 10000, 11211, 50000,
        }
    )
)

SCAN_PROFILES: dict[str, ScanProfile] = {
    "quick": ScanProfile(
        profile_id="quick",
        name="Ghost Quick Recon",
        description="Fast defensive check of high-value ports with banner capture & risk scoring.",
        ports=COMMON_PORTS_QUICK,
        concurrency=64,
        timeout_sec=0.6,
        grab_banners=True,
        nmap_args="-sV -T4 -F",
    ),
    "intense": ScanProfile(
        profile_id="intense",
        name="Intense Service & Banner",
        description="Deep service fingerprinting, extended port list, and security posture audit.",
        ports=COMMON_PORTS_INTENSE,
        concurrency=80,
        timeout_sec=1.0,
        grab_banners=True,
        nmap_args="-sV -T4 --top-ports 200",
    ),
    "stealth": ScanProfile(
        profile_id="stealth",
        name="Low-Noise Watch",
        description="Throttled concurrency check for quiet local network verification.",
        ports=COMMON_PORTS_QUICK,
        concurrency=12,
        timeout_sec=1.2,
        grab_banners=False,
        nmap_args="-sT -T2 -F",
    ),
    "local_audit": ScanProfile(
        profile_id="local_audit",
        name="Local Host Self-Audit",
        description="Audits exposed listening services on 127.0.0.1 and scores host hardening.",
        ports=COMMON_PORTS_INTENSE,
        concurrency=100,
        timeout_sec=0.35,
        grab_banners=True,
        nmap_args="-sV -T4 127.0.0.1",
    ),
    "demo": ScanProfile(
        profile_id="demo",
        name="Demo Recon (Offline)",
        description="Simulates a multi-host local network scan offline with Ghost squad nodes.",
        ports=COMMON_PORTS_QUICK,
        concurrency=32,
        timeout_sec=0.1,
        grab_banners=True,
        nmap_args="--demo-recon",
        is_demo=True,
    ),
}

# Service name, Risk severity, Hardening recommendation
PORT_INTELLIGENCE: dict[int, tuple[str, Severity, str]] = {
    21: ("ftp", Severity.HIGH, "Plaintext credentials. Prefer SFTP (SSH) and disable FTP."),
    22: ("ssh", Severity.LOW, "Ensure key-only auth, disable root login, and keep OpenSSH updated."),
    23: ("telnet", Severity.CRITICAL, "Unencrypted remote shell. Disable Telnet immediately; use SSH."),
    25: ("smtp", Severity.LOW, "Verify SMTP relay restrictions and TLS enforcement."),
    53: ("dns", Severity.INFO, "Confirm resolver is bound only to trusted local interfaces."),
    80: ("http", Severity.LOW, "Unencrypted web traffic. Redirect to HTTPS (443) if sensitive."),
    135: ("msrpc", Severity.MEDIUM, "Restrict RPC endpoint mapper to local subnet via firewall."),
    139: ("netbios-ssn", Severity.MEDIUM, "Disable legacy NetBIOS if SMBv3-only is supported."),
    443: ("https", Severity.INFO, "Verify TLS 1.2/1.3 configuration and valid certificate."),
    445: ("smb", Severity.HIGH, "Restrict SMB (445) strictly to LAN; disable SMBv1."),
    1433: ("mssql", Severity.HIGH, "Never expose SQL Server outside trusted internal hosts."),
    1883: ("mqtt", Severity.MEDIUM, "Enable MQTT authentication and TLS (8883)."),
    2375: ("docker-api", Severity.CRITICAL, "Unencrypted Docker daemon API grants root-equivalent access! Bind to Unix socket only."),
    3000: ("http-dev", Severity.LOW, "Development server detected; bind to 127.0.0.1 when not sharing."),
    3306: ("mysql", Severity.HIGH, "Bind MySQL to 127.0.0.1 unless remote DB access is required."),
    3389: ("rdp", Severity.HIGH, "Protect RDP with VPN/NLA and strict firewall allowlists."),
    4444: ("metasploit/c2", Severity.CRITICAL, "Common reverse-shell/C2 port! Verify owning process immediately."),
    5432: ("postgresql", Severity.HIGH, "Bind PostgreSQL to localhost and enforce scram-sha-256 auth."),
    5900: ("vnc", Severity.HIGH, "VNC is often unencrypted; tunnel over SSH or restrict to localhost."),
    6379: ("redis", Severity.CRITICAL, "Redis often lacks auth by default. Bind to 127.0.0.1 and enable ACL/requirepass."),
    6667: ("irc", Severity.MEDIUM, "Uncommon IRC service; confirm this is intentional."),
    8000: ("http-alt", Severity.LOW, "Verify whether this local HTTP service needs external exposure."),
    8080: ("http-proxy", Severity.LOW, "Ensure admin panels or proxies on 8080 require authentication."),
    8443: ("https-alt", Severity.INFO, "Confirm certificate validity and access control."),
    9001: ("tor/alt", Severity.MEDIUM, "Uncommon service port; verify owning application."),
    9200: ("elasticsearch", Severity.HIGH, "Restrict Elasticsearch HTTP API to localhost or enable TLS+auth."),
    11211: ("memcached", Severity.HIGH, "Bind Memcached to 127.0.0.1 to prevent exposure/amplification."),
    27017: ("mongodb", Severity.HIGH, "Bind MongoDB to 127.0.0.1 and enable authentication."),
    31337: ("elite/backdoor", Severity.CRITICAL, "Watchlist port! Inspect associated binary and process immediately."),
}


def get_port_intelligence(port: int, detected_service: str = "") -> tuple[str, Severity, str]:
    if port in PORT_INTELLIGENCE:
        svc, sev, hint = PORT_INTELLIGENCE[port]
        return detected_service or svc, sev, hint
    return (
        detected_service or "unknown",
        Severity.INFO,
        "Verify whether this listening port is required by an expected service.",
    )
