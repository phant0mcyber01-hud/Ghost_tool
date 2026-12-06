"""Hybrid async network & port scanner with banner grabbing, risk scoring, and Nmap XML support."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import csv
from dataclasses import dataclass, field
import ipaddress
import json
from pathlib import Path
import shutil
import socket
import subprocess
import time
from typing import Any, Callable
import xml.etree.ElementTree as ET

from nsm.core.models import Severity, utc_now_iso
from nsm.scanner.inspector import (
    HTTP_PORTS,
    TLS_PORTS,
    inspect_http_endpoint,
    inspect_tls_socket,
)
from nsm.scanner.profiles import (
    SCAN_PROFILES,
    ScanProfile,
    get_port_intelligence,
    severity_ru,
)


@dataclass(slots=True)
class PortFinding:
    port: int
    protocol: str
    state: str
    service: str
    banner: str = ""
    latency_ms: float = 0.0
    risk: Severity = Severity.INFO
    remediation: str = ""


@dataclass(slots=True)
class HostScanResult:
    ip: str
    hostname: str = ""
    status: str = "up"
    os_hint: str = "Linux / Unix"
    latency_ms: float = 0.0
    ports: list[PortFinding] = field(default_factory=list)
    security_score: int = 100

    def compute_score(self) -> int:
        penalty = 0
        for p in self.ports:
            if p.state != "open":
                continue
            penalty += {
                Severity.INFO: 1,
                Severity.LOW: 4,
                Severity.MEDIUM: 10,
                Severity.HIGH: 18,
                Severity.CRITICAL: 35,
            }[p.risk]
        self.security_score = max(0, min(100, 100 - penalty))
        return self.security_score

    @property
    def highest_risk(self) -> Severity:
        if not self.ports:
            return Severity.INFO
        return max((p.risk for p in self.ports), key=lambda s: s.rank)


@dataclass(slots=True)
class ScanResult:
    target: str
    profile_id: str
    profile_name: str
    command_display: str
    engine_used: str
    started_at: str
    finished_at: str
    duration_sec: float
    hosts: list[HostScanResult] = field(default_factory=list)

    @property
    def total_open_ports(self) -> int:
        return sum(len([p for p in h.ports if p.state == "open"]) for h in self.hosts)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "profile_id": self.profile_id,
            "profile_name": self.profile_name,
            "command": self.command_display,
            "engine_used": self.engine_used,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_sec": round(self.duration_sec, 3),
            "hosts": [
                {
                    "ip": h.ip,
                    "hostname": h.hostname,
                    "status": h.status,
                    "os_hint": h.os_hint,
                    "latency_ms": round(h.latency_ms, 2),
                    "security_score": h.security_score,
                    "highest_risk": h.highest_risk.value,
                    "ports": [
                        {
                            "port": p.port,
                            "protocol": p.protocol,
                            "state": p.state,
                            "service": p.service,
                            "banner": p.banner,
                            "risk": p.risk.value,
                            "remediation": p.remediation,
                        }
                        for p in h.ports
                    ],
                }
                for h in self.hosts
            ],
        }


def build_command_preview(target: str, profile_id: str, prefer_nmap: bool = True) -> str:
    profile = SCAN_PROFILES.get(profile_id, SCAN_PROFILES["quick"])
    clean_target = target.strip() or "127.0.0.1"
    if profile.is_demo:
        return "ghost-scan --demo-recon --topology --risk-audit"
    if prefer_nmap and shutil.which("nmap"):
        return f"nmap {profile.nmap_args} {clean_target}  # + Ghost Risk Engine"
    return (
        f"ghost-scan --profile {profile.profile_id} "
        f"--ports {len(profile.ports)} --banners {clean_target}"
    )


def expand_targets(target: str, max_hosts: int = 64) -> list[str]:
    raw = target.strip() or "127.0.0.1"
    if "/" in raw:
        try:
            net = ipaddress.ip_network(raw, strict=False)
            hosts = [str(ip) for ip in net.hosts()]
            return hosts[:max_hosts] if hosts else [str(net.network_address)]
        except ValueError:
            return [raw]
    return [t.strip() for t in raw.split(",") if t.strip()][:max_hosts]


def parse_nmap_xml(xml_text: str) -> list[HostScanResult]:
    """Parse `nmap -oX -` XML output and enrich each port with Ghost risk intelligence."""
    hosts: list[HostScanResult] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return hosts

    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        state = status_el.attrib.get("state", "up") if status_el is not None else "up"
        addr_el = host_el.find("address[@addrtype='ipv4']")
        if addr_el is None:
            addr_el = host_el.find("address")
        if addr_el is None:
            continue
        ip = addr_el.attrib.get("addr", "")
        hostname = ""
        hn_el = host_el.find("hostnames/hostname")
        if hn_el is not None:
            hostname = hn_el.attrib.get("name", "")

        findings: list[PortFinding] = []
        for port_el in host_el.findall("ports/port"):
            state_el = port_el.find("state")
            pstate = state_el.attrib.get("state", "unknown") if state_el is not None else "unknown"
            if pstate != "open":
                continue
            port_num = int(port_el.attrib.get("portid", "0"))
            proto = port_el.attrib.get("protocol", "tcp").upper()
            svc_el = port_el.find("service")
            svc_name = svc_el.attrib.get("name", "") if svc_el is not None else ""
            product = svc_el.attrib.get("product", "") if svc_el is not None else ""
            version = svc_el.attrib.get("version", "") if svc_el is not None else ""
            banner = f"{product} {version}".strip()

            svc, risk, hint = get_port_intelligence(port_num, svc_name)
            findings.append(
                PortFinding(
                    port=port_num,
                    protocol=proto,
                    state=pstate,
                    service=svc,
                    banner=banner,
                    risk=risk,
                    remediation=hint,
                )
            )

        h = HostScanResult(ip=ip, hostname=hostname, status=state, ports=findings)
        h.compute_score()
        hosts.append(h)
    return hosts


def render_topology_ascii(result: ScanResult) -> str:
    """Render a clean Zenmap-inspired tactical ASCII/Unicode topology map."""
    if not result.hosts:
        return "Устройства пока не найдены. Нажми «НАЧАТЬ ПРОВЕРКУ» (F5) или «Учебная сеть» (F6), чтобы построить карту."

    lines = [
        "                  [ GHOST TOOL // OVERWATCH — КАРТА СЕТИ ]",
        "                                     │",
        "                         ┌───────────┴───────────┐",
        f"                         │  Цель: {result.target[:15]:<15}│",
        "                         └───────────┬───────────┘",
        "                                     │",
    ]
    total = len(result.hosts)
    for idx, host in enumerate(result.hosts):
        branch = "└──" if idx == total - 1 else "├──"
        pipe = "   " if idx == total - 1 else "│  "
        label = f"{host.hostname} ({host.ip})" if host.hostname else host.ip
        risk_txt = severity_ru(host.highest_risk)
        ports_str = ", ".join(f"{p.port} ({p.service})" for p in host.ports[:4])
        if len(host.ports) > 4:
            ports_str += f" (+ещё {len(host.ports) - 4})"
        lines.append(
            f"  {branch} [●] {label}  |  Защита: {host.security_score}/100  |  Статус: {risk_txt}"
        )
        lines.append(
            f"  {pipe}     └─ Открытые порты ({len(host.ports)}): {ports_str or 'нет открытых портов (тихо)'}"
        )
    return "\n".join(lines)


class GhostScanner:
    """Hybrid defensive scanner with optional Nmap XML backend, fast thread-pool TCP engine, and Demo Recon."""

    def scan_sync(
        self,
        target: str,
        profile_id: str = "quick",
        *,
        use_nmap_if_available: bool = False,
        on_log: Callable[[str], None] | None = None,
    ) -> ScanResult:
        profile = SCAN_PROFILES.get(profile_id, SCAN_PROFILES["quick"])
        started_at = utc_now_iso()
        t0 = time.monotonic()

        def log(msg: str) -> None:
            if on_log:
                on_log(msg)

        cmd_preview = build_command_preview(target, profile.profile_id, prefer_nmap=use_nmap_if_available)
        log(f"[СТАРТ] Режим: {profile.name} — {profile.description}")
        log(f"[ЦЕЛЬ]  Проверяем адрес: {target.strip() or '127.0.0.1'}")

        if profile.is_demo:
            hosts = self._run_demo_recon_sync(log)
            engine = "Учебный стенд Ghost Tool"
        elif use_nmap_if_available and shutil.which("nmap"):
            hosts = self._run_nmap_xml_sync(target, profile, log)
            engine = "Nmap + Анализ рисков Ghost Tool"
        else:
            effective_target = "127.0.0.1" if profile.profile_id == "local_audit" else target
            hosts = self._run_tcp_scan_sync(effective_target, profile, log)
            engine = "Встроенный сканер Ghost Tool"

        duration = time.monotonic() - t0
        result = ScanResult(
            target=target.strip() or "127.0.0.1",
            profile_id=profile.profile_id,
            profile_name=profile.name,
            command_display=cmd_preview,
            engine_used=engine,
            started_at=started_at,
            finished_at=utc_now_iso(),
            duration_sec=duration,
            hosts=hosts,
        )
        log(
            f"[DONE]  Готово за {duration:.2f} сек: найдено устройств — {len(hosts)}, "
            f"открытых портов — {result.total_open_ports}."
        )
        return result

    async def scan(
        self,
        target: str,
        profile_id: str = "quick",
        *,
        use_nmap_if_available: bool = False,
        on_log: Callable[[str], None] | None = None,
    ) -> ScanResult:
        return await asyncio.to_thread(
            self.scan_sync,
            target,
            profile_id,
            use_nmap_if_available=use_nmap_if_available,
            on_log=on_log,
        )

    def _run_demo_recon_sync(self, log: Callable[[str], None]) -> list[HostScanResult]:
        demo_specs = [
            (
                "192.168.1.1",
                "hesh-gateway.local",
                "Linux 5.15 (Router/Gateway)",
                1.4,
                [
                    (53, "dns", "dnsmasq 2.89"),
                    (80, "http", "nginx/1.24 (Admin UI)"),
                    (443, "https", "nginx/1.24 TLSv1.3"),
                ],
            ),
            (
                "192.168.1.15",
                "riley-node.local",
                "Linux 6.6 (Raspberry Pi / IoT)",
                2.8,
                [
                    (22, "ssh", "OpenSSH 9.2p1 Debian"),
                    (1883, "mqtt", "Mosquitto 2.0.18 (anonymous?)"),
                    (6379, "redis", "Redis 7.0.12 (no-auth exposed)"),
                ],
            ),
            (
                "192.168.1.42",
                "logan-workstation.local",
                "Linux 6.8 (Ubuntu Desktop)",
                0.4,
                [
                    (22, "ssh", "OpenSSH 9.6p1 Ubuntu"),
                    (3000, "http-dev", "Vite / Local Dev Server"),
                    (5432, "postgresql", "PostgreSQL 16.2"),
                ],
            ),
            (
                "192.168.1.214",
                "keegan-relay.local",
                "Linux 6.1 (Unknown Host)",
                6.3,
                [
                    (23, "telnet", "BusyBox telnetd"),
                    (4444, "metasploit/c2", "Unidentified TCP listener"),
                    (8080, "http-proxy", "SimpleHTTP/0.6 Python"),
                ],
            ),
        ]

        hosts: list[HostScanResult] = []
        for ip, name, os_hint, lat, raw_ports in demo_specs:
            log(f"[HOST]  Probing {ip} ({name}) ...")
            findings: list[PortFinding] = []
            for pnum, svc_hint, banner in raw_ports:
                svc, risk, hint = get_port_intelligence(pnum, svc_hint)
                findings.append(
                    PortFinding(
                        port=pnum,
                        protocol="TCP",
                        state="open",
                        service=svc,
                        banner=banner,
                        latency_ms=lat,
                        risk=risk,
                        remediation=hint,
                    )
                )
                log(f"        OPEN  {pnum}/tcp  {svc:<14} [{risk.value:<8}] {banner}")
            host = HostScanResult(
                ip=ip,
                hostname=name,
                status="up",
                os_hint=os_hint,
                latency_ms=lat,
                ports=findings,
            )
            host.compute_score()
            hosts.append(host)
        return hosts

    def _run_nmap_xml_sync(
        self, target: str, profile: ScanProfile, log: Callable[[str], None]
    ) -> list[HostScanResult]:
        args = ["nmap", *profile.nmap_args.split(), "-oX", "-", target.strip() or "127.0.0.1"]
        log(f"[NMAP]  Executing: {' '.join(args)}")
        try:
            proc = subprocess.run(
                args,
                capture_output=True,
                text=True,
                timeout=120,
            )
            if proc.returncode != 0:
                log(f"[WARN]  nmap returned {proc.returncode}: {proc.stderr.strip()}")
                return self._run_tcp_scan_sync(target, profile, log)
            hosts = parse_nmap_xml(proc.stdout)
            for h in hosts:
                log(f"[HOST]  {h.ip} ({h.hostname or 'unknown'}) — {len(h.ports)} open, score {h.security_score}/100")
            return hosts
        except (OSError, subprocess.SubprocessError) as exc:
            log(f"[WARN]  nmap failed ({exc}), falling back to Ghost Engine.")
            return self._run_tcp_scan_sync(target, profile, log)

    def _run_tcp_scan_sync(
        self, target: str, profile: ScanProfile, log: Callable[[str], None]
    ) -> list[HostScanResult]:
        targets = expand_targets(target)
        hosts: list[HostScanResult] = []

        for host_target in targets:
            resolved_ip = host_target
            hostname = ""
            try:
                resolved_ip = socket.gethostbyname(host_target)
                if resolved_ip != host_target:
                    hostname = host_target
            except OSError:
                log(f"[SKIP]  Could not resolve '{host_target}'")
                continue

            log(f"[HOST]  Scanning {resolved_ip} ({len(profile.ports)} ports)...")
            max_workers = max(1, min(profile.concurrency, len(profile.ports)))
            with ThreadPoolExecutor(max_workers=max_workers) as pool:
                results = list(
                    pool.map(
                        lambda p: self._probe_port_sync(
                            resolved_ip, p, profile.timeout_sec, profile.grab_banners
                        ),
                        profile.ports,
                    )
                )

            open_ports = sorted(
                [r for r in results if r is not None],
                key=lambda p: p.port,
            )
            for pf in open_ports:
                log(
                    f"        OPEN  {pf.port}/tcp  {pf.service:<14} "
                    f"[{pf.risk.value:<8}] {pf.banner}"
                )

            avg_lat = (
                sum(p.latency_ms for p in open_ports) / len(open_ports)
                if open_ports
                else 0.0
            )
            if open_ports or len(targets) == 1:
                host_obj = HostScanResult(
                    ip=resolved_ip,
                    hostname=hostname,
                    status="up" if open_ports or resolved_ip == "127.0.0.1" else "filtered/quiet",
                    latency_ms=avg_lat,
                    ports=open_ports,
                )
                host_obj.compute_score()
                hosts.append(host_obj)
        return hosts

    @staticmethod
    def _probe_port_sync(
        ip: str,
        port: int,
        timeout_sec: float,
        grab_banner: bool,
    ) -> PortFinding | None:
        t0 = time.monotonic()
        try:
            sock = socket.create_connection((ip, port), timeout=timeout_sec)
        except OSError:
            return None

        latency_ms = (time.monotonic() - t0) * 1000.0
        banner = ""
        svc, risk, hint = get_port_intelligence(port)

        if grab_banner and (port in HTTP_PORTS or port in TLS_PORTS):
            try:
                sock.close()
            except OSError:
                pass
            use_tls = port in TLS_PORTS
            if port in HTTP_PORTS:
                info = inspect_http_endpoint(
                    ip, port, use_tls=use_tls, timeout_sec=max(0.5, timeout_sec)
                )
                banner = info.banner_summary
                if info.risk_override is not None and info.risk_override.rank > risk.rank:
                    risk = info.risk_override
                if info.extra_hint:
                    hint = f"{hint} {info.extra_hint}".strip()
            else:
                tls_str, tls_risk, tls_hint = inspect_tls_socket(
                    ip, port, timeout_sec=max(0.5, timeout_sec)
                )
                banner = tls_str
                if tls_risk is not None and tls_risk.rank > risk.rank:
                    risk = tls_risk
                if tls_hint:
                    hint = f"{hint} {tls_hint}".strip()
        else:
            try:
                sock.settimeout(0.35)
                if grab_banner:
                    data = sock.recv(256)
                    if data:
                        first_line = data.decode("utf-8", errors="replace").splitlines()[0]
                        banner = first_line.strip()[:80]
            except (OSError, IndexError):
                pass
            finally:
                try:
                    sock.close()
                except OSError:
                    pass

        return PortFinding(
            port=port,
            protocol="TCP",
            state="open",
            service=svc,
            banner=banner,
            latency_ms=latency_ms,
            risk=risk,
            remediation=hint,
        )


def diff_scan_payloads(prev: dict[str, Any], curr: dict[str, Any]) -> dict[str, Any]:
    """Compare two ScanResult dictionaries and compute added/removed hosts, ports, and score deltas."""
    prev_hosts = {h["ip"]: h for h in prev.get("hosts", [])}
    curr_hosts = {h["ip"]: h for h in curr.get("hosts", [])}

    new_hosts = sorted(set(curr_hosts) - set(prev_hosts))
    gone_hosts = sorted(set(prev_hosts) - set(curr_hosts))
    port_changes: list[dict[str, Any]] = []

    for ip in sorted(set(prev_hosts) & set(curr_hosts)):
        ph = prev_hosts[ip]
        ch = curr_hosts[ip]
        p_ports = {(p["port"], p["protocol"]): p for p in ph.get("ports", [])}
        c_ports = {(p["port"], p["protocol"]): p for p in ch.get("ports", [])}

        opened = [c_ports[k] for k in sorted(set(c_ports) - set(p_ports))]
        closed = [p_ports[k] for k in sorted(set(p_ports) - set(c_ports))]
        score_delta = int(ch.get("security_score", 100)) - int(ph.get("security_score", 100))

        if opened or closed or score_delta != 0:
            port_changes.append(
                {
                    "ip": ip,
                    "hostname": ch.get("hostname") or ph.get("hostname") or "",
                    "opened": opened,
                    "closed": closed,
                    "prev_score": ph.get("security_score", 100),
                    "curr_score": ch.get("security_score", 100),
                    "score_delta": score_delta,
                }
            )

    return {
        "target": curr.get("target", ""),
        "prev_time": prev.get("finished_at", ""),
        "curr_time": curr.get("finished_at", ""),
        "new_hosts": new_hosts,
        "gone_hosts": gone_hosts,
        "host_changes": port_changes,
        "has_changes": bool(new_hosts or gone_hosts or port_changes),
    }


def export_scan_dossier(
    result: ScanResult,
    out_dir: str | Path,
    base_name: str = "",
) -> dict[str, Path]:
    """Export a completed ScanResult into JSON, CSV, and Markdown security dossier files."""
    folder = Path(out_dir)
    folder.mkdir(parents=True, exist_ok=True)
    stem = base_name or f"ghost_scan_{result.profile_id}"

    json_path = folder / f"{stem}.json"
    csv_path = folder / f"{stem}.csv"
    md_path = folder / f"{stem}.md"

    payload = result.to_dict()
    json_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(
            ["ip", "hostname", "security_score", "port", "protocol", "service", "risk", "banner", "remediation"]
        )
        for h in result.hosts:
            if not h.ports:
                writer.writerow([h.ip, h.hostname, h.security_score, "", "", "none", "INFO", "", ""])
            for p in h.ports:
                writer.writerow(
                    [h.ip, h.hostname, h.security_score, p.port, p.protocol, p.service, p.risk.value, p.banner, p.remediation]
                )

    md_lines = [
        f"# Ghost Tool — Defensive Scan Dossier (`{result.target}`)",
        "",
        f"- **Profile:** {result.profile_name} (`{result.profile_id}`)",
        f"- **Engine:** {result.engine_used}",
        f"- **Command:** `{result.command_display}`",
        f"- **Finished:** `{result.finished_at}` ({result.duration_sec:.2f}s)",
        f"- **Discovered:** {len(result.hosts)} host(s), {result.total_open_ports} open port(s)",
        "",
        "## Network Topology",
        "```text",
        render_topology_ascii(result),
        "```",
        "",
        "## Host Security Posture & Open Ports",
    ]
    for h in result.hosts:
        title = f"{h.hostname} (`{h.ip}`)" if h.hostname else f"`{h.ip}`"
        md_lines.append(f"### {title} — Score: **{h.security_score}/100** (Highest Risk: `{h.highest_risk.value}`)")
        if not h.ports:
            md_lines.append("- No exposed ports detected.")
        else:
            md_lines.append("| Port | Service | Risk | Banner / TLS / HTTP | Hardening Recommendation |")
            md_lines.append("|---:|---|---|---|---|")
            for p in h.ports:
                md_lines.append(
                    f"| `{p.port}/{p.protocol.lower()}` | {p.service} | **{p.risk.value}** | {p.banner or '-'} | {p.remediation} |"
                )
        md_lines.append("")

    md_path.write_text("\n".join(md_lines), encoding="utf-8")
    return {"json": json_path, "csv": csv_path, "md": md_path}
