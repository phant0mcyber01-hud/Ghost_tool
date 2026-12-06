"""Unit and integration tests for GhostScanner, Nmap XML parsing, risk scoring, and Rich rendering."""

import asyncio
from io import StringIO

from rich.console import Console

from nsm.core.models import Severity
from nsm.scanner.engine import (
    GhostScanner,
    build_command_preview,
    diff_scan_payloads,
    expand_targets,
    export_scan_dossier,
    parse_nmap_xml,
    render_topology_ascii,
)
from nsm.scanner.inspector import detect_local_lan_target
from nsm.storage.database import LocalDatabase
from nsm.tui.rich_cli import render_scan_result


def test_demo_recon_and_rich_render() -> None:
    scanner = GhostScanner()
    logs: list[str] = []
    result = scanner.scan_sync("192.168.1.0/24", "demo", on_log=logs.append)

    assert len(result.hosts) == 4
    assert result.total_open_ports >= 10
    hostnames = {h.hostname for h in result.hosts}
    assert "hesh-gateway.local" in hostnames
    assert "riley-node.local" in hostnames
    assert "keegan-relay.local" in hostnames

    # keegan-relay has Telnet (23) + port 4444 -> CRITICAL risk and low security score
    keegan = next(h for h in result.hosts if h.hostname == "keegan-relay.local")
    assert keegan.highest_risk == Severity.CRITICAL
    assert keegan.security_score < 50

    topo = render_topology_ascii(result)
    assert "GHOST TOOL // OVERWATCH" in topo
    assert "riley-node.local" in topo

    buf = StringIO()
    console = Console(file=buf, force_terminal=False, width=120)
    render_scan_result(result, console=console)
    output = buf.getvalue()
    assert "Открытые порты и понятный разбор рисков" in output
    assert "Network Topology" in output


def test_nmap_xml_parser_and_risk_enrichment() -> None:
    sample_xml = """<?xml version="1.0"?>
    <nmaprun>
      <host>
        <status state="up"/>
        <address addr="192.168.1.50" addrtype="ipv4"/>
        <hostnames><hostname name="lab-box.local"/></hostnames>
        <ports>
          <port protocol="tcp" portid="22">
            <state state="open"/>
            <service name="ssh" product="OpenSSH" version="9.6"/>
          </port>
          <port protocol="tcp" portid="6379">
            <state state="open"/>
            <service name="redis" product="Redis" version="7.0"/>
          </port>
        </ports>
      </host>
    </nmaprun>
    """
    hosts = parse_nmap_xml(sample_xml)
    assert len(hosts) == 1
    assert hosts[0].hostname == "lab-box.local"
    assert hosts[0].highest_risk == Severity.CRITICAL
    assert any(p.port == 6379 and p.risk == Severity.CRITICAL for p in hosts[0].ports)


def test_target_expansion_and_command_preview() -> None:
    ips = expand_targets("192.168.1.0/30")
    assert ips == ["192.168.1.1", "192.168.1.2"]
    assert "ghost-scan" in build_command_preview("127.0.0.1", "quick", prefer_nmap=False)


def test_scan_diff_history_and_dossier_export(tmp_path) -> None:
    scanner = GhostScanner()
    res1 = scanner.scan_sync("192.168.1.0/24", "demo")
    p1 = res1.to_dict()

    # Simulate a second scan where port 23 on keegan-relay was closed and port 9090 opened
    p2 = res1.to_dict()
    for h in p2["hosts"]:
        if h["hostname"] == "keegan-relay.local":
            h["ports"] = [p for p in h["ports"] if p["port"] != 23]
            h["ports"].append(
                {
                    "port": 9090,
                    "protocol": "TCP",
                    "state": "open",
                    "service": "prometheus",
                    "banner": "",
                    "risk": "LOW",
                    "remediation": "Restrict metrics.",
                }
            )
            h["security_score"] = 60

    diff = diff_scan_payloads(p1, p2)
    assert diff["has_changes"] is True
    keegan_diff = next(c for c in diff["host_changes"] if c["hostname"] == "keegan-relay.local")
    assert any(op["port"] == 9090 for op in keegan_diff["opened"])
    assert any(cp["port"] == 23 for cp in keegan_diff["closed"])

    db = LocalDatabase(tmp_path / "hist.db")
    try:
        db.save_scan_history(p1)
        db.save_scan_history(p2)
        hist = db.get_scan_history(target="192.168.1.0/24")
        assert len(hist) == 2
    finally:
        db.close()

    exported = export_scan_dossier(res1, tmp_path / "exports")
    assert exported["json"].exists()
    assert exported["csv"].exists()
    assert exported["md"].exists()
    assert "Network Topology" in exported["md"].read_text(encoding="utf-8")

    local_ip, cidr = detect_local_lan_target()
    assert local_ip
    assert cidr


def test_textual_stylesheet_and_tui_import() -> None:
    try:
        from pathlib import Path
        from textual.css.stylesheet import Stylesheet
        from nsm.tui.app import GhostToolTUI

        css_path = Path(GhostToolTUI.__module__.replace(".", "/")).parent / "ghost.tcss"
        if not css_path.exists():
            import nsm.tui.app as tui_mod
            css_path = Path(tui_mod.__file__).parent / "ghost.tcss"
        sheet = Stylesheet()
        sheet.read(css_path)
        sheet.parse()
    except ImportError:
        pass
