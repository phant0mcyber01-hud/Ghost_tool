"""Ghost Tool entry point supporting Zenmap-style TUI (default), Rich CLI scan, PySide6 GUI, and headless mode."""

from __future__ import annotations

import argparse
import json
import sys

from nsm.core.config import AppConfig
from nsm.scanner.profiles import SCAN_PROFILES
from nsm.service.monitor_service import MonitorService


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="ghost-tool",
        description="Ghost Tool — Zenmap-Grade Terminal Defensive Scanner & Personal Linux NSM",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run in offline Demo Mode (simulated Ghost squad topology & telemetry).",
    )
    parser.add_argument(
        "--gui",
        action="store_true",
        help="Launch the PySide6 desktop GUI instead of the terminal Zenmap TUI.",
    )
    parser.add_argument(
        "--scan",
        metavar="TARGET",
        default="",
        help="Run a direct Zenmap-styled terminal scan against TARGET (or 'lan' for auto-detected /24 subnet).",
    )
    parser.add_argument(
        "--lan",
        action="store_true",
        help="Auto-detect your active local /24 subnet as the initial scan target.",
    )
    parser.add_argument(
        "--profile",
        choices=list(SCAN_PROFILES.keys()),
        default="quick",
        help="Scan profile for --scan or initial TUI selection (default: quick).",
    )
    parser.add_argument(
        "--nmap",
        action="store_true",
        help="Use installed nmap binary (XML output) enriched with Ghost Risk Engine.",
    )
    parser.add_argument(
        "--export",
        metavar="PATH",
        default="",
        help="Export --scan results to a JSON file.",
    )
    parser.add_argument(
        "--headless",
        action="store_true",
        help="Run a single NSM poll cycle in headless mode and print JSON summary.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    if args.headless:
        config = AppConfig(demo_mode=args.demo)
        service = MonitorService(config=config)
        try:
            snap = service.poll_once()
            print(
                json.dumps(
                    {
                        "status": snap.network_status,
                        "interface": snap.active_interface,
                        "download_bps": snap.download_bps,
                        "upload_bps": snap.upload_bps,
                        "active_connections": snap.active_connections_count,
                        "open_alerts": snap.open_alerts_count,
                    },
                    indent=2,
                )
            )
            return 0
        finally:
            service.close()

    if args.scan:
        from nsm.tui.rich_cli import run_rich_scan

        profile = "demo" if args.demo else args.profile
        return run_rich_scan(
            args.scan,
            profile_id=profile,
            use_nmap=args.nmap,
            export_dir=args.export,
        )

    if args.gui:
        from PySide6.QtWidgets import QApplication
        from nsm.ui.main_window import MainWindow

        config = AppConfig(demo_mode=args.demo)
        service = MonitorService(config=config)
        app = QApplication(sys.argv)
        app.setApplicationName("Ghost Tool")
        window = MainWindow(service)
        window.show()
        return app.exec()

    # Default: Zenmap-style interactive Terminal UI (Textual if available, Rich fallback otherwise)
    initial_target = "127.0.0.1"
    if args.lan:
        from nsm.scanner.inspector import detect_local_lan_target

        _, initial_target = detect_local_lan_target()

    try:
        from nsm.tui.app import run_tui

        return run_tui(demo_mode=args.demo, target=initial_target)
    except ImportError:
        from nsm.tui.rich_cli import run_rich_scan

        profile = "demo" if args.demo else args.profile
        target = "192.168.1.0/24" if args.demo else initial_target
        return run_rich_scan(target, profile_id=profile, use_nmap=args.nmap, export_dir=args.export)


if __name__ == "__main__":
    raise SystemExit(main())
