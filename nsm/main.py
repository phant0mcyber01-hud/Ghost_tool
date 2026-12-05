"""Application entry point supporting GUI mode and --demo / --headless CLI flags."""

from __future__ import annotations

import argparse
import json
import sys

from nsm.core.config import AppConfig
from nsm.service.monitor_service import MonitorService


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="ghost-tool",
        description="Ghost Tool — Personal Linux Network Security Monitor",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Start in offline Demo Mode with simulated network telemetry.",
    )
    parser.add_argument(
        "--headless",
        action="store_true",
        help="Run a single poll cycle in headless mode and print JSON summary.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    config = AppConfig(demo_mode=args.demo)
    service = MonitorService(config=config)

    if args.headless:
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

    from PySide6.QtWidgets import QApplication
    from nsm.ui.main_window import MainWindow

    app = QApplication(sys.argv)
    app.setApplicationName("Ghost Tool")
    window = MainWindow(service)
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
