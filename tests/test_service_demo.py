"""Integration tests for MonitorService in Demo Mode and headless CLI."""

from nsm.core.config import AppConfig
from nsm.main import main as cli_main
from nsm.service.monitor_service import MonitorService


def test_demo_mode_end_to_end(tmp_path) -> None:
    cfg = AppConfig(demo_mode=True, db_path=str(tmp_path / "demo.db"))
    service = MonitorService(config=cfg)
    try:
        # Warm up baseline
        for _ in range(4):
            snap = service.poll_once()
            assert snap.demo_mode is True
            assert snap.active_interface == "eth0"

        # Inject all 4 demo scenarios
        service.trigger_demo_scenario("traffic_spike")
        service.trigger_demo_scenario("suspicious_process")
        service.trigger_demo_scenario("suspicious_dns")
        service.trigger_demo_scenario("new_device")

        snap = service.poll_once()
        event_types = {e.event_type for e in snap.new_events}
        assert "TRAFFIC_SPIKE" in event_types
        assert "SENSITIVE_PORT_CONNECTION" in event_types
        assert "SUSPICIOUS_DNS_PATTERN" in event_types
        assert "NEW_LOCAL_DEVICE" in event_types
        assert "UNEXPECTED_PROCESS_PATH" in event_types
        assert snap.open_alerts_count >= 5

        # Pause and resume
        service.set_monitoring_active(False)
        paused = service.poll_once()
        assert paused.network_status == "Paused"
        assert paused.monitoring_active is False
    finally:
        service.close()


def test_headless_cli_demo(capsys, tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    rc = cli_main(["--demo", "--headless"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Online (Demo)" in out
