"""Unit tests for ReportExporter (JSON, CSV, PDF)."""

import json

from nsm.core.models import DetectionCategory, ProcessNetInfo, SecurityEvent, Severity
from nsm.reports.exporter import ReportExporter
from nsm.storage.database import LocalDatabase


def test_export_all_formats(tmp_path) -> None:
    db = LocalDatabase(tmp_path / "reports.db")
    try:
        db.insert_security_event(
            SecurityEvent(
                event_type="IOC_MATCH",
                category=DetectionCategory.KNOWN_MALICIOUS_INDICATORS,
                severity=Severity.CRITICAL,
                description="Test IOC",
                detection_reason="Matched test indicator",
                confidence_score=0.95,
                recommended_investigation="Inspect process",
            )
        )
        exporter = ReportExporter(db)
        procs = [ProcessNetInfo(pid=101, name="firefox", username="user", exe_path="/usr/bin/firefox", connection_count=2)]

        json_path = exporter.export("security_events", "json", tmp_path / "sec.json")
        parsed = json.loads(json_path.read_text(encoding="utf-8"))
        assert parsed["summary"]["total_events"] == 1

        csv_path = exporter.export("application_activity", "csv", tmp_path / "apps.csv", processes=procs)
        csv_text = csv_path.read_text(encoding="utf-8")
        assert "firefox" in csv_text

        pdf_path = exporter.export("daily", "pdf", tmp_path / "daily.pdf")
        assert pdf_path.read_bytes().startswith(b"%PDF-")
    finally:
        db.close()
