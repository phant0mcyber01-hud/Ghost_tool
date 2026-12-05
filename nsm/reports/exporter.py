"""Local report builder and exporter (JSON, CSV, PDF)."""

from __future__ import annotations

import csv
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from typing import Any, Literal

from nsm.core.models import ProcessNetInfo, utc_now_iso
from nsm.storage.database import LocalDatabase

ReportType = Literal[
    "daily",
    "weekly",
    "security_events",
    "application_activity",
]
ExportFormat = Literal["json", "csv", "pdf"]


class ReportExporter:
    """Generates local defensive security and network activity reports."""

    def __init__(self, db: LocalDatabase) -> None:
        self.db = db

    def build_report(
        self,
        report_type: ReportType,
        processes: list[ProcessNetInfo] | None = None,
    ) -> dict[str, Any]:
        now = datetime.now(timezone.utc)
        generated_at = now.isoformat()

        if report_type in ("daily", "weekly"):
            days = 1 if report_type == "daily" else 7
            cutoff = (now - timedelta(days=days)).isoformat()
            stats = [
                s
                for s in self.db.get_recent_network_stats(limit=5000)
                if s["timestamp"] >= cutoff
            ]
            events = [
                e.to_dict()
                for e in self.db.get_security_events(limit=1000)
                if e.timestamp >= cutoff
            ]
            max_dl = max((s["download_bps"] for s in stats), default=0.0)
            max_ul = max((s["upload_bps"] for s in stats), default=0.0)
            avg_dl = (
                sum(s["download_bps"] for s in stats) / len(stats) if stats else 0.0
            )
            avg_ul = (
                sum(s["upload_bps"] for s in stats) / len(stats) if stats else 0.0
            )
            return {
                "report_type": f"{report_type}_network_report",
                "generated_at": generated_at,
                "window_days": days,
                "summary": {
                    "samples_collected": len(stats),
                    "avg_download_bps": round(avg_dl, 2),
                    "avg_upload_bps": round(avg_ul, 2),
                    "peak_download_bps": round(max_dl, 2),
                    "peak_upload_bps": round(max_ul, 2),
                    "security_events_count": len(events),
                    "devices_observed": len(self.db.get_devices()),
                },
                "rows": stats[-100:],
                "events": events[:50],
            }

        if report_type == "security_events":
            events = [e.to_dict() for e in self.db.get_security_events(limit=1000)]
            by_sev: dict[str, int] = {}
            for ev in events:
                sev = ev["severity"]
                by_sev[sev] = by_sev.get(sev, 0) + 1
            return {
                "report_type": "security_events_report",
                "generated_at": generated_at,
                "summary": {
                    "total_events": len(events),
                    "open_alerts": self.db.count_open_alerts(),
                    "by_severity": by_sev,
                },
                "rows": events,
            }

        # application_activity
        proc_list = processes or []
        proc_rows = [
            {
                "pid": p.pid,
                "name": p.name,
                "username": p.username,
                "exe_path": p.exe_path,
                "connection_count": p.connection_count,
                "remote_endpoints": ", ".join(p.remote_endpoints),
            }
            for p in proc_list
        ]
        return {
            "report_type": "application_network_activity_report",
            "generated_at": generated_at,
            "summary": {
                "active_network_processes": len(proc_rows),
                "total_connections": sum(p["connection_count"] for p in proc_rows),
            },
            "rows": proc_rows,
        }

    def export(
        self,
        report_type: ReportType,
        fmt: ExportFormat,
        output_path: str | Path,
        processes: list[ProcessNetInfo] | None = None,
    ) -> Path:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        data = self.build_report(report_type, processes=processes)

        if fmt == "json":
            out.write_text(
                json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8"
            )
            return out

        if fmt == "csv":
            rows = data.get("rows", [])
            with out.open("w", newline="", encoding="utf-8") as f:
                if rows:
                    fieldnames = list(rows[0].keys())
                    writer = csv.DictWriter(f, fieldnames=fieldnames)
                    writer.writeheader()
                    writer.writerows(rows)
                else:
                    writer = csv.writer(f)
                    writer.writerow(["report_type", "generated_at", "note"])
                    writer.writerow([data["report_type"], data["generated_at"], "No rows"])
            return out

        if fmt == "pdf":
            self._write_pdf(data, out)
            return out

        raise ValueError(f"Unsupported export format: {fmt}")

    @staticmethod
    def _write_pdf(data: dict[str, Any], out: Path) -> None:
        lines = [
            f"Network Security Monitor - {data['report_type']}",
            f"Generated at: {data['generated_at']}",
            "-" * 64,
            "Summary:",
        ]
        for k, v in data.get("summary", {}).items():
            lines.append(f"  {k}: {v}")
        lines.append("-" * 64)
        rows = data.get("rows", [])
        lines.append(f"Records ({len(rows)} total, showing up to 25):")
        for row in rows[:25]:
            compact = ", ".join(f"{k}={v}" for k, v in list(row.items())[:5])
            lines.append(f"  * {compact[:95]}")

        try:
            from fpdf import FPDF  # type: ignore[import-not-found]

            pdf = FPDF()
            pdf.set_auto_page_break(auto=True, margin=15)
            pdf.add_page()
            pdf.set_font("Helvetica", size=11)
            for line in lines:
                safe = line.encode("latin-1", "replace").decode("latin-1")
                pdf.cell(0, 7, text=safe, new_x="LMARGIN", new_y="NEXT")
            pdf.output(str(out))
            return
        except ImportError:
            pass

        # Pure-Python minimal valid PDF 1.4 fallback
        out.write_bytes(_build_minimal_pdf(lines))


def _escape_pdf_text(text: str) -> str:
    ascii_text = text.encode("ascii", "replace").decode("ascii")
    return ascii_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_minimal_pdf(lines: list[str]) -> bytes:
    content_ops = ["BT", "/F1 10 Tf", "50 760 Td", "14 TL"]
    for idx, line in enumerate(lines[:48]):
        escaped = _escape_pdf_text(line)
        if idx == 0:
            content_ops.append(f"({escaped}) Tj")
        else:
            content_ops.append(f"T* ({escaped}) Tj")
    content_ops.append("ET")
    stream_bytes = "\n".join(content_ops).encode("ascii")

    objects: list[bytes] = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n",
        f"4 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
        + stream_bytes
        + b"\nendstream\nendobj\n",
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    ]

    pdf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(pdf))
        pdf.extend(obj)

    xref_pos = len(pdf)
    pdf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    pdf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        pdf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    pdf.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(pdf)
