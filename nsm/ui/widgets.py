"""Reusable Ghost Tool UI widgets: KPI cards, misty throughput chart, and tactical emblem."""

from __future__ import annotations

from collections import deque

from PySide6.QtCore import QPointF, Qt, Signal
from PySide6.QtGui import (
    QColor,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
    QPolygonF,
    QRadialGradient,
)
from PySide6.QtWidgets import QFrame, QLabel, QVBoxLayout, QWidget


def format_bytes(num_bytes: float) -> str:
    units = ["B", "KB", "MB", "GB", "TB"]
    val = float(max(0.0, num_bytes))
    for unit in units:
        if val < 1024.0 or unit == units[-1]:
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{val:.1f} TB"


def format_speed(bps: float) -> str:
    return f"{format_bytes(bps)}/s"


class GhostEmblemWidget(QWidget):
    """Minimalist geometric tactical visor/mask emblem with hidden 5-click Easter egg."""

    easter_egg_triggered = Signal()

    def __init__(self) -> None:
        super().__init__()
        self.setFixedSize(40, 40)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setToolTip("Ghost Tool — Silent Watch")
        self._clicks = 0

    def mousePressEvent(self, event) -> None:  # type: ignore[override]
        self._clicks += 1
        if self._clicks >= 5:
            self._clicks = 0
            self.easter_egg_triggered.emit()
        super().mousePressEvent(event)

    def paintEvent(self, event) -> None:  # type: ignore[override]
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)

        # Subtle ghostly white smoke halo
        halo = QRadialGradient(20, 20, 20)
        halo.setColorAt(0.0, QColor(232, 238, 242, 48))
        halo.setColorAt(0.7, QColor(232, 238, 242, 12))
        halo.setColorAt(1.0, QColor(232, 238, 242, 0))
        p.setBrush(halo)
        p.setPen(Qt.PenStyle.NoPen)
        p.drawEllipse(0, 0, 40, 40)

        # Minimalist angular shield/mask silhouette (subtle tactical nod)
        mask = QPolygonF(
            [
                QPointF(20, 5),
                QPointF(32, 11),
                QPointF(30, 25),
                QPointF(20, 35),
                QPointF(10, 25),
                QPointF(8, 11),
            ]
        )
        p.setPen(QPen(QColor(232, 238, 242, 210), 1.6))
        p.setBrush(QColor(20, 24, 31, 220))
        p.drawPolygon(mask)

        # Visor slits
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(241, 245, 249, 235))
        left_eye = QPolygonF([QPointF(13, 16), QPointF(18, 18), QPointF(14, 20)])
        right_eye = QPolygonF([QPointF(27, 16), QPointF(22, 18), QPointF(26, 20)])
        p.drawPolygon(left_eye)
        p.drawPolygon(right_eye)

        # Subtle lower chevron lines
        p.setPen(QPen(QColor(203, 213, 225, 160), 1.2))
        p.drawLine(17, 25, 17, 29)
        p.drawLine(20, 24, 20, 30)
        p.drawLine(23, 25, 23, 29)


class KpiCard(QFrame):
    """Compact metric card for the Overview dashboard."""

    def __init__(self, title: str, initial_value: str = "-") -> None:
        super().__init__()
        self.setObjectName("Card")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 10, 14, 10)
        layout.setSpacing(4)

        self.title_label = QLabel(title)
        self.title_label.setObjectName("CardTitle")
        self.value_label = QLabel(initial_value)
        self.value_label.setObjectName("CardValue")

        layout.addWidget(self.title_label)
        layout.addWidget(self.value_label)

    def set_value(self, value: str, color: str | None = None) -> None:
        self.value_label.setText(value)
        if color:
            self.value_label.setStyleSheet(f"color: {color};")
        else:
            self.value_label.setStyleSheet("")


class TrafficChartWidget(QWidget):
    """Real-time throughput chart with ghostly white smoke gradient fills."""

    def __init__(self, max_points: int = 60) -> None:
        super().__init__()
        self.setMinimumHeight(200)
        self._dl: deque[float] = deque([0.0] * max_points, maxlen=max_points)
        self._ul: deque[float] = deque([0.0] * max_points, maxlen=max_points)

    def append_sample(self, download_bps: float, upload_bps: float) -> None:
        self._dl.append(max(0.0, download_bps))
        self._ul.append(max(0.0, upload_bps))
        self.update()

    def paintEvent(self, event) -> None:  # type: ignore[override]
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        rect = self.rect().adjusted(10, 10, -10, -24)
        painter.fillRect(self.rect(), QColor("#11151B"))

        # Subtle atmospheric mist glow in top-left / center-top
        mist = QRadialGradient(
            rect.left() + rect.width() * 0.35,
            rect.top() + rect.height() * 0.2,
            rect.width() * 0.65,
        )
        mist.setColorAt(0.0, QColor(232, 238, 242, 22))
        mist.setColorAt(0.6, QColor(148, 163, 184, 8))
        mist.setColorAt(1.0, QColor(17, 21, 27, 0))
        painter.fillRect(rect, mist)

        # Horizontal tactical grid lines
        grid_pen = QPen(QColor(226, 232, 240, 22), 1)
        painter.setPen(grid_pen)
        for step in range(5):
            y = rect.top() + int(rect.height() * step / 4)
            painter.drawLine(rect.left(), y, rect.right(), y)

        peak = max(max(self._dl, default=0.0), max(self._ul, default=0.0), 1024.0)

        # Ghostly white smoke Download series + cold steel-blue Upload series
        self._draw_series(
            painter,
            rect,
            list(self._dl),
            peak,
            QColor("#E8EEF2"),
            QColor(232, 238, 242, 58),
        )
        self._draw_series(
            painter,
            rect,
            list(self._ul),
            peak,
            QColor("#60A5FA"),
            QColor(96, 165, 250, 36),
        )

        # Legend & Peak label
        painter.setPen(QColor("#94A3B8"))
        painter.drawText(
            rect.left(),
            self.height() - 6,
            f"Peak: {format_speed(peak)}   |   White Smoke: Download   |   Ice Blue: Upload",
        )

    @staticmethod
    def _draw_series(
        painter: QPainter,
        rect,
        values: list[float],
        peak: float,
        stroke_color: QColor,
        fill_top_color: QColor,
    ) -> None:
        if len(values) < 2:
            return
        line_path = QPainterPath()
        fill_path = QPainterPath()
        n = len(values)
        for i, val in enumerate(values):
            x = rect.left() + (rect.width() * i / (n - 1))
            y = rect.bottom() - (rect.height() * (val / peak))
            if i == 0:
                line_path.moveTo(x, y)
                fill_path.moveTo(x, rect.bottom())
                fill_path.lineTo(x, y)
            else:
                line_path.lineTo(x, y)
                fill_path.lineTo(x, y)
        fill_path.lineTo(rect.right(), rect.bottom())
        fill_path.closeSubpath()

        grad = QLinearGradient(0, rect.top(), 0, rect.bottom())
        grad.setColorAt(0.0, fill_top_color)
        grad.setColorAt(1.0, QColor(fill_top_color.red(), fill_top_color.green(), fill_top_color.blue(), 0))
        painter.fillPath(fill_path, grad)

        painter.setPen(QPen(stroke_color, 2))
        painter.drawPath(line_path)
