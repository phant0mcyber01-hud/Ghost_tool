"""Ghost Tool — Ghostly White Smoke Dark Theme QSS."""

DARK_STYLESHEET = """
QMainWindow, QWidget {
    background-color: #0A0C0F;
    color: #E8EEF2;
    font-family: "Inter", "Segoe UI", "Ubuntu", sans-serif;
    font-size: 13px;
}

QFrame#Sidebar {
    background: qlineargradient(
        x1:0, y1:0, x2:0.9, y2:1,
        stop:0 #14181F,
        stop:0.45 #0E1116,
        stop:1 #090B0E
    );
    border-right: 1px solid rgba(226, 232, 240, 0.12);
}

QLabel#AppTitle {
    font-size: 17px;
    font-weight: 800;
    letter-spacing: 1.4px;
    color: #F1F5F9;
    padding: 2px 0;
}

QLabel#AppSubtitle {
    font-size: 10px;
    letter-spacing: 0.9px;
    color: #8A96A3;
    text-transform: uppercase;
}

QLabel#GhostFooter {
    font-size: 10px;
    color: rgba(203, 213, 225, 0.42);
    letter-spacing: 0.8px;
}

QPushButton#NavButton {
    text-align: left;
    padding: 9px 14px;
    border-radius: 6px;
    border: 1px solid transparent;
    background-color: transparent;
    color: #94A3B8;
    font-weight: 500;
}

QPushButton#NavButton:hover {
    background-color: rgba(226, 232, 240, 0.06);
    border-color: rgba(226, 232, 240, 0.08);
    color: #F1F5F9;
}

QPushButton#NavButton[active="true"] {
    background: qlineargradient(
        x1:0, y1:0, x2:1, y2:0,
        stop:0 rgba(226, 232, 240, 0.16),
        stop:1 rgba(148, 163, 184, 0.05)
    );
    border-left: 3px solid #E2E8F0;
    border-top: 1px solid rgba(226, 232, 240, 0.12);
    border-right: 1px solid rgba(226, 232, 240, 0.06);
    border-bottom: 1px solid rgba(226, 232, 240, 0.06);
    color: #FFFFFF;
    font-weight: 600;
}

QFrame#Card {
    background: qlineargradient(
        x1:0, y1:0, x2:0, y2:1,
        stop:0 #151921,
        stop:1 #101319
    );
    border: 1px solid rgba(226, 232, 240, 0.11);
    border-radius: 8px;
}

QLabel#CardTitle {
    font-size: 10px;
    color: #94A3B8;
    text-transform: uppercase;
    letter-spacing: 0.9px;
}

QLabel#CardValue {
    font-size: 19px;
    font-weight: 700;
    color: #F1F5F9;
}

QLabel#PageHeader {
    font-size: 19px;
    font-weight: 700;
    letter-spacing: 0.4px;
    color: #F8FAFC;
}

QPushButton {
    background-color: #161B23;
    color: #E2E8F0;
    border: 1px solid rgba(226, 232, 240, 0.14);
    border-radius: 6px;
    padding: 6px 12px;
    font-weight: 500;
}

QPushButton:hover {
    background-color: rgba(226, 232, 240, 0.12);
    border-color: rgba(226, 232, 240, 0.35);
    color: #FFFFFF;
}

QPushButton#PrimaryButton {
    background: qlineargradient(
        x1:0, y1:0, x2:1, y2:0,
        stop:0 #1E293B,
        stop:1 #334155
    );
    border: 1px solid rgba(226, 232, 240, 0.32);
    color: #F8FAFC;
}

QPushButton#PrimaryButton:hover {
    background-color: #334155;
    border-color: #E2E8F0;
}

QPushButton#DangerButton {
    background-color: #450A0A;
    border: 1px solid #EF4444;
    color: #FEE2E2;
}

QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox {
    background-color: #12161D;
    color: #E8EEF2;
    border: 1px solid rgba(226, 232, 240, 0.14);
    border-radius: 6px;
    padding: 5px 8px;
}

QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QDoubleSpinBox:focus {
    border-color: rgba(226, 232, 240, 0.45);
}

QTableWidget {
    background-color: #11151B;
    alternate-background-color: #151A22;
    gridline-color: rgba(226, 232, 240, 0.08);
    border: 1px solid rgba(226, 232, 240, 0.11);
    border-radius: 6px;
    selection-background-color: rgba(226, 232, 240, 0.16);
    selection-color: #FFFFFF;
}

QHeaderView::section {
    background-color: #0E1117;
    color: #94A3B8;
    padding: 6px 8px;
    border: none;
    border-bottom: 1px solid rgba(226, 232, 240, 0.12);
    font-weight: 600;
    text-transform: uppercase;
    font-size: 11px;
}

QTextEdit {
    background-color: #11151B;
    color: #E8EEF2;
    border: 1px solid rgba(226, 232, 240, 0.11);
    border-radius: 6px;
}
"""
