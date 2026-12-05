#!/usr/bin/env bash
set -euo pipefail

APP_DIR="${HOME}/.local/share/ghost-tool-app"
BIN_GHOST="${HOME}/.local/bin/ghost-tool"
BIN_NSM="${HOME}/.local/bin/nsm"
DESKTOP_DIR="${HOME}/.local/share/applications"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "${SCRIPT_DIR}")"

echo "[Ghost Tool] Installing Ghost Tool (unprivileged user mode)..."
python3 -m venv "${APP_DIR}/venv"
"${APP_DIR}/venv/bin/pip" install --upgrade pip
"${APP_DIR}/venv/bin/pip" install -e "${PROJECT_DIR}"

mkdir -p "${HOME}/.local/bin" "${DESKTOP_DIR}"
ln -sf "${APP_DIR}/venv/bin/ghost-tool" "${BIN_GHOST}"
ln -sf "${APP_DIR}/venv/bin/nsm" "${BIN_NSM}"

sed "s|@EXEC@|${BIN_GHOST} --gui|g" "${SCRIPT_DIR}/nsm.desktop" > "${DESKTOP_DIR}/ghost-tool.desktop"

echo "[Ghost Tool] Installed!"
echo "  • Terminal Zenmap TUI:  ghost-tool"
echo "  • Auto-LAN Quick Scan:  ghost-tool --scan lan"
echo "  • Desktop GUI:          ghost-tool --gui"
