#!/usr/bin/env bash
set -euo pipefail

APP_DIR="${HOME}/.local/share/nsm-app"
BIN_LINK="${HOME}/.local/bin/nsm"
DESKTOP_DIR="${HOME}/.local/share/applications"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "${SCRIPT_DIR}")"

echo "[NSM] Installing Network Security Monitor (unprivileged user mode)..."
python3 -m venv "${APP_DIR}/venv"
"${APP_DIR}/venv/bin/pip" install --upgrade pip
"${APP_DIR}/venv/bin/pip" install -e "${PROJECT_DIR}"

mkdir -p "${HOME}/.local/bin" "${DESKTOP_DIR}"
ln -sf "${APP_DIR}/venv/bin/nsm" "${BIN_LINK}"

sed "s|@EXEC@|${BIN_LINK}|g" "${SCRIPT_DIR}/nsm.desktop" > "${DESKTOP_DIR}/nsm.desktop"

echo "[NSM] Installed! Run 'nsm' or 'nsm --demo' from terminal or your application menu."
