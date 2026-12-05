#!/usr/bin/env bash
set -euo pipefail

rm -rf "${HOME}/.local/share/ghost-tool-app" "${HOME}/.local/share/nsm-app"
rm -f "${HOME}/.local/bin/ghost-tool" "${HOME}/.local/bin/nsm"
rm -f "${HOME}/.local/share/applications/ghost-tool.desktop" "${HOME}/.local/share/applications/nsm.desktop"

echo "[Ghost Tool] Uninstalled application binaries and desktop entry."
echo "[Ghost Tool] Local database at ${HOME}/.local/share/nsm/nsm.db was preserved (delete manually if desired)."
