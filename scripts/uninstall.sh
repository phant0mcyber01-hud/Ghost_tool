#!/usr/bin/env bash
set -euo pipefail

rm -rf "${HOME}/.local/share/nsm-app"
rm -f "${HOME}/.local/bin/nsm"
rm -f "${HOME}/.local/share/applications/nsm.desktop"

echo "[NSM] Uninstalled application binaries and desktop entry."
echo "[NSM] Local database at ${HOME}/.local/share/nsm/nsm.db was preserved (delete manually if desired)."
