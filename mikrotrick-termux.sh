#!/usr/bin/env bash
# Termux launcher: starts local web GUI and opens the Android browser.
# Symlink/copy this file into ~/.shortcuts/ for Termux:Widget.
set -euo pipefail
SELF="${BASH_SOURCE[0]}"
if command -v readlink >/dev/null 2>&1; then
  SELF="$(readlink -f "$SELF" 2>/dev/null || printf '%s' "$SELF")"
fi
DIR="$(cd "$(dirname "$SELF")" && pwd)"
cd "$DIR"
exec python3 mikrotrick_gui.py --web "$@"
