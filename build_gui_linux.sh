#!/usr/bin/env bash
# Build Linux one-file GUI: tools/dist/mikrotrick-gui
set -euo pipefail
TOOLS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$TOOLS"

PYTHON="${PYTHON:-python3}"
VENV="$TOOLS/.build-venv"
if [ ! -x "$VENV/bin/python" ]; then
  "$PYTHON" -m venv "$VENV"
fi
"$VENV/bin/python" -m pip install --quiet --upgrade pip
"$VENV/bin/python" -m pip install --quiet -r requirements-mikrotrick.txt pyinstaller

"$VENV/bin/python" -m PyInstaller \
  --noconfirm --clean --onefile --windowed \
  --name mikrotrick-gui \
  --icon mikrotrick.png \
  --paths "$TOOLS" \
  --hidden-import mikrotrick_bypass \
  --hidden-import mikrotrick_runner \
  --hidden-import mikrotrick_qt \
  --hidden-import mikrotrick_web \
  mikrotrick_gui.py

chmod +x dist/mikrotrick-gui
echo "[+] Build OK: $TOOLS/dist/mikrotrick-gui"
