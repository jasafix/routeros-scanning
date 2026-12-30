#!/usr/bin/env python3
"""MikroTrick Bypass GUI launcher.

Desktop: PyQt6 native window (Linux / Windows).
Termux / no PyQt6: automatically starts the local web GUI.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Make sibling modules importable both from source and from PyInstaller onefile.
HERE = Path(__file__).resolve().parent
BASE = Path(getattr(sys, "_MEIPASS", HERE))
for path in (str(BASE), str(HERE)):
    if path not in sys.path:
        sys.path.insert(0, path)


VERSION = "1.0.0"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="MikroTrick Bypass GUI")
    parser.add_argument("--web", action="store_true", help="paksa web GUI lokal (untuk Termux)")
    parser.add_argument("--port", type=int, default=8765, help="port web GUI (default 8765)")
    parser.add_argument("--no-open", action="store_true", help="jangan buka browser otomatis di mode web")
    parser.add_argument("--license", default=None, help="path file license.key (build terkompilasi)")
    parser.add_argument("--version", action="store_true", help="tampilkan versi + notice")
    args = parser.parse_args(argv)

    from mikrotrick_guard import AI_NOTICE, require_license

    if args.version:
        print(f"MikroTrick {VERSION}")
        print(AI_NOTICE)
        return 0

    if not require_license(args.license):
        return 1

    if args.web:
        from mikrotrick_web import run_web

        return run_web(port=args.port, open_browser=not args.no_open)

    try:
        from mikrotrick_qt import run_desktop
    except ImportError as exc:
        print(f"[*] PyQt6 tidak tersedia ({exc}); menjalankan web GUI lokal ...")
        from mikrotrick_web import run_web

        return run_web(port=args.port, open_browser=not args.no_open)

    return run_desktop()


if __name__ == "__main__":
    raise SystemExit(main())
