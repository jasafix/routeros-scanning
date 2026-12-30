#!/usr/bin/env bash
# MikroTrick Linux GUI launcher.
#
# PyInstaller one-file builds unpack Qt into $TMPDIR at startup.  If /tmp is
# full (common with tmpfs), extraction fails before Python even starts and a
# desktop launch (Terminal=false) looks like "nothing happens".  This wrapper
# picks a writable TMPDIR with free space, keeps a log, and reports failures.
set -u

SELF="${BASH_SOURCE[0]}"
if command -v readlink >/dev/null 2>&1; then
  SELF="$(readlink -f "$SELF" 2>/dev/null || printf '%s' "$SELF")"
fi
DIR="$(cd "$(dirname "$SELF")" && pwd)"

CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/mikrotrick"
mkdir -p "$CACHE" 2>/dev/null || true
LOG="$CACHE/gui.log"

# Pick a temp dir with enough free space (PyInstaller needs a few hundred MB).
pick_tmpdir() {
  local cand free_kb
  for cand in "${TMPDIR:-}" /tmp "${XDG_RUNTIME_DIR:-}" "$CACHE/tmp"; do
    [ -n "$cand" ] || continue
    mkdir -p "$cand" 2>/dev/null || continue
    [ -w "$cand" ] || continue
    free_kb="$(df -Pk "$cand" 2>/dev/null | awk 'NR==2 {print $4}')"
    if [ -n "$free_kb" ] && [ "$free_kb" -ge 307200 ]; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  mkdir -p "$CACHE/tmp" 2>/dev/null || true
  printf '%s\n' "$CACHE/tmp"
}

TMP_OK="$(pick_tmpdir)"
export TMPDIR="$TMP_OK"
export TMP="$TMP_OK"
export TEMP="$TMP_OK"
[ -f "$DIR/dist/license.key" ] && export MIKROTRICK_LICENSE="$DIR/dist/license.key"

show_error() {
  local msg
  msg="MikroTrick Bypass gagal dijalankan.

$(tail -n 20 "$LOG" 2>/dev/null)

Log lengkap: $LOG"
  if command -v xmessage >/dev/null 2>&1 && [ -n "${DISPLAY:-}" ]; then
    xmessage -center "$msg" >/dev/null 2>&1 &
  elif command -v notify-send >/dev/null 2>&1; then
    notify-send "MikroTrick Bypass" "$msg"
  fi
}

BIN="$DIR/dist/mikrotrick-gui"
if [ -x "$BIN" ]; then
  "$BIN" "$@" >"$LOG" 2>&1
  rc=$?
else
  # Fallback: source checkout.
  python3 "$DIR/mikrotrick_gui.py" "$@" >"$LOG" 2>&1
  rc=$?
fi

if [ "$rc" -ne 0 ]; then
  # --version / --help return 0; anything else with failure is worth showing.
  show_error
fi
exit "$rc"
