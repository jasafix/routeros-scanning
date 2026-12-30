"""Shared action dispatcher for the MikroTrick GUI (desktop + web).

Keeps the GUI behaviour identical to the CLI in mikrotrick_bypass.py.
"""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import mikrotrick_bypass as mt  # noqa: E402


def _int(value, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _float(value, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _bool(value) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on", "checked"}
    return bool(value)


def run_action(action: str, params: dict, emit) -> int:
    """Run one MikroTrick action. All status lines are passed to ``emit``."""
    old_say = mt.say
    mt.say = lambda text="": emit(str(text))
    try:
        host = str(params.get("host", mt.DEFAULT_HOST)).strip()
        if not host:
            emit("[!] Host is required")
            return 1

        ssh_port = _int(params.get("ssh_port"), 22)
        webfig_port = _int(params.get("webfig_port"), 80)
        winbox_port = _int(params.get("winbox_port"), 8291)
        timeout = _float(params.get("timeout"), 12.0)
        allow_public = _bool(params.get("allow_public"))

        if not allow_public:
            mt.check_hostname(host)

        if action == "detect":
            return 0 if mt.detect(host, ssh_port) else 1

        if action == "webfig":
            return 0 if mt.webfig_probe(host, webfig_port) else 1

        if action in ("webfig-replay", "webfig-cleanup", "webfig-open"):
            token = str(params.get("token") or "").strip() or None
            wf_user = str(params.get("webfig_user") or params.get("username") or "admin").strip() or "admin"
            if "webfig_password" in params:
                wf_password = params.get("webfig_password")
            elif "capture_password" in params:
                wf_password = params.get("capture_password")
            else:
                wf_password = None
            plant = _bool(params.get("plant", False))
            cleanup = _bool(params.get("cleanup", False))
            open_w = _bool(params.get("open", False))
            cleanup_after = _bool(params.get("cleanup_after", False))
            if action == "webfig-cleanup":
                plant = False
                cleanup = True
                open_w = False
            elif action == "webfig-open":
                plant = True
                open_w = True
                cleanup = False
            args = SimpleNamespace(
                host=host,
                webfig_port=webfig_port,
                timeout=timeout,
                token=token,
                username=wf_user,
                password=wf_password,
                plant=plant,
                new_user=str(params.get("user") or "webfigbypass").strip() or "webfigbypass",
                new_password=str(params.get("password") or "webfigbypass"),
                winbox=_bool(params.get("winbox", True)),
                winbox_port=winbox_port,
                cleanup=cleanup,
                open=open_w,
                winbox_bin=(str(params.get("winbox_bin") or "").strip() or None),
                cleanup_after=cleanup_after,
            )
            return mt.cmd_webfig_replay(args)

        if action == "report":
            args = SimpleNamespace(
                host=host,
                ssh_port=ssh_port,
                webfig_port=webfig_port,
                timeout=timeout,
                allow_public=allow_public,
            )
            return mt.cmd_report(args)

        if action == "exec":
            command = str(params.get("command") or "/system identity print").strip()
            args = SimpleNamespace(
                host=host,
                ssh_port=ssh_port,
                timeout=timeout,
                command=command,
            )
            return mt.cmd_exec(args)

        user = str(params.get("user") or "bypass").strip()
        password = str(params.get("password") or "bypass")

        if action == "plant":
            args = SimpleNamespace(
                host=host,
                ssh_port=ssh_port,
                timeout=timeout,
                user=user,
                password=password,
                winbox=_bool(params.get("winbox", True)),
                winbox_port=winbox_port,
                cleanup=_bool(params.get("cleanup", False)),
            )
            return mt.cmd_plant(args)

        if action == "cleanup":
            args = SimpleNamespace(
                host=host,
                ssh_port=ssh_port,
                timeout=timeout,
                user=user,
            )
            return mt.cmd_cleanup(args)

        if action == "open":
            args = SimpleNamespace(
                host=host,
                ssh_port=ssh_port,
                timeout=timeout,
                user=user,
                password=password,
                winbox_port=winbox_port,
                winbox_bin=(str(params.get("winbox_bin") or "").strip() or None),
                cleanup_after=_bool(params.get("cleanup_after", False)),
            )
            return mt.cmd_open(args)

        emit(f"[!] Unknown action: {action}")
        return 2
    except SystemExit as exc:
        emit(f"[!] {exc}")
        return 1
    except Exception as exc:  # noqa: BLE001
        emit(f"[!] {type(exc).__name__}: {exc}")
        return 1
    finally:
        mt.say = old_say
