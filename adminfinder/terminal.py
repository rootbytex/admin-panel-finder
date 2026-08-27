"""Cross-platform console setup (Windows / Linux / macOS / Termux)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

_READY = False
_ANSI_OK = False


def ansi_ok() -> bool:
    return _ANSI_OK


def unicode_ok() -> bool:
    enc = (getattr(sys.stdout, "encoding", None) or "").lower()
    if enc.replace("-", "") in {"utf8", "cp65001"}:
        return True
    if sys.platform != "win32":
        return True
    return bool(os.environ.get("WT_SESSION") or os.environ.get("TERM_PROGRAM") == "vscode")


def python_cmd() -> str:
    """Command name that works on this OS (python vs python3 vs full path)."""
    name = Path(sys.executable).name.lower().replace(".exe", "")
    if name.startswith("python"):
        return name
    return "python" if sys.platform == "win32" else "python3"


def configure_terminal() -> bool:
    """Enable UTF-8 + ANSI where possible. Safe to call more than once."""
    global _READY, _ANSI_OK
    if _READY:
        return _ANSI_OK
    _READY = True

    os.environ.setdefault("PYTHONUTF8", "1")
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")

    for stream in (sys.stdout, sys.stderr, sys.stdin):
        reconfigure = getattr(stream, "reconfigure", None)
        if not callable(reconfigure):
            continue
        try:
            kwargs = {"encoding": "utf-8", "errors": "replace"}
            if stream is not sys.stdin:
                kwargs["line_buffering"] = True
            reconfigure(**kwargs)
        except Exception:
            pass

    try:
        from colorama import just_fix_windows_console

        just_fix_windows_console()
    except Exception:
        try:
            from colorama import init as colorama_init

            colorama_init(convert=sys.platform == "win32", strip=False, autoreset=False)
        except Exception:
            pass

    vt = _enable_windows_vt()
    tty = bool(
        getattr(sys.stdout, "isatty", lambda: False)()
        or getattr(sys.stderr, "isatty", lambda: False)()
    )
    if not tty:
        _ANSI_OK = False
    elif sys.platform != "win32":
        _ANSI_OK = True
    else:
        _ANSI_OK = bool(vt or os.environ.get("WT_SESSION") or os.environ.get("TERM_PROGRAM"))
    return _ANSI_OK


def _enable_windows_vt() -> bool:
    if sys.platform != "win32":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        ok = False
        for handle_id in (-11, -12):  # stdout, stderr
            handle = kernel32.GetStdHandle(handle_id)
            mode = ctypes.c_uint()
            if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                continue
            ENABLE_VT = 0x0004
            ENABLE_WRAP = 0x0002
            if kernel32.SetConsoleMode(handle, mode.value | ENABLE_VT | ENABLE_WRAP):
                ok = True
        try:
            kernel32.SetConsoleOutputCP(65001)
            kernel32.SetConsoleCP(65001)
        except Exception:
            pass
        return ok
    except Exception:
        return False


def clear_screen() -> None:
    """Wipe previous terminal output. No-op when stdout is not a TTY."""
    if not getattr(sys.stdout, "isatty", lambda: False)():
        return
    configure_terminal()
    try:
        if sys.platform == "win32" and not ansi_ok():
            os.system("cls")
            return
        sys.stdout.write("\033[2J\033[H")
        sys.stdout.flush()
        return
    except Exception:
        pass
    try:
        os.system("cls" if os.name == "nt" else "clear")
    except Exception:
        pass
