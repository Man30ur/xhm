#!/usr/bin/env python3
"""
Cross-Platform XHM GUI Launcher (Windows & Linux fallback).
Starts the local XHM API server cleanly, opens a standalone app window
via Edge/Chrome/Brave (or default browser), and shuts down the daemon when closed.
"""

import os
import shutil
import socket
import subprocess
import sys
import time
from typing import Optional
import urllib.request
import webbrowser

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
_ROOT_DIR = os.path.abspath(os.path.join(_THIS_DIR, ".."))
_LOCAL_LIB = os.path.join(_ROOT_DIR, "lib")
_USER_LIB = os.path.expanduser("~/.local/lib")
_WIN_LIB = os.path.join(os.environ.get("LOCALAPPDATA") or "", "xhm", "lib")

for _d in (_LOCAL_LIB, _USER_LIB, _WIN_LIB):
    if _d and os.path.isdir(_d) and _d not in sys.path:
        sys.path.append(_d)

import xhm_core  # noqa: E402

PORT = 18501
URL = f"http://127.0.0.1:{PORT}"


def _port_open(port: int) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.25)
            return s.connect_ex(("127.0.0.1", port)) == 0
    except OSError:
        return False


def _resolve_web_dir() -> str:
    candidates = [
        os.path.join(_ROOT_DIR, "web"),
        os.path.join(xhm_core.XHM_DATA_DIR, "web"),
        os.path.expanduser("~/.local/share/xhm/web"),
    ]
    for cand in candidates:
        if os.path.isfile(os.path.join(cand, "server.py")):
            return cand
    raise FileNotFoundError("Could not locate XHM web/server.py")


def _find_browser() -> Optional[str]:
    if xhm_core.IS_WINDOWS:
        return xhm_core._get_win().find_windows_browser()
    for exe in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "brave-browser"):
        found = shutil.which(exe)
        if found:
            return found
    return None


def main() -> int:
    web_dir = _resolve_web_dir()
    server_py = os.path.join(web_dir, "server.py")
    profile_dir = os.path.join(xhm_core.XHM_DATA_DIR, "browser-profile")
    os.makedirs(profile_dir, exist_ok=True)
    os.makedirs(xhm_core.RUNTIME_DIR, exist_ok=True)
    server_log = os.path.join(xhm_core.RUNTIME_DIR, "server.log")

    started_server = False
    if not _port_open(PORT):
        env = os.environ.copy()
        env["XHM_GUI_MANAGED"] = "1"
        python_exe = sys.executable
        if xhm_core.IS_WINDOWS and os.path.basename(python_exe).lower() == "pythonw.exe":
            py_sibling = os.path.join(os.path.dirname(python_exe), "python.exe")
            if os.path.isfile(py_sibling):
                python_exe = py_sibling

        with open(server_log, "a", encoding="utf-8") as log_fp:
            subprocess.Popen(
                [python_exe, server_py],
                stdout=log_fp,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                env=env,
                **xhm_core._popen_bg_kwargs(raise_nofile=False),
            )
        started_server = True
        for _ in range(60):
            if _port_open(PORT):
                break
            time.sleep(0.1)

    browser = _find_browser()
    if browser:
        rc = 0
        try:
            proc = subprocess.Popen([
                browser,
                f"--app={URL}",
                f"--user-data-dir={profile_dir}",
                "--window-size=1040,740",
                "--no-first-run",
                "--no-default-browser-check",
                *sys.argv[1:],
            ])
            rc = proc.wait()
        finally:
            if started_server:
                try:
                    req = urllib.request.Request(
                        f"{URL}/api/shutdown",
                        data=b"{}",
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    urllib.request.urlopen(req, timeout=4).read()
                except Exception:
                    pass
        return rc

    webbrowser.open(URL)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
