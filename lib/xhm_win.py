#!/usr/bin/env python3
"""
Windows OS Integration Helpers for XHM.
Safe to import on any OS; Windows-only APIs (winreg, windll, netsh, taskkill)
are resolved dynamically at call time so Linux tests and mocked unit tests
can exercise all logic cleanly.
"""

import json
import os
import shutil
import socket
import subprocess
from typing import Callable, Optional, Tuple

WINDOWS_BYPASS_LIST = (
    "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;"
    "172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;"
    "172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>"
)

_INTERNET_SETTINGS_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
_INTERNET_OPTION_SETTINGS_CHANGED = 39
_INTERNET_OPTION_REFRESH = 37
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_STILL_ACTIVE = 259
_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


def _split_host_port(addr: str) -> Tuple[str, str]:
    val = str(addr or "").strip()
    if not val:
        return "", ""
    if "://" in val:
        val = val.split("://", 1)[1]
    val = val.split("/", 1)[0].strip()
    if ":" not in val:
        return val, ""
    host, port = val.rsplit(":", 1)
    port_digits = "".join(ch for ch in port if ch.isdigit())
    return host.strip(), port_digits


def parse_windows_proxy_server(proxy_server: str) -> dict:
    """Parse Windows ProxyServer string (single host:port or protocol=host:port;...)."""
    result = {
        "http_host": "",
        "http_port": "",
        "https_host": "",
        "https_port": "",
        "socks_host": "",
        "socks_port": "",
    }
    raw = str(proxy_server or "").strip()
    if not raw:
        return result

    if "=" not in raw:
        host, port = _split_host_port(raw)
        if host and port:
            result["http_host"] = host
            result["http_port"] = port
            result["https_host"] = host
            result["https_port"] = port
        return result

    for entry in raw.split(";"):
        entry = entry.strip()
        if "=" not in entry:
            continue
        proto, addr = entry.split("=", 1)
        proto = proto.strip().lower()
        host, port = _split_host_port(addr)
        if not host or not port:
            continue
        if proto == "http":
            result["http_host"] = host
            result["http_port"] = port
        elif proto == "https":
            result["https_host"] = host
            result["https_port"] = port
        elif proto in ("socks", "socks5"):
            result["socks_host"] = host
            result["socks_port"] = port
    return result


def _get_winreg(winreg_mod=None):
    if winreg_mod is not None:
        return winreg_mod
    try:
        import winreg  # type: ignore

        return winreg
    except ImportError:
        return None


def _get_ctypes(ctypes_mod=None):
    if ctypes_mod is not None:
        return ctypes_mod
    try:
        import ctypes

        return ctypes
    except ImportError:
        return None


def get_current_windows_proxy(winreg_mod=None) -> dict:
    """Read current Windows HKCU Internet Settings proxy configuration."""
    empty = {
        "mode": "none",
        "http_host": "",
        "http_port": "",
        "https_host": "",
        "https_port": "",
        "socks_host": "",
        "socks_port": "",
        "raw_server": "",
        "raw_override": "",
    }
    wr = _get_winreg(winreg_mod)
    if wr is None:
        return empty
    try:
        with wr.OpenKey(wr.HKEY_CURRENT_USER, _INTERNET_SETTINGS_KEY, 0, wr.KEY_READ) as key:
            try:
                enabled_val, _ = wr.QueryValueEx(key, "ProxyEnable")
                enabled = bool(int(enabled_val))
            except Exception:
                enabled = False
            try:
                raw_server, _ = wr.QueryValueEx(key, "ProxyServer")
                raw_server = str(raw_server or "").strip()
            except Exception:
                raw_server = ""
            try:
                raw_override, _ = wr.QueryValueEx(key, "ProxyOverride")
                raw_override = str(raw_override or "").strip()
            except Exception:
                raw_override = ""

        parsed = parse_windows_proxy_server(raw_server)
        return {
            "mode": "manual" if (enabled and raw_server) else "none",
            "http_host": parsed["http_host"],
            "http_port": parsed["http_port"],
            "https_host": parsed["https_host"],
            "https_port": parsed["https_port"],
            "socks_host": parsed["socks_host"],
            "socks_port": parsed["socks_port"],
            "raw_server": raw_server,
            "raw_override": raw_override,
        }
    except Exception:
        return empty


def notify_windows_proxy_change(ctypes_mod=None) -> None:
    """Notify WinINet/Edge/Chrome immediately that Internet Settings changed."""
    ct = _get_ctypes(ctypes_mod)
    if ct is None:
        return
    try:
        windll = getattr(ct, "windll", None)
        if windll is None or not hasattr(windll, "wininet"):
            return
        wininet = windll.wininet
        wininet.InternetSetOptionW(0, _INTERNET_OPTION_SETTINGS_CHANGED, 0, 0)
        wininet.InternetSetOptionW(0, _INTERNET_OPTION_REFRESH, 0, 0)
    except Exception:
        pass


def _parse_pos_int(val) -> int:
    try:
        p = int(str(val or "").strip())
        return p if p > 0 else 0
    except (TypeError, ValueError):
        return 0


def set_windows_proxy(
    enable: bool,
    socks_port: int,
    http_port: int,
    saved_proxy_file: str,
    verify_http_fn: Optional[Callable[[int, float], bool]] = None,
    is_port_in_use_fn: Optional[Callable[[int], bool]] = None,
    bypass_list: Optional[str] = None,
    winreg_mod=None,
    ctypes_mod=None,
) -> bool:
    """Enable, disable, and restore Windows system proxy via HKCU Internet Settings."""
    wr = _get_winreg(winreg_mod)
    if wr is None:
        return False

    h_port = int(http_port if http_port is not None else socks_port)
    s_port = int(socks_port)
    own_ports = {s_port, h_port}

    try:
        if enable:
            current = get_current_windows_proxy(winreg_mod=wr)
            if current.get("mode") == "manual":
                curr_h = _parse_pos_int(current.get("http_port"))
                curr_s = _parse_pos_int(current.get("socks_port"))
                probe_port = curr_h or curr_s
                if probe_port and probe_port not in own_ports:
                    is_healthy = False
                    if curr_h > 0 and verify_http_fn is not None:
                        is_healthy = bool(verify_http_fn(curr_h, 2.0))
                    elif curr_s > 0 and is_port_in_use_fn is not None:
                        is_healthy = bool(is_port_in_use_fn(curr_s))
                    if is_healthy:
                        try:
                            os.makedirs(os.path.dirname(saved_proxy_file) or ".", exist_ok=True)
                            with open(saved_proxy_file, "w", encoding="utf-8") as f:
                                json.dump(current, f, indent=2)
                        except Exception:
                            pass
                    elif os.path.exists(saved_proxy_file):
                        try:
                            os.remove(saved_proxy_file)
                        except OSError:
                            pass

            override_val = str(bypass_list).strip() if bypass_list else WINDOWS_BYPASS_LIST
            with wr.CreateKey(wr.HKEY_CURRENT_USER, _INTERNET_SETTINGS_KEY) as key:
                wr.SetValueEx(key, "ProxyEnable", 0, wr.REG_DWORD, 1)
                wr.SetValueEx(key, "ProxyServer", 0, wr.REG_SZ, f"127.0.0.1:{h_port}")
                wr.SetValueEx(key, "ProxyOverride", 0, wr.REG_SZ, override_val)
            notify_windows_proxy_change(ctypes_mod=ctypes_mod)
            return True

        restored = False
        if os.path.exists(saved_proxy_file):
            try:
                with open(saved_proxy_file, "r", encoding="utf-8") as f:
                    saved = json.load(f)
                if isinstance(saved, dict) and saved.get("mode") == "manual":
                    saved_raw = str(saved.get("raw_server") or "").strip()
                    saved_h = _parse_pos_int(saved.get("http_port"))
                    saved_s = _parse_pos_int(saved.get("socks_port"))
                    is_live = False
                    if saved_h > 0 and saved_h not in own_ports and verify_http_fn is not None:
                        is_live = bool(verify_http_fn(saved_h, 2.5))
                    elif saved_s > 0 and saved_s not in own_ports and is_port_in_use_fn is not None:
                        is_live = bool(is_port_in_use_fn(saved_s))
                    if saved_raw and is_live:
                        with wr.CreateKey(wr.HKEY_CURRENT_USER, _INTERNET_SETTINGS_KEY) as key:
                            wr.SetValueEx(key, "ProxyEnable", 0, wr.REG_DWORD, 1)
                            wr.SetValueEx(key, "ProxyServer", 0, wr.REG_SZ, saved_raw)
                            if saved.get("raw_override"):
                                wr.SetValueEx(key, "ProxyOverride", 0, wr.REG_SZ, str(saved["raw_override"]))
                        restored = True
            except Exception:
                pass
            try:
                os.remove(saved_proxy_file)
            except OSError:
                pass

        if not restored:
            with wr.CreateKey(wr.HKEY_CURRENT_USER, _INTERNET_SETTINGS_KEY) as key:
                wr.SetValueEx(key, "ProxyEnable", 0, wr.REG_DWORD, 0)
        notify_windows_proxy_change(ctypes_mod=ctypes_mod)
        return True
    except Exception:
        return False


def write_windows_proxy_env_script(
    env_script_file: str,
    enable: bool,
    socks_port: int,
    http_port: int,
    no_proxy: str,
) -> None:
    """Write PowerShell script (proxy_env.ps1) to set or clear terminal proxy variables."""
    h_port = int(http_port)
    s_port = int(socks_port)
    if enable:
        content = f"""# Managed by XHM — dot-source in PowerShell: . "{env_script_file}"
$env:HTTP_PROXY = "http://127.0.0.1:{h_port}"
$env:HTTPS_PROXY = "http://127.0.0.1:{h_port}"
$env:http_proxy = $env:HTTP_PROXY
$env:https_proxy = $env:HTTPS_PROXY
$env:ALL_PROXY = "socks5://127.0.0.1:{s_port}"
$env:all_proxy = $env:ALL_PROXY
$env:NO_PROXY = "{no_proxy}"
$env:no_proxy = $env:NO_PROXY
"""
    else:
        content = f"""# Managed by XHM — clears XHM PowerShell proxy environment variables.
foreach ($name in @('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy')) {{
    Remove-Item "Env:$name" -ErrorAction SilentlyContinue
}}
$env:NO_PROXY = "{no_proxy}"
$env:no_proxy = $env:NO_PROXY
"""
    os.makedirs(os.path.dirname(env_script_file) or ".", exist_ok=True)
    with open(env_script_file, "w", encoding="utf-8") as f:
        f.write(content)


def is_windows_admin(ctypes_mod=None) -> bool:
    """Return True when the current process runs with Administrator privileges."""
    ct = _get_ctypes(ctypes_mod)
    if ct is None:
        return False
    try:
        windll = getattr(ct, "windll", None)
        if windll is None or not hasattr(windll, "shell32"):
            return False
        return bool(windll.shell32.IsUserAnAdmin() != 0)
    except Exception:
        return False


def is_windows_pid_alive(pid: int, ctypes_mod=None) -> bool:
    """Return True if a Windows process ID exists and has not exited."""
    if not pid or pid <= 1:
        return False
    ct = _get_ctypes(ctypes_mod)
    if ct is None:
        return False
    try:
        kernel32 = ct.windll.kernel32
        handle = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return False
        try:
            exit_code = ct.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ct.byref(exit_code)):
                return False
            return exit_code.value == _STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    except Exception:
        return False


def kill_windows_pid_tree(pid: Optional[int]) -> None:
    """Terminate a process and all its child processes on Windows."""
    if not pid or pid <= 1:
        return
    try:
        subprocess.run(
            ["taskkill", "/PID", str(int(pid)), "/T", "/F"],
            capture_output=True,
            timeout=5,
            creationflags=_CREATE_NO_WINDOW,
        )
    except Exception:
        pass


def get_windows_lan_ip() -> Optional[str]:
    """Return the primary non-loopback LAN IPv4 address on Windows."""
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.5)
        s.connect(("8.8.8.8", 80))
        ip_val = s.getsockname()[0]
        if ip_val and not ip_val.startswith(("127.", "172.19.")):
            return ip_val
    except Exception:
        pass
    finally:
        if s is not None:
            try:
                s.close()
            except OSError:
                pass
    return None


def is_windows_iface_up(iface: str) -> bool:
    """Return True if a Windows network interface (e.g. xhm-tun) is connected/up."""
    if not iface:
        return False
    try:
        res = subprocess.run(
            ["netsh", "interface", "show", "interface", f"name={iface}"],
            capture_output=True,
            text=True,
            timeout=2,
            creationflags=_CREATE_NO_WINDOW,
        )
        out = (res.stdout or "").lower()
        return res.returncode == 0 and ("connected" in out or "enabled" in out)
    except Exception:
        return False


def has_wintun_dll(singbox_bin: str = "") -> bool:
    """Return True when wintun.dll is available beside sing-box.exe, in System32, or on PATH."""
    candidates = []
    if singbox_bin:
        candidates.append(os.path.join(os.path.dirname(os.path.abspath(singbox_bin)), "wintun.dll"))
    sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    candidates.append(os.path.join(sys_root, "System32", "wintun.dll"))
    for c in candidates:
        if os.path.isfile(c):
            return True
    return bool(shutil.which("wintun.dll"))


def find_windows_browser() -> Optional[str]:
    """Locate Edge, Chrome, or Brave executable for standalone app-window launch."""
    pf = os.environ.get("ProgramFiles", r"C:\Program Files")
    pfx86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    local_app = os.environ.get("LOCALAPPDATA", "")

    candidates = [
        os.path.join(pfx86, "Microsoft", "Edge", "Application", "msedge.exe"),
        os.path.join(pf, "Microsoft", "Edge", "Application", "msedge.exe"),
        os.path.join(pf, "Google", "Chrome", "Application", "chrome.exe"),
        os.path.join(pfx86, "Google", "Chrome", "Application", "chrome.exe"),
        os.path.join(local_app, "Google", "Chrome", "Application", "chrome.exe"),
        os.path.join(pf, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
        os.path.join(local_app, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
    ]
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    for exe in ("msedge.exe", "chrome.exe", "brave.exe", "msedge", "chrome", "brave"):
        found = shutil.which(exe)
        if found:
            return found
    return None
