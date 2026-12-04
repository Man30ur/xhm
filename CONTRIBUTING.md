# Contributing to XHM

Thank you for helping improve **XHM**!

## Project Structure
- `lib/xhm_core.py` — Protocol parsers, Xray/sing-box config builders, Proxy Chain, Auto-Failover, traffic tracker, and lifecycle controller
- `lib/xhm_win.py` — Windows OS integration (`winreg`, `WinINet`, `wintun.dll`, `taskkill`, PowerShell proxy env)
- `lib/xhm_tun_helper.py` & `lib/xhm_ssh_dialer.py` — Linux TUN & interface-bound SSH helpers
- `web/server.py` & `web/index.html` — Local HTTP API and 4-language Web GUI
- `bin/xhm`, `bin/xhm-gui`, `bin/xhm-gui.py` — CLI/TUI and desktop app launchers
- `tests/test_xhm.py` — Isolated unit & API test suite

## Running Tests Locally
All tests run in isolated temporary directories and do **not** alter your active VPN or system proxy:

```bash
python3 -m unittest discover -s tests -v
```

### Guidelines
1. Keep platform-specific OS calls isolated (`lib/xhm_win.py` for Windows; POSIX helpers guarded cleanly in `lib/xhm_core.py`).
2. When editing `web/index.html`, verify CSS variables and JavaScript syntax via `TestWebUiAssets`.
3. Never commit personal proxy configs, `.db` files, or credentials.
4. Keep changes covered by unit tests in `tests/test_xhm.py`.
