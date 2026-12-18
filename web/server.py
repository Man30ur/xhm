#!/usr/bin/env python3
"""
XHM Local Web Server & REST API.
Ties XHM Core (parsers, proxy manager, ping engine) to the modern HTML5 frontend.
"""

import os
import sys
import json
import shlex
import time
import threading
import urllib.parse
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from concurrent.futures import ThreadPoolExecutor

_LOCAL_REPO_LIB = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
_USER_LIB = os.path.expanduser("~/.local/lib")
_WIN_LIB = os.path.join(os.environ.get("LOCALAPPDATA") or "", "xhm", "lib")
for _lib_dir in (_LOCAL_REPO_LIB, _USER_LIB, _WIN_LIB):
    if _lib_dir and os.path.isdir(_lib_dir) and _lib_dir not in sys.path:
        sys.path.append(_lib_dir)
import xhm_core

WEB_DIR = os.path.realpath(os.path.dirname(os.path.abspath(__file__)))
PORT = 18501

# Shared proxy manager & concurrency lock
manager = xhm_core.ProxyManager()
manager_lock = threading.Lock()
update_lock = threading.Lock()


def _is_local_origin(url_val: str) -> bool:
    if not url_val:
        return False
    try:
        u = urllib.parse.urlparse(url_val)
        return u.scheme in ("http", "https") and u.hostname in ("127.0.0.1", "localhost", "::1")
    except Exception:
        return False


def _ping_sni_for_node(node: dict) -> str:
    ptype = str(node.get("type") or "").lower()
    raw = node.get("raw") if isinstance(node.get("raw"), dict) else node
    if ptype == "ssh":
        cfg_type = str(raw.get("ssh_config_type") or node.get("ssh_config_type") or "")
        sni = str(raw.get("sni") or node.get("sni") or "")
        if cfg_type in ("SSH-TLS", "SSH-SSL") or (sni and sni != str(node.get("server") or "")):
            return sni or str(node.get("server") or "")
        return ""
    tls = raw.get("tls") if isinstance(raw.get("tls"), dict) else {}
    if tls.get("enabled"):
        return str(tls.get("server_name") or node.get("server") or "")
    return ""


class XhmHttpServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address, RequestHandlerClass, gui_managed=None, shutdown_grace_sec: float = 3.0):
        self.gui_managed = (os.environ.get("XHM_GUI_MANAGED") == "1") if gui_managed is None else bool(gui_managed)
        self.shutdown_grace_sec = float(shutdown_grace_sec)
        self.clients_lock = threading.Lock()
        self.active_clients = {}
        self.shutdown_timer = None
        self.shutting_down = False
        super().__init__(server_address, RequestHandlerClass)

    def register_client(self, cid: str):
        if not cid:
            return
        with self.clients_lock:
            self.active_clients[str(cid)] = time.time()
            if self.shutdown_timer is not None:
                self.shutdown_timer.cancel()
                self.shutdown_timer = None

    def unregister_client(self, cid: str):
        with self.clients_lock:
            if cid:
                self.active_clients.pop(str(cid), None)
            if self.gui_managed and not self.active_clients and not self.shutting_down:
                if self.shutdown_timer is not None:
                    self.shutdown_timer.cancel()
                t = threading.Timer(self.shutdown_grace_sec, self.trigger_shutdown)
                t.daemon = True
                self.shutdown_timer = t
                t.start()

    def trigger_shutdown(self):
        with self.clients_lock:
            if self.shutting_down:
                return
            self.shutting_down = True
            if self.shutdown_timer is not None:
                self.shutdown_timer.cancel()
                self.shutdown_timer = None
        manager._manual_stop = True
        manager._reconnecting = False
        with manager_lock:
            manager.stop()
        try:
            self.shutdown()
        except Exception:
            pass


class XhmApiHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Silent logs for clean output
        return

    def _send_cors_headers(self):
        origin = self.headers.get("Origin", "")
        if origin and _is_local_origin(origin):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")

    def _check_browser_csrf(self) -> bool:
        origin = self.headers.get("Origin", "")
        if origin:
            return _is_local_origin(origin)
        referer = self.headers.get("Referer", "")
        if referer:
            return _is_local_origin(referer)
        # Allow local CLI/curl clients without Origin/Referer headers
        return True

    def send_json(self, data, status: int = 200, send_body: bool = True):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._send_cors_headers()
        self.end_headers()
        if send_body:
            self.wfile.write(body)

    MIME_TYPES = {
        ".html": "text/html; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".js": "application/javascript; charset=utf-8",
        ".json": "application/json; charset=utf-8",
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".svg": "image/svg+xml",
        ".ico": "image/x-icon",
        ".webp": "image/webp",
    }

    def do_OPTIONS(self):
        origin = self.headers.get("Origin", "")
        if origin and not _is_local_origin(origin):
            self.send_json({"error": "Forbidden cross-origin request"}, status=403)
            return
        self.send_response(200)
        self._send_cors_headers()
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS, HEAD")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_HEAD(self):
        self._handle_get_or_head(send_body=False)

    def do_GET(self):
        self._handle_get_or_head(send_body=True)

    def _handle_get_or_head(self, send_body=True):
        parsed = urllib.parse.urlparse(self.path)
        parsed_path = parsed.path

        if parsed_path == "/api/status":
            query = urllib.parse.parse_qs(parsed.query)
            cid = (query.get("cid", [""])[0] or "").strip()
            if cid and hasattr(self.server, "register_client"):
                self.server.register_client(cid)

            uptime = "00:00:00"
            if manager.connected and manager.start_time:
                uptime = xhm_core.format_duration(int(time.time() - manager.start_time))

            traffic = manager.query_traffic_stats()
            raw_active = manager.active_node
            safe_active = None
            if isinstance(raw_active, dict):
                safe_active = {
                    k: raw_active.get(k)
                    for k in ("id", "profile", "profile_id", "tag", "type", "server", "port", "is_custom")
                    if k in raw_active
                }
                if not safe_active.get("id") and raw_active.get("raw"):
                    safe_active["id"] = xhm_core.get_node_identity(raw_active)
            data = {
                "connected": manager.connected,
                "reconnecting": bool(getattr(manager, "_reconnecting", False)),
                "active_node": safe_active,
                "core": manager.core_name or "Xray Core",
                "proxy_port": manager.proxy_port,
                "http_port": int(manager.proxy_port) + 1,
                "system_proxy": xhm_core.get_gnome_proxy_state(manager.proxy_port),
                "external_system_proxy": xhm_core.get_external_gnome_proxy_desc(manager.proxy_port),
                "tun_mode": xhm_core.is_tun_active(),
                "tun_armed": bool(getattr(manager, "tun_armed", False)),
                "tun_supported": xhm_core.is_tun_supported(),
                "uptime": uptime,
                "status_msg": manager.status_msg,
                "traffic": traffic,
                "allow_lan": manager.allow_lan,
                # Real Wi-Fi/LAN address phones must use (0.0.0.0 is bind-only).
                "lan_ip": xhm_core.get_physical_interface_ip(),
                "path_healthy": bool(getattr(manager, "_path_healthy", True)),
                "platform": "windows" if xhm_core.IS_WINDOWS else "linux",
                "dns_hosts": xhm_core.load_dns_hosts_config(),
                "direct_bypass": xhm_core.load_direct_bypass_config(),
                "proxy_chain": xhm_core.load_proxy_chain_config(),
                "proxy_chain_runtime": manager.get_proxy_chain_runtime(),
            }
            self.send_json(data, send_body=send_body)
            return

        elif parsed_path == "/api/nodes":
            nodes = xhm_core.load_all_nodes()
            self.send_json(nodes, send_body=send_body)
            return

        elif parsed_path == "/api/logs":
            query = urllib.parse.parse_qs(parsed.query)
            source = (query.get("source", ["core"])[0] or "core").lower()
            if source == "tun":
                alt_tun = f"{xhm_core.TUN_LOG_FILE}.{xhm_core._uid_suffix()}"
                log_file = alt_tun if (os.path.exists(alt_tun) and (not os.path.exists(xhm_core.TUN_LOG_FILE) or os.path.getmtime(alt_tun) >= os.path.getmtime(xhm_core.TUN_LOG_FILE))) else xhm_core.TUN_LOG_FILE
                empty_msg = "No TUN log records yet. Toggle TUN Mode to view sing-box TUN output."
            else:
                log_file = xhm_core.LOG_FILE
                empty_msg = "No log records yet. Start a proxy connection to view core output."

            lines_to_return = []
            if os.path.exists(log_file):
                try:
                    with open(log_file, "r", encoding="utf-8", errors="replace") as f:
                        lines_to_return = [line.rstrip("\r\n") for line in f.readlines()[-150:]]
                except Exception as e:
                    lines_to_return = [f"Error reading log file: {e}"]
            else:
                lines_to_return = [empty_msg]

            data = {"logs": lines_to_return, "count": len(lines_to_return), "source": source}
            self.send_json(data, send_body=send_body)
            return

        elif parsed_path == "/api/subscriptions":
            subs = xhm_core.CustomConfigStore.load_subscriptions()
            self.send_json(subs, send_body=send_body)
            return

        elif parsed_path == "/api/community-subscriptions":
            saved_urls = {
                str(s.get("url") or "").strip()
                for s in xhm_core.CustomConfigStore.load_subscriptions()
                if isinstance(s, dict)
            }
            sources = [
                {**src, "added": src["url"] in saved_urls}
                for src in xhm_core.COMMUNITY_SUBSCRIPTION_SOURCES
            ]
            self.send_json({
                "security_notice": xhm_core.COMMUNITY_SUBSCRIPTION_SECURITY_NOTICE,
                "sources": sources,
            }, send_body=send_body)
            return

        elif parsed_path == "/api/dns-hosts":
            cfg = xhm_core.load_dns_hosts_config()
            self.send_json(cfg, send_body=send_body)
            return

        elif parsed_path == "/api/direct-bypass":
            cfg = {
                **xhm_core.load_direct_bypass_config(),
                "presets": xhm_core.DIRECT_BYPASS_PRESETS,
            }
            self.send_json(cfg, send_body=send_body)
            return

        elif parsed_path == "/api/proxy-chain":
            data = {
                "config": xhm_core.load_proxy_chain_config(),
                "runtime": manager.get_proxy_chain_runtime(),
                "presets": xhm_core.PROXY_CHAIN_PRESETS,
            }
            self.send_json(data, send_body=send_body)
            return

        elif parsed_path == "/api/version":
            meta = xhm_core.get_installed_meta()
            self.send_json(meta, send_body=send_body)
            return

        elif parsed_path == "/api/check-update":
            query = urllib.parse.parse_qs(parsed.query)
            force_raw = str(query.get("force", ["0"])[0]).lower()
            force = force_raw in ("1", "true", "yes")
            with manager_lock:
                proxy_port = (manager.proxy_port + 1) if manager.connected else None
            data = xhm_core.check_for_updates(force=force, http_proxy_port=proxy_port)
            self.send_json(data, send_body=send_body)
            return

        elif parsed_path == "/api/traffic-stats":
            query = urllib.parse.parse_qs(parsed.query)
            node_key = query.get("node_key", [None])[0]
            view = query.get("view", ["summary"])[0]
            date_str = query.get("date", [None])[0]
            month_str = query.get("month", [None])[0]
            year_raw = query.get("year", [None])[0]
            try:
                year_val = int(year_raw) if year_raw else None
            except (ValueError, TypeError):
                year_val = None
            try:
                limit_val = max(1, min(int(query.get("limit", [50])[0]), 500))
            except (ValueError, TypeError):
                limit_val = 50

            if view == "hourly":
                data = xhm_core.TrafficTracker.get_hourly(node_key=node_key, date_str=date_str)
            elif view == "daily":
                data = xhm_core.TrafficTracker.get_daily(node_key=node_key, month_str=month_str)
            elif view == "monthly":
                data = xhm_core.TrafficTracker.get_monthly(node_key=node_key, year_val=year_val)
            elif view == "yearly":
                data = xhm_core.TrafficTracker.get_yearly(node_key=node_key)
            elif view == "nodes":
                data = xhm_core.TrafficTracker.get_nodes_traffic()
            elif view == "sessions":
                data = xhm_core.TrafficTracker.get_sessions(node_key=node_key, limit=limit_val)
            else:
                data = xhm_core.TrafficTracker.get_summary(node_key=node_key)

            self.send_json(data, send_body=send_body)
            return

        # Static assets (explicit MIME allowlist — never expose server.py or dotfiles)
        rel_path = "index.html" if parsed_path in ("/", "/index.html") else parsed_path.lstrip("/")
        if rel_path.startswith(".") or "/." in rel_path:
            self.send_error(404, "Endpoint Not Found")
            return
        file_path = os.path.realpath(os.path.join(WEB_DIR, rel_path))
        _, ext = os.path.splitext(file_path)
        content_type = self.MIME_TYPES.get(ext.lower())
        if content_type and os.path.commonpath([WEB_DIR, file_path]) == WEB_DIR and os.path.isfile(file_path):
            try:
                with open(file_path, "rb") as f:
                    content = f.read()
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(content)))
                self._send_cors_headers()
                if ext.lower() in (".png", ".svg", ".ico", ".webp"):
                    self.send_header("Cache-Control", "public, max-age=86400")
                elif ext.lower() == ".html":
                    self.send_header("Cache-Control", "no-store")
                self.end_headers()
                if send_body:
                    self.wfile.write(content)
                return
            except Exception as e:
                self.send_error(500, f"Cannot read file: {e}")
                return

        self.send_error(404, "Endpoint Not Found")

    def do_POST(self):
        if not self._check_browser_csrf():
            self.send_json({"error": "Forbidden cross-origin request"}, status=403)
            return

        parsed_path = urllib.parse.urlparse(self.path).path
        try:
            content_len = int(self.headers.get("Content-Length", 0))
        except (ValueError, TypeError):
            self.send_json({"error": "Invalid Content-Length"}, status=400)
            return
        if content_len < 0 or content_len > 16 * 1024 * 1024:
            self.send_json({"error": "Payload too large"}, status=413)
            return

        body = self.rfile.read(content_len).decode("utf-8", errors="ignore") if content_len > 0 else ""
        req_data = {}
        if body.strip():
            try:
                parsed_json = json.loads(body)
            except Exception:
                self.send_json({"error": "Invalid JSON body"}, status=400)
                return
            if not isinstance(parsed_json, dict):
                self.send_json({"error": "JSON body must be an object"}, status=400)
                return
            req_data = parsed_json

        if parsed_path == "/api/connect":
            node_id = req_data.get("id")
            srv = req_data.get("server")
            prt = req_data.get("port")
            ptype = req_data.get("type", "").lower()
            try:
                prt_int = int(prt)
            except (ValueError, TypeError):
                prt_int = 0

            nodes = xhm_core.load_all_nodes()
            target = None
            if node_id:
                for n in nodes:
                    if (n.get("id") or xhm_core.get_node_identity(n)) == node_id:
                        target = n
                        break
            if not target:
                for n in nodes:
                    if n.get("server") == srv and int(n.get("port", 0)) == prt_int:
                        if not ptype or n.get("type", "").lower() == ptype:
                            target = n
                            break

            with manager_lock:
                if target:
                    success = manager.start(target)
                    self.send_json({
                        "success": success,
                        "status_msg": manager.status_msg,
                        "tun_mode": xhm_core.is_tun_active(),
                        "tun_armed": bool(getattr(manager, "tun_armed", False)),
                    })
                else:
                    self.send_json({"success": False, "status_msg": "Target node not found"}, status=400)
            return

        elif parsed_path == "/api/disconnect":
            # Signal any in-progress connect loop to abort immediately before waiting on lock.
            manager._manual_stop = True
            manager._reconnecting = False
            with manager_lock:
                manager.stop()
                msg = manager.status_msg
            self.send_json({
                "success": True,
                "status_msg": msg,
                "tun_mode": xhm_core.is_tun_active(),
                "tun_armed": bool(getattr(manager, "tun_armed", False)),
                "system_proxy": xhm_core.get_gnome_proxy_state(manager.proxy_port),
            })
            return

        elif parsed_path == "/api/toggle":
            with manager_lock:
                manager.toggle()
            self.send_json({"success": True, "connected": manager.connected})
            return

        elif parsed_path == "/api/toggle-tun":
            enable = bool(req_data.get("enable"))
            with manager_lock:
                active_port, _ = xhm_core._find_active_proxy_context(manager)
                if not manager.connected and not active_port:
                    if not xhm_core.is_tun_supported():
                        success, msg = False, "sing-box binary is required for built-in TUN Mode."
                    elif enable:
                        ext_iface = xhm_core.has_external_tun()
                        if ext_iface:
                            success, msg = False, f"External VPN/TUN ({ext_iface}) is already active; stop it before enabling TUN Mode."
                        else:
                            manager.tun_armed = True
                            success, msg = True, "TUN Mode pre-armed (starts automatically on Connect)"
                    else:
                        manager.tun_armed = False
                        success, msg = True, "TUN Mode pre-arm cleared"
                else:
                    if not enable:
                        manager.tun_armed = False
                    success, msg = xhm_core.set_tun_mode_detailed(enable, manager=manager)
                    if enable and success:
                        manager.tun_armed = False
            self.send_json({
                "success": success,
                "tun_mode": xhm_core.is_tun_active(),
                "tun_armed": bool(getattr(manager, "tun_armed", False)),
                "status_msg": msg,
            })
            return

        elif parsed_path == "/api/toggle-system-proxy":
            enable = bool(req_data.get("enable"))
            with manager_lock:
                http_p = manager.proxy_port + 1
                xhm_core.set_gnome_proxy(enable, manager.proxy_port, http_port=http_p)
                if os.path.exists(xhm_core.STATE_FILE):
                    try:
                        with open(xhm_core.STATE_FILE, "r", encoding="utf-8") as f:
                            st = json.load(f)
                        st["system_proxy"] = enable
                        xhm_core._atomic_write_json(xhm_core.STATE_FILE, st)
                    except Exception:
                        pass
                sys_state = xhm_core.get_gnome_proxy_state(manager.proxy_port)
                ext_desc = xhm_core.get_external_gnome_proxy_desc(manager.proxy_port)
            self.send_json({"success": True, "enabled": enable, "system_proxy": sys_state, "external_system_proxy": ext_desc})
            return

        elif parsed_path == "/api/toggle-lan":
            enable = bool(req_data.get("enable"))
            with manager_lock:
                changed = bool(manager.allow_lan) != bool(enable)
                manager.allow_lan = enable
                # Only rebuild listen address when the flag actually flips — a no-op
                # restart would drop every LAN client and the live SSH tunnel.
                if changed and manager.connected and manager.active_node:
                    manager.start(manager.active_node)
            core = (manager.core_name or "").lower()
            self.send_json({
                "success": True,
                "allow_lan": manager.allow_lan,
                "lan_ip": xhm_core.get_physical_interface_ip(),
                "proxy_port": manager.proxy_port,
                "http_port": int(manager.proxy_port) + 1,
                "core": manager.core_name or "",
                "ssh_single_user_warn": ("ssh" in core),
            })
            return

        elif parsed_path == "/api/dns-hosts":
            if not isinstance(req_data, dict):
                self.send_json({"success": False, "error": "Invalid JSON object"}, status=400)
                return
            with manager_lock:
                prev_map = xhm_core.get_active_dns_hosts_map()
                try:
                    saved = xhm_core.save_dns_hosts_config(req_data)
                except ValueError as e:
                    self.send_json({"success": False, "error": str(e)}, status=400)
                    return
                new_map = xhm_core.get_active_dns_hosts_map()
                reloaded = False
                if new_map != prev_map and manager.connected and manager.active_node:
                    reloaded = bool(manager.start(manager.active_node))
            self.send_json({
                "success": True,
                "dns_hosts": saved,
                "reloaded": reloaded,
            })
            return

        elif parsed_path == "/api/direct-bypass":
            if not isinstance(req_data, dict):
                self.send_json({"success": False, "error": "Invalid JSON object"}, status=400)
                return
            with manager_lock:
                prev_active = xhm_core.get_active_direct_bypass_rules()
                try:
                    saved = xhm_core.save_direct_bypass_config(req_data)
                except ValueError as e:
                    self.send_json({"success": False, "error": str(e)}, status=400)
                    return
                new_active = xhm_core.get_active_direct_bypass_rules()
                reloaded = False
                if new_active != prev_active and manager.connected:
                    if manager.active_node:
                        reloaded = bool(manager.start(manager.active_node))
                    if manager.system_proxy:
                        xhm_core.set_gnome_proxy(
                            True,
                            manager.proxy_port,
                            http_port=int(manager.proxy_port) + 1,
                        )
                    else:
                        xhm_core._write_proxy_env_script(
                            True,
                            manager.proxy_port,
                            int(manager.proxy_port) + 1,
                        )
            self.send_json({
                "success": True,
                "direct_bypass": saved,
                "reloaded": reloaded,
                "tun_active": xhm_core.is_tun_active(),
            })
            return

        elif parsed_path == "/api/proxy-chain":
            if not isinstance(req_data, dict):
                self.send_json({"success": False, "error": "Invalid JSON object"}, status=400)
                return
            with manager_lock:
                prev_cfg = xhm_core.load_proxy_chain_config()
                merged_preview = {
                    "enabled": bool(req_data.get("enabled", prev_cfg.get("enabled", False))),
                    "mode": req_data.get("mode", prev_cfg.get("mode", "split")),
                    "exit_dial": req_data.get("exit_dial", prev_cfg.get("exit_dial", "auto")),
                    "exit_node_id": req_data.get("exit_node_id", prev_cfg.get("exit_node_id", "")),
                    "exit_node_tag": req_data.get("exit_node_tag", prev_cfg.get("exit_node_tag", "")),
                    "domains": req_data["domains"] if "domains" in req_data else prev_cfg.get("domains", []),
                    "auto_failover": bool(req_data.get("auto_failover", prev_cfg.get("auto_failover", False))),
                    "fallback_exit_ids": (
                        req_data["fallback_exit_ids"]
                        if "fallback_exit_ids" in req_data
                        else prev_cfg.get("fallback_exit_ids", [])
                    ),
                }
                try:
                    candidate = xhm_core.normalize_proxy_chain_config(merged_preview)
                except ValueError as e:
                    self.send_json({"success": False, "error": str(e)}, status=400)
                    return

                if candidate.get("enabled"):
                    exit_node = xhm_core.resolve_chain_exit_node(candidate)
                    ok_compat, compat_err = xhm_core.check_chain_compatibility(
                        manager.active_node if manager.connected else None,
                        exit_node,
                    )
                    if not ok_compat:
                        self.send_json({"success": False, "error": compat_err}, status=400)
                        return
                    if exit_node and not candidate.get("exit_node_tag"):
                        req_data = dict(req_data)
                        req_data["exit_node_tag"] = exit_node.get("tag") or exit_node.get("server") or ""

                try:
                    saved = xhm_core.save_proxy_chain_config(req_data)
                except ValueError as e:
                    self.send_json({"success": False, "error": str(e)}, status=400)
                    return

                reloaded = False
                if saved != prev_cfg and (saved.get("enabled") or prev_cfg.get("enabled")):
                    if manager.connected and manager.active_node:
                        reloaded = bool(manager.start(manager.active_node))

            self.send_json({
                "success": True,
                "proxy_chain": saved,
                "runtime": manager.get_proxy_chain_runtime(),
                "reloaded": reloaded,
            })
            return

        elif parsed_path == "/api/proxy-chain/test":
            if not isinstance(req_data, dict):
                req_data = {}
            with manager_lock:
                if not manager.connected:
                    self.send_json({"success": False, "error": "Connect to a primary server first to test the chain."}, status=400)
                    return
                active_node = dict(manager.active_node) if manager.active_node else None
                base_port = int(manager.proxy_port)
            exit_id = str(req_data.get("exit_node_id") or "").strip()
            cfg = xhm_core.load_proxy_chain_config()
            if not exit_id:
                exit_id = str(cfg.get("exit_node_id") or "").strip()
            dial_mode = str(req_data.get("exit_dial") or cfg.get("exit_dial") or "auto").strip().lower()
            exit_node = xhm_core.resolve_chain_exit_node({"exit_node_id": exit_id, "exit_node_tag": cfg.get("exit_node_tag", "")})
            ok_compat, compat_err = xhm_core.check_chain_compatibility(active_node, exit_node)
            if not ok_compat:
                self.send_json({"success": False, "error": compat_err}, status=400)
                return
            try:
                result = xhm_core.test_chain_exit_node(exit_node, base_port, dial_mode=dial_mode)
                self.send_json({"success": True, "result": result})
            except Exception as e:
                self.send_json({"success": False, "error": str(e)}, status=500)
            return

        elif parsed_path == "/api/proxy-chain/scan":
            if not isinstance(req_data, dict):
                req_data = {}
            try:
                max_cand = max(1, min(int(req_data.get("max_candidates", 16) or 16), 30))
            except (TypeError, ValueError):
                max_cand = 16
            scope = str(req_data.get("scope") or "all").strip().lower()
            if scope not in ("mine", "community", "all"):
                scope = "all"
            with manager_lock:
                if not manager.connected:
                    self.send_json({"success": False, "error": "Connect to a primary server first to scan exit nodes."}, status=400)
                    return
                active_node = dict(manager.active_node) if manager.active_node else None
                base_port = int(manager.proxy_port)
            try:
                scan_res = xhm_core.scan_clean_exit_nodes(active_node, base_port, max_candidates=max_cand, scope=scope)
                self.send_json({"success": True, **scan_res})
            except Exception as e:
                self.send_json({"success": False, "error": str(e)}, status=500)
            return

        elif parsed_path == "/api/proxy-chain/failover":
            ok, msg, saved = manager.failover_chain_exit(reason="Manual failover")
            self.send_json({
                "success": ok,
                "message": msg,
                "proxy_chain": saved or xhm_core.load_proxy_chain_config(),
                "runtime": manager.get_proxy_chain_runtime(),
            }, status=200 if ok else 400)
            return

        elif parsed_path == "/api/community-subscriptions/import":
            source_id = str((req_data or {}).get("source_id") or "").strip()
            src = next((s for s in xhm_core.COMMUNITY_SUBSCRIPTION_SOURCES if s["id"] == source_id), None)
            if not src:
                self.send_json({"success": False, "error": "Unknown community subscription source."}, status=400)
                return
            with manager_lock:
                proxy_http = (int(manager.proxy_port) + 1) if manager.connected else None
            try:
                if proxy_http:
                    count, msg = xhm_core.CustomConfigStore.add_subscription(
                        src["url"], name=src["name"], http_proxy_port=proxy_http
                    )
                else:
                    count, msg = xhm_core.CustomConfigStore.add_subscription(src["url"], name=src["name"])
                self.send_json({
                    "success": count > 0,
                    "count": count,
                    "message": msg,
                    "source_id": src["id"],
                }, status=200 if count > 0 else 400)
            except Exception as e:
                self.send_json({"success": False, "error": str(e)}, status=400)
            return

        elif parsed_path == "/api/terminal-proxy-command":
            port = manager.proxy_port
            http_p = port + 1
            try:
                xhm_core._write_proxy_env_script(manager.connected, port, http_p)
                if xhm_core.IS_WINDOWS:
                    cmd = f'. "{xhm_core.ENV_SCRIPT_FILE}"'
                else:
                    cmd = f'. {shlex.quote(xhm_core.ENV_SCRIPT_FILE)}'
            except Exception:
                if xhm_core.IS_WINDOWS:
                    cmd = (
                        f'$env:HTTP_PROXY="http://127.0.0.1:{http_p}"; '
                        f'$env:HTTPS_PROXY="http://127.0.0.1:{http_p}"; '
                        f'$env:ALL_PROXY="socks5://127.0.0.1:{port}"'
                    )
                else:
                    cmd = f'export http_proxy="http://127.0.0.1:{http_p}" https_proxy="http://127.0.0.1:{http_p}" all_proxy="socks5://127.0.0.1:{port}"'
            self.send_json({"command": cmd, "script_path": xhm_core.ENV_SCRIPT_FILE})
            return

        elif parsed_path == "/api/ping":
            srv = req_data.get("server")
            prt = req_data.get("port")
            sni = req_data.get("sni")
            try:
                prt_int = int(prt)
            except (ValueError, TypeError):
                prt_int = 0
            ms = xhm_core.test_tcp_ping(srv, prt_int, sni=sni) if srv and prt_int else None
            self.send_json({"server": srv, "port": prt_int, "ping": ms})
            return

        elif parsed_path == "/api/ping-all":
            nodes = xhm_core.load_all_nodes()
            with ThreadPoolExecutor(max_workers=16) as executor:
                futures = {
                    executor.submit(
                        xhm_core.test_tcp_ping,
                        n["server"],
                        int(n["port"]),
                        2.2,
                        _ping_sni_for_node(n) or None,
                    ): n
                    for n in nodes
                }
                for f in futures:
                    n = futures[f]
                    try:
                        n["ping"] = f.result()
                    except Exception:
                        n["ping"] = None
            self.send_json(nodes)
            return

        elif parsed_path == "/api/add-config":
            text = str(req_data.get("text") or "").strip()
            name = str(req_data.get("name") or "").strip()
            replace_id = str(req_data.get("replace_id") or "").strip()
            if not text:
                self.send_json({"count": 0, "message": "Input text is empty"}, status=400)
                return

            with manager_lock:
                proxy_http = (int(manager.proxy_port) + 1) if manager.connected else None
            lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
            added_count = 0
            err_msg = ""
            last_msg = ""
            for line in lines:
                if line.startswith("http://") or line.startswith("https://"):
                    try:
                        if proxy_http:
                            c, msg = xhm_core.CustomConfigStore.add_subscription(line, name=name, http_proxy_port=proxy_http)
                        else:
                            c, msg = xhm_core.CustomConfigStore.add_subscription(line, name=name)
                        added_count += c
                        last_msg = msg
                    except Exception as e:
                        err_msg = str(e)
                else:
                    rid = replace_id if len(lines) == 1 else ""
                    node = xhm_core.CustomConfigStore.add_node_from_link(line, custom_name=name, replace_id=rid)
                    if node:
                        added_count += 1

            if added_count > 0:
                self.send_json({
                    "count": added_count,
                    "message": last_msg or f"Successfully imported {added_count} proxy nodes",
                })
            else:
                self.send_json({"count": 0, "message": err_msg or "No valid proxy URLs recognized"}, status=400)
            return

        elif parsed_path == "/api/delete-config":
            node_id = req_data.get("id") or ""
            srv = req_data.get("server")
            prt = req_data.get("port")
            ptype = req_data.get("type", "").lower()
            try:
                prt_int = int(prt)
            except (ValueError, TypeError):
                prt_int = 0
            if node_id or (srv and prt_int):
                res = xhm_core.CustomConfigStore.delete_node(srv or "", prt_int, ptype, node_id=node_id)
                self.send_json({"success": res})
            else:
                self.send_json({"success": False}, status=400)
            return

        elif parsed_path == "/api/delete-configs-bulk":
            raw_ids = req_data.get("ids")
            if not isinstance(raw_ids, list):
                self.send_json({"success": False, "error": "Provide a non-empty list of node IDs."}, status=400)
                return
            ids = [str(x).strip() for x in raw_ids if str(x).strip()]
            if not ids:
                self.send_json({"success": False, "error": "Provide a non-empty list of node IDs."}, status=400)
                return
            with manager_lock:
                deleted = xhm_core.CustomConfigStore.delete_nodes_bulk(ids)
            self.send_json({"success": deleted > 0, "deleted": deleted})
            return

        elif parsed_path == "/api/clear-logs":
            source = str(req_data.get("source") or "core").lower()
            if source == "tun":
                targets = [xhm_core.TUN_LOG_FILE, f"{xhm_core.TUN_LOG_FILE}.{xhm_core._uid_suffix()}"]
            else:
                targets = [xhm_core.LOG_FILE]
            try:
                cleared_any = False
                last_perm_err = None
                for log_file in targets:
                    if os.path.exists(log_file):
                        try:
                            with open(log_file, "w", encoding="utf-8") as f:
                                f.write("")
                            cleared_any = True
                        except PermissionError as exc:
                            last_perm_err = exc
                if not cleared_any and last_perm_err is not None:
                    raise last_perm_err
                self.send_json({"success": True, "message": "Logs cleared", "source": source})
            except Exception as e:
                self.send_json({"success": False, "error": str(e)}, status=500)
            return

        elif parsed_path == "/api/test-connectivity":
            res = manager.test_live_web_latency()
            self.send_json(res)
            return

        elif parsed_path == "/api/clear-all-custom":
            with manager_lock:
                success = xhm_core.CustomConfigStore.clear_all_nodes()
            self.send_json({"success": success})
            return

        elif parsed_path == "/api/update-subscriptions":
            sub_url = str(req_data.get("url") or "").strip() if isinstance(req_data, dict) else ""
            with manager_lock:
                proxy_http = (int(manager.proxy_port) + 1) if manager.connected else None
            if sub_url:
                count, msg = xhm_core.CustomConfigStore.update_subscription(sub_url, http_proxy_port=proxy_http)
            else:
                count, msg = xhm_core.CustomConfigStore.update_all_subscriptions(http_proxy_port=proxy_http)
            self.send_json({
                "success": True,
                "count": count,
                "message": msg,
                "subscriptions": xhm_core.CustomConfigStore.load_subscriptions(),
            })
            return

        elif parsed_path == "/api/delete-subscription":
            url = req_data.get("url", "")
            with manager_lock:
                success = xhm_core.CustomConfigStore.delete_subscription(url)
            self.send_json({"success": success})
            return

        elif parsed_path == "/api/traffic-reset":
            node_key = req_data.get("node_key")
            with manager_lock:
                success = xhm_core.TrafficTracker.reset_traffic(node_key=node_key)
                if success:
                    if not node_key or node_key == "__GLOBAL__":
                        manager.reset_session_counters()
                    elif manager.active_node:
                        an = manager.active_node
                        active_key = f"{an.get('server') or ''}:{int(an.get('port') or 0)}:{str(an.get('type') or 'vless').lower()}"
                        if active_key == node_key:
                            manager.reset_session_counters()
            self.send_json({"success": success})
            return

        elif parsed_path == "/api/apply-update":
            if not update_lock.acquire(blocking=False):
                self.send_json({"success": False, "updated": False, "message": "An update is already in progress."}, status=409)
                return
            try:
                with manager_lock:
                    proxy_port = (manager.proxy_port + 1) if manager.connected else None
                result = xhm_core.apply_git_update(http_proxy_port=proxy_port)
                self.send_json(result)
            except Exception as e:
                self.send_json({"success": False, "updated": False, "message": f"Update error: {e}"}, status=500)
            finally:
                update_lock.release()
            return

        elif parsed_path == "/api/client-leave":
            cid = str(req_data.get("cid") or "").strip()
            if hasattr(self.server, "unregister_client"):
                self.server.unregister_client(cid)
            self.send_json({"success": True})
            return

        elif parsed_path == "/api/shutdown":
            manager._manual_stop = True
            manager._reconnecting = False
            self.send_json({"success": True, "message": "Shutting down XHM"})
            if hasattr(self.server, "trigger_shutdown"):
                threading.Thread(target=self.server.trigger_shutdown, daemon=True).start()
            return

        self.send_error(404, "Endpoint Not Found")


def run_server(port: int = PORT):
    server = XhmHttpServer(("127.0.0.1", port), XhmApiHandler)
    print(f"XHM Web Server running at http://127.0.0.1:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    run_server()
