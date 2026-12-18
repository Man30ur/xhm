#!/usr/bin/env python3
"""
Isolated test suite for XHM.
All state, config, runtime, DB, GNOME proxy, subprocess, and HTTP server checks
run exclusively against temporary directories, mocked subprocesses/sockets, and
ephemeral ports so active system proxy/TUN/GUI sessions remain untouched.
"""

import argparse
import atexit
import base64
import contextlib
try:
    import curses
except ImportError:
    curses = None
import http.client
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
import urllib.error
import urllib.request
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
LIB_DIR = os.path.join(REPO_ROOT, "lib")
WEB_DIR = os.path.join(REPO_ROOT, "web")
BIN_XHM = os.path.join(REPO_ROOT, "bin", "xhm")

if LIB_DIR not in sys.path:
    sys.path.insert(0, LIB_DIR)

import xhm_core  # noqa: E402

_ORIG_PATHS = {
    "XHM_DATA_DIR": xhm_core.XHM_DATA_DIR,
    "CUSTOM_CONFIGS_FILE": xhm_core.CUSTOM_CONFIGS_FILE,
    "SUBSCRIPTIONS_FILE": xhm_core.SUBSCRIPTIONS_FILE,
    "TRAFFIC_DB_FILE": xhm_core.TRAFFIC_DB_FILE,
    "ENV_SCRIPT_FILE": xhm_core.ENV_SCRIPT_FILE,
    "SAVED_SYSTEM_PROXY_FILE": xhm_core.SAVED_SYSTEM_PROXY_FILE,
    "INSTALL_META_FILE": xhm_core.INSTALL_META_FILE,
    "UPDATE_CACHE_FILE": xhm_core.UPDATE_CACHE_FILE,
    "DNS_HOSTS_FILE": xhm_core.DNS_HOSTS_FILE,
    "PROXY_CHAIN_FILE": xhm_core.PROXY_CHAIN_FILE,
    "DIRECT_BYPASS_FILE": xhm_core.DIRECT_BYPASS_FILE,
    "RUNTIME_DIR": xhm_core.RUNTIME_DIR,
    "STATE_FILE": xhm_core.STATE_FILE,
    "RUN_CONFIG_FILE": xhm_core.RUN_CONFIG_FILE,
    "XRAY_CONFIG_FILE": xhm_core.XRAY_CONFIG_FILE,
    "SINGBOX_CONFIG_FILE": xhm_core.SINGBOX_CONFIG_FILE,
    "LOG_FILE": xhm_core.LOG_FILE,
    "TUN_MANAGED_FILE": xhm_core.TUN_MANAGED_FILE,
    "TUN_PID_FILE": xhm_core.TUN_PID_FILE,
    "TUN_CONFIG_FILE": xhm_core.TUN_CONFIG_FILE,
    "TUN_LOG_FILE": xhm_core.TUN_LOG_FILE,
}


def _apply_temp_paths(base_dir: str):
    data_dir = os.path.join(base_dir, "data")
    runtime_dir = os.path.join(base_dir, "runtime")
    os.makedirs(data_dir, exist_ok=True)
    os.makedirs(runtime_dir, exist_ok=True)

    xhm_core.XHM_DATA_DIR = data_dir
    xhm_core.CUSTOM_CONFIGS_FILE = os.path.join(data_dir, "custom_configs.json")
    xhm_core.SUBSCRIPTIONS_FILE = os.path.join(data_dir, "subscriptions.json")
    xhm_core.TRAFFIC_DB_FILE = os.path.join(data_dir, "traffic.db")
    xhm_core.ENV_SCRIPT_FILE = os.path.join(data_dir, "proxy_env.sh")
    xhm_core.SAVED_SYSTEM_PROXY_FILE = os.path.join(data_dir, "saved_system_proxy.json")
    xhm_core.INSTALL_META_FILE = os.path.join(data_dir, "install_meta.json")
    xhm_core.UPDATE_CACHE_FILE = os.path.join(data_dir, "update_cache.json")
    xhm_core.DNS_HOSTS_FILE = os.path.join(data_dir, "dns_hosts.json")
    xhm_core.PROXY_CHAIN_FILE = os.path.join(data_dir, "proxy_chain.json")
    xhm_core.DIRECT_BYPASS_FILE = os.path.join(data_dir, "direct_bypass.json")

    xhm_core.RUNTIME_DIR = runtime_dir
    xhm_core.STATE_FILE = os.path.join(runtime_dir, "state.json")
    xhm_core.RUN_CONFIG_FILE = os.path.join(runtime_dir, "run.json")
    xhm_core.XRAY_CONFIG_FILE = os.path.join(runtime_dir, "xray.json")
    xhm_core.SINGBOX_CONFIG_FILE = os.path.join(runtime_dir, "singbox.json")
    xhm_core.LOG_FILE = os.path.join(runtime_dir, "core.log")
    xhm_core.TUN_MANAGED_FILE = os.path.join(runtime_dir, "tun_managed")
    xhm_core.TUN_PID_FILE = os.path.join(runtime_dir, "tun.pid")
    xhm_core.TUN_CONFIG_FILE = os.path.join(runtime_dir, "singbox-tun.json")
    xhm_core.TUN_LOG_FILE = os.path.join(runtime_dir, "tun.log")
    xhm_core.TrafficTracker._db_initialized = False


def _restore_orig_paths():
    for k, v in _ORIG_PATHS.items():
        setattr(xhm_core, k, v)
    xhm_core.TrafficTracker._db_initialized = False


def _wrap_node(link: str) -> dict:
    ob = xhm_core.parse_proxy_link(link)
    assert ob is not None, f"Failed to parse link: {link}"
    node = {
        "profile_id": "custom",
        "profile": "Custom",
        "is_custom": True,
        "tag": ob["tag"],
        "type": ob["type"],
        "server": ob["server"],
        "port": ob["server_port"],
        "raw": ob,
        "link": link,
        "ping": None,
    }
    node["id"] = xhm_core.get_node_identity(node)
    return node


# Redirect globals into a staging temp dir BEFORE importing web.server, whose
# module-level initialization constructs ProxyManager().
_BOOT_TMP = tempfile.TemporaryDirectory(prefix="xhm_test_boot_")
atexit.register(_BOOT_TMP.cleanup)
_apply_temp_paths(_BOOT_TMP.name)

_web_spec = importlib.util.spec_from_file_location("xhm_web_server", os.path.join(WEB_DIR, "server.py"))
web_server = importlib.util.module_from_spec(_web_spec)
_web_spec.loader.exec_module(web_server)

_cli_loader = importlib.machinery.SourceFileLoader("xhm_cli_mod", BIN_XHM)
_cli_spec = importlib.util.spec_from_loader("xhm_cli_mod", _cli_loader)
cli_mod = importlib.util.module_from_spec(_cli_spec)
_cli_spec.loader.exec_module(cli_mod)

_restore_orig_paths()


class _IsolatedXhmTestCase(unittest.TestCase):
    def setUp(self):
        super().setUp()
        self._tmpdir = tempfile.TemporaryDirectory(prefix="xhm_test_")
        _apply_temp_paths(self._tmpdir.name)
        self.assertNotEqual(xhm_core.RUNTIME_DIR, "/tmp/xhm")
        self.assertTrue(xhm_core.TRAFFIC_DB_FILE.startswith(self._tmpdir.name))

    def tearDown(self):
        _restore_orig_paths()
        self._tmpdir.cleanup()
        super().tearDown()


class _FakePopenProc:
    _next_pid = 900001

    def __init__(self, alive=True):
        _FakePopenProc._next_pid += 1
        self.pid = _FakePopenProc._next_pid
        self._alive = alive

    def poll(self):
        return None if self._alive else 0

    def wait(self, timeout=None):
        self._alive = False
        return 0


class _DummyHTTPResponse:
    def __init__(self, body_bytes: bytes, headers: dict | None = None):
        self._body = body_bytes
        self.headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class TestUriParsersAndRoundTrips(_IsolatedXhmTestCase):
    def test_vless_non_tls_port_443_and_decoded_params(self):
        link = (
            "vless://11111111-1111-1111-1111-111111111111@vless.example.com:443"
            "?encryption=aes-128-gcm&security=none&type=xhttp&path=%2Fmy%20path"
            "&host=cdn.example.com&mode=packet-up#My%20VLESS%20Node"
        )
        ob = xhm_core.parse_proxy_link(link)
        self.assertIsNotNone(ob)
        self.assertEqual(ob["type"], "vless")
        self.assertEqual(ob["tag"], "My VLESS Node")
        self.assertEqual(ob["encryption"], "aes-128-gcm")
        self.assertFalse(ob["tls"]["enabled"])
        self.assertNotIn("server_name", ob["tls"])
        self.assertEqual(ob["transport"]["type"], "xhttp")
        self.assertEqual(ob["transport"]["path"], "/my path")
        self.assertEqual(ob["transport"]["mode"], "packet-up")

        rt_link = xhm_core.outbound_to_link(ob)
        rt_ob = xhm_core.parse_proxy_link(rt_link)
        self.assertEqual(rt_ob["transport"]["path"], "/my path")
        self.assertEqual(rt_ob["transport"]["mode"], "packet-up")
        self.assertFalse(rt_ob["tls"]["enabled"])
        self.assertEqual(rt_ob["encryption"], "aes-128-gcm")

    def test_vless_reality_grpc_roundtrip(self):
        link = (
            "vless://22222222-2222-2222-2222-222222222222@reality.example.com:8443"
            "?security=reality&sni=www.google.com&fp=chrome&pbk=PUBKEY123&sid=ab12"
            "&spx=%2Fspider&flow=xtls-rprx-vision&type=grpc&serviceName=my.GrpcSvc"
            "&mode=multi#RealityGRPC"
        )
        ob = xhm_core.parse_proxy_link(link)
        self.assertIsNotNone(ob)
        self.assertTrue(ob["tls"]["enabled"])
        self.assertTrue(ob["tls"]["reality"]["enabled"])
        self.assertEqual(ob["tls"]["reality"]["public_key"], "PUBKEY123")
        self.assertEqual(ob["tls"]["reality"]["short_id"], "ab12")
        self.assertEqual(ob["tls"]["reality"]["spider_x"], "/spider")
        self.assertEqual(ob["transport"]["type"], "grpc")
        self.assertEqual(ob["transport"]["service_name"], "my.GrpcSvc")
        self.assertEqual(ob["transport"]["mode"], "multi")

        rt = xhm_core.parse_proxy_link(xhm_core.outbound_to_link(ob))
        self.assertEqual(rt["tls"]["reality"]["public_key"], "PUBKEY123")
        self.assertEqual(rt["tls"]["reality"]["short_id"], "ab12")
        self.assertEqual(rt["transport"]["service_name"], "my.GrpcSvc")
        self.assertEqual(rt["flow"], "xtls-rprx-vision")

    def test_vless_splithttp_and_httpupgrade(self):
        for tp in ("splithttp", "httpupgrade"):
            ob = xhm_core.parse_proxy_link(
                f"vless://33333333-3333-3333-3333-333333333333@tp.example.com:443"
                f"?security=tls&sni=tp.example.com&type={tp}&path=%2Fws&host=h.example.com#TP"
            )
            self.assertEqual(ob["transport"]["type"], tp)
            self.assertEqual(ob["transport"]["path"], "/ws")
            rt = xhm_core.parse_proxy_link(xhm_core.outbound_to_link(ob))
            self.assertEqual(rt["transport"]["type"], tp)

    def test_vmess_empty_aid_scy_fp_alpn_and_roundtrip(self):
        payload = {
            "v": "2",
            "ps": "VMess Node",
            "add": "vm.example.com",
            "port": "443",
            "id": "44444444-4444-4444-4444-444444444444",
            "aid": "",
            "scy": "chacha20-poly1305",
            "net": "ws",
            "type": "none",
            "host": "cdn.vm.example.com",
            "path": "/vm",
            "tls": "tls",
            "sni": "vm.example.com",
            "fp": "firefox",
            "alpn": "h2,http/1.1",
        }
        link = "vmess://" + base64.b64encode(json.dumps(payload).encode()).decode()
        ob = xhm_core.parse_proxy_link(link)
        self.assertIsNotNone(ob)
        self.assertEqual(ob["alter_id"], 0)
        self.assertEqual(ob["security"], "chacha20-poly1305")
        self.assertEqual(ob["tls"]["utls"]["fingerprint"], "firefox")
        self.assertEqual(ob["tls"]["alpn"], ["h2", "http/1.1"])
        self.assertEqual(ob["transport"]["type"], "ws")

        rt = xhm_core.parse_proxy_link(xhm_core.outbound_to_link(ob))
        self.assertEqual(rt["security"], "chacha20-poly1305")
        self.assertEqual(rt["tls"]["alpn"], ["h2", "http/1.1"])
        self.assertEqual(rt["tls"]["utls"]["fingerprint"], "firefox")

    def test_trojan_colon_password_and_security_none(self):
        link = "trojan://user:p%40ss:secret@troj.example.com:443?security=none&type=tcp#MyTrojan"
        ob = xhm_core.parse_proxy_link(link)
        self.assertIsNotNone(ob)
        self.assertEqual(ob["password"], "user:p@ss:secret")
        self.assertFalse(ob["tls"]["enabled"])
        rt = xhm_core.parse_proxy_link(xhm_core.outbound_to_link(ob))
        self.assertEqual(rt["password"], "user:p@ss:secret")
        self.assertFalse(rt["tls"]["enabled"])

    def test_ss_ipv6_sip002_and_b64_and_plugin(self):
        creds_b64 = base64.b64encode(b"aes-256-gcm:p@ss:word").decode()
        link = (
            f"ss://{creds_b64}@[2001:db8::1]:8388"
            "?plugin=v2ray-plugin%3Bmode%3Dwebsocket#SS%20IPv6"
        )
        ob = xhm_core.parse_proxy_link(link)
        self.assertIsNotNone(ob)
        self.assertEqual(ob["server"], "2001:db8::1")
        self.assertEqual(ob["server_port"], 8388)
        self.assertEqual(ob["method"], "aes-256-gcm")
        self.assertEqual(ob["password"], "p@ss:word")
        self.assertEqual(ob["plugin"], "v2ray-plugin")
        self.assertIn("mode=websocket", ob["plugin_opts"])

        link_plain = "ss://chacha20-ietf-poly1305:secret%401@[2001:db8::2]:8388#SSPlain"
        ob_plain = xhm_core.parse_proxy_link(link_plain)
        self.assertEqual(ob_plain["password"], "secret@1")
        self.assertIn("[2001:db8::2]:8388", xhm_core.outbound_to_link(ob_plain))

    def test_hysteria2_and_tuic_roundtrip(self):
        hy2_link = (
            "hy2://my%40pass@hy.example.com:443"
            "?sni=hy.example.com&obfs=salamander&obfs-password=ob%3Apw&insecure=1&upmbps=20&downmbps=100#Hy2"
        )
        hy2 = xhm_core.parse_proxy_link(hy2_link)
        self.assertEqual(hy2["type"], "hysteria2")
        self.assertEqual(hy2["password"], "my@pass")
        self.assertEqual(hy2["obfs"]["type"], "salamander")
        self.assertTrue(hy2["tls"]["insecure"])
        hy2_rt = xhm_core.parse_proxy_link(xhm_core.outbound_to_link(hy2))
        self.assertEqual(hy2_rt["password"], "my@pass")
        self.assertEqual(hy2_rt["obfs"]["password"], "ob:pw")

        tuic_link = (
            "tuic://55555555-5555-5555-5555-555555555555:tu%3Apw@tuic.example.com:8443"
            "?congestion_control=bbr&udp_relay_mode=quic&alpn=h3&sni=tuic.example.com#TUIC"
        )
        tuic = xhm_core.parse_proxy_link(tuic_link)
        self.assertEqual(tuic["type"], "tuic")
        self.assertEqual(tuic["password"], "tu:pw")
        self.assertEqual(tuic["congestion_control"], "bbr")
        tuic_rt = xhm_core.parse_proxy_link(xhm_core.outbound_to_link(tuic))
        self.assertEqual(tuic_rt["uuid"], "55555555-5555-5555-5555-555555555555")
        self.assertEqual(tuic_rt["password"], "tu:pw")

    def test_socks5_and_ssh_quoted_auth_roundtrip(self):
        s_link = "socks5://alice%40home:pa%3Ass@socks.example.com:1080#MySocks"
        s_ob = xhm_core.parse_proxy_link(s_link)
        self.assertEqual(s_ob["type"], "socks")
        self.assertEqual(s_ob["username"], "alice@home")
        self.assertEqual(s_ob["password"], "pa:ss")
        s_rt = xhm_core.parse_proxy_link(xhm_core.outbound_to_link(s_ob))
        self.assertEqual(s_rt["username"], "alice@home")
        self.assertEqual(s_rt["password"], "pa:ss")

        ssh_link = "ssh://user%40host:p%40ss%3A1@1.2.3.4:22?sshConfigType=SSH-TLS&sni=cdn.ssh.example#MySSH"
        ssh_ob = xhm_core.parse_proxy_link(ssh_link)
        self.assertEqual(ssh_ob["type"], "ssh")
        self.assertEqual(ssh_ob["user"], "user@host")
        self.assertEqual(ssh_ob["password"], "p@ss:1")
        self.assertEqual(ssh_ob["ssh_config_type"], "SSH-TLS")
        self.assertEqual(ssh_ob["sni"], "cdn.ssh.example")
        ssh_rt = xhm_core.parse_proxy_link(xhm_core.outbound_to_link(ssh_ob))
        self.assertEqual(ssh_rt["user"], "user@host")
        self.assertEqual(ssh_rt["password"], "p@ss:1")
        self.assertEqual(ssh_rt["ssh_config_type"], "SSH-TLS")

    def test_npvt_ssh_parse_and_roundtrip(self):
        payload = {
            "sshHost": "ssh2.example.com",
            "sshPort": 443,
            "sshUsername": "u1",
            "sshPassword": "p1",
            "sshConfigType": "SSH-TLS",
            "sni": "sni.example.com",
            "remarks": "NpvtSSH",
        }
        link = "npvt-ssh://" + base64.b64encode(json.dumps(payload).encode()).decode()
        ob = xhm_core.parse_proxy_link(link)
        self.assertIsNotNone(ob)
        self.assertEqual(ob["type"], "ssh")
        self.assertEqual(ob["tag"], "NpvtSSH")
        self.assertEqual(ob["sni"], "sni.example.com")
        rt = xhm_core.parse_proxy_link(xhm_core.outbound_to_link(ob))
        self.assertEqual(rt["server"], "ssh2.example.com")
        self.assertEqual(rt["password"], "p1")


class TestSubscriptionsAndStore(_IsolatedXhmTestCase):
    def test_fetch_subscription_singbox_json_parsing_and_fields(self):
        sb_doc = {
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "block", "tag": "block"},
                {
                    "type": "vless",
                    "tag": "SB-VLESS",
                    "server": "sb1.example.com",
                    "server_port": 443,
                    "uuid": "66666666-6666-6666-6666-666666666666",
                    "tls": {"enabled": True, "server_name": "sb1.example.com"},
                },
                {
                    "type": "hysteria2",
                    "tag": "SB-HY2",
                    "server": "sb2.example.com",
                    "server_port": 443,
                    "password": "secret",
                    "tls": {"enabled": True, "server_name": "sb2.example.com"},
                },
            ]
        }
        url = "https://sub.example.com/sb"
        with mock.patch("xhm_core.urllib.request.urlopen", return_value=_DummyHTTPResponse(json.dumps(sb_doc).encode())):
            nodes = xhm_core.fetch_subscription(url, default_name="MySB")

        self.assertEqual(len(nodes), 2)
        for n in nodes:
            self.assertFalse(n["is_custom"])
            self.assertEqual(n["subscription_url"], url)
            self.assertTrue(n["id"])
            self.assertTrue(n["link"])
            self.assertEqual(n["profile"], "MySB")

    def test_fetch_subscription_ssl_verify_retry_only_on_cert_error(self):
        body = b"vless://77777777-7777-7777-7777-777777777777@s.example.com:443?security=none#S1"
        calls = []

        def fake_cert_then_ok(req, timeout=20, context=None):
            calls.append((req.headers.get("User-agent"), context))
            if len(calls) == 1:
                raise urllib.error.URLError(ssl.SSLCertVerificationError(1, "self signed certificate"))
            return _DummyHTTPResponse(body)

        with mock.patch("xhm_core.urllib.request.urlopen", side_effect=fake_cert_then_ok):
            nodes = xhm_core.fetch_subscription("https://selfsigned.example.com/sub")
        self.assertEqual(len(nodes), 1)
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0][0], "XHM/1.0 (Linux; Xray)")
        self.assertEqual(calls[1][1].verify_mode, ssl.CERT_NONE)

        calls.clear()

        def fake_conn_refused(req, timeout=20, context=None):
            calls.append(context)
            raise urllib.error.URLError(ConnectionRefusedError("refused"))

        with mock.patch("xhm_core.urllib.request.urlopen", side_effect=fake_conn_refused):
            with self.assertRaises(RuntimeError):
                xhm_core.fetch_subscription("https://down.example.com/sub")
        self.assertEqual(len(calls), 1)

    def test_custom_store_replace_id_and_invalid_edit_preserves_existing(self):
        n1 = xhm_core.CustomConfigStore.add_node_from_link(
            "vless://11111111-1111-1111-1111-111111111111@a.example.com:443?security=none#First"
        )
        n2 = xhm_core.CustomConfigStore.add_node_from_link(
            "vless://22222222-2222-2222-2222-222222222222@b.example.com:443?security=none#Second"
        )
        self.assertIsNotNone(n1)
        self.assertIsNotNone(n2)

        # Invalid replacement link leaves existing list intact
        bad = xhm_core.CustomConfigStore.add_node_from_link("not-a-valid-link", replace_id=n1["id"])
        self.assertIsNone(bad)
        self.assertEqual([x["tag"] for x in xhm_core.CustomConfigStore.load_nodes()], ["Second", "First"])

        # Valid edit replaces target cleanly in its exact slot (index 1 here)
        updated = xhm_core.CustomConfigStore.add_node_from_link(
            "vless://99999999-9999-9999-9999-999999999999@a2.example.com:8443?security=none#Updated",
            replace_id=n1["id"],
        )
        self.assertIsNotNone(updated)
        loaded = xhm_core.CustomConfigStore.load_nodes()
        self.assertEqual([x["tag"] for x in loaded], ["Second", "Updated"])
        self.assertEqual(loaded[1]["server"], "a2.example.com")
        self.assertNotIn(n1["id"], [x["id"] for x in loaded])

    def test_custom_store_clear_all_preserves_subscriptions(self):
        xhm_core.CustomConfigStore.add_node_from_link(
            "vless://11111111-1111-1111-1111-111111111111@c.example.com:443?security=none#Custom1"
        )
        sub_body = b"vless://22222222-2222-2222-2222-222222222222@sub.example.com:443?security=none#SubNode1"
        with mock.patch("xhm_core.urllib.request.urlopen", return_value=_DummyHTTPResponse(sub_body)):
            cnt, _ = xhm_core.CustomConfigStore.add_subscription("https://s.example.com/1", name="SubOne")
        self.assertEqual(cnt, 1)

        xhm_core.CustomConfigStore.clear_all_nodes()
        remaining = xhm_core.load_all_nodes()
        self.assertEqual([n["tag"] for n in remaining], ["SubNode1"])
        self.assertFalse(remaining[0]["is_custom"])

    def test_subscription_add_update_preserve_ping_partial_failure_and_delete(self):
        sub1_url = "https://sub1.example.com/feed"
        sub2_url = "https://sub2.example.com/feed"
        n1_a = "vless://11111111-1111-1111-1111-111111111111@s1a.example.com:443?security=none#S1A"
        n1_b = "vless://22222222-2222-2222-2222-222222222222@s1b.example.com:443?security=none#S1B"
        n2_a = "vless://33333333-3333-3333-3333-333333333333@s2a.example.com:443?security=none#S2A"

        def mock_fetch(req, timeout=20, context=None):
            if req.full_url == sub1_url:
                return _DummyHTTPResponse((n1_a + "\n" + n1_b).encode())
            return _DummyHTTPResponse(n2_a.encode())

        with mock.patch("xhm_core.urllib.request.urlopen", side_effect=mock_fetch):
            xhm_core.CustomConfigStore.add_subscription(sub1_url)
            xhm_core.CustomConfigStore.add_subscription(sub2_url)

        subs = xhm_core.CustomConfigStore.load_subscriptions()
        self.assertEqual(len({s["name"] for s in subs}), 2)

        nodes = xhm_core.CustomConfigStore.load_nodes()
        for n in nodes:
            if n["tag"] == "S1A":
                n["ping"] = 42
        xhm_core.CustomConfigStore.save_nodes(nodes)

        def mock_update(req, timeout=20, context=None):
            if req.full_url == sub1_url:
                return _DummyHTTPResponse(n1_a.encode())
            raise urllib.error.URLError(ConnectionRefusedError("down"))

        with mock.patch("xhm_core.urllib.request.urlopen", side_effect=mock_update):
            cnt, msg = xhm_core.CustomConfigStore.update_all_subscriptions()

        self.assertEqual(cnt, 1)
        self.assertIn("failed", msg.lower())
        after = xhm_core.load_all_nodes()
        tags = {n["tag"]: n for n in after}
        self.assertIn("S1A", tags)
        self.assertNotIn("S1B", tags)
        self.assertIn("S2A", tags)
        self.assertEqual(tags["S1A"]["ping"], 42)

        self.assertTrue(xhm_core.CustomConfigStore.delete_subscription(sub1_url))
        final_tags = [n["tag"] for n in xhm_core.load_all_nodes()]
        self.assertEqual(final_tags, ["S2A"])

    def test_delete_subscription_node_stays_gone_after_update(self):
        sub_url = "https://sub-delete.example.com/feed"
        n_a = "vless://aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa@da.example.com:443?security=none#DelA"
        n_b = "vless://bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb@db.example.com:443?security=none#DelB"

        with mock.patch(
            "xhm_core.urllib.request.urlopen",
            return_value=_DummyHTTPResponse((n_a + "\n" + n_b).encode()),
        ):
            cnt, _ = xhm_core.CustomConfigStore.add_subscription(sub_url, name="DelSub")
        self.assertEqual(cnt, 2)

        nodes = xhm_core.load_all_nodes()
        target = next(n for n in nodes if n["tag"] == "DelA")
        self.assertFalse(target["is_custom"])
        self.assertTrue(
            xhm_core.CustomConfigStore.delete_node(
                target["server"], int(target["port"]), target["type"], node_id=target["id"]
            )
        )

        after_delete = {n["tag"] for n in xhm_core.load_all_nodes()}
        self.assertEqual(after_delete, {"DelB"})

        subs = xhm_core.CustomConfigStore.load_subscriptions()
        self.assertEqual(len(subs), 1)
        self.assertIn(target["id"], subs[0].get("excluded_ids") or [])
        self.assertEqual(subs[0].get("count"), 1)

        with mock.patch(
            "xhm_core.urllib.request.urlopen",
            return_value=_DummyHTTPResponse((n_a + "\n" + n_b).encode()),
        ):
            synced, _ = xhm_core.CustomConfigStore.update_all_subscriptions()

        self.assertEqual(synced, 1)
        after_update = {n["tag"] for n in xhm_core.load_all_nodes()}
        self.assertEqual(after_update, {"DelB"})
        self.assertEqual(xhm_core.CustomConfigStore.load_subscriptions()[0].get("count"), 1)

    def test_subscription_userinfo_headers_and_single_sub_refresh(self):
        # 1. Parser checks
        ui = xhm_core.parse_subscription_userinfo("upload=1073741824; download=2147483648; total=10737418240; expire=1900000000")
        self.assertIsNotNone(ui)
        self.assertEqual(ui["upload"], 1073741824)
        self.assertEqual(ui["download"], 2147483648)
        self.assertEqual(ui["used"], 3221225472)
        self.assertEqual(ui["total"], 10737418240)
        self.assertEqual(ui["remaining"], 7516192768)
        self.assertEqual(ui["expire"], 1900000000)

        ui_unlim = xhm_core.parse_subscription_userinfo("upload=100; download=400; total=0; expire=0")
        self.assertEqual(ui_unlim["used"], 500)
        self.assertEqual(ui_unlim["total"], 0)
        self.assertEqual(ui_unlim["remaining"], 0)
        self.assertIsNone(xhm_core.parse_subscription_userinfo(""))

        b64_title = base64.b64encode("پنل پرسرعت".encode("utf-8")).decode("ascii")
        self.assertEqual(xhm_core.parse_profile_title_header(f"base64:{b64_title}"), "پنل پرسرعت")
        self.assertEqual(xhm_core.parse_profile_title_header("My Panel"), "My Panel")

        # 2. HTTP header capture during add_subscription + single-sub update_subscription
        sub_url = "https://panel.example.com/sub/abc"
        n1 = "vless://11111111-1111-1111-1111-111111111111@p1.example.com:443?security=none#P1"
        n2 = "vless://22222222-2222-2222-2222-222222222222@p2.example.com:443?security=none#P2"

        resp1 = _DummyHTTPResponse(
            n1.encode("utf-8"),
            headers={
                "Subscription-Userinfo": "upload=1000; download=2000; total=10000; expire=1900000000",
                "Profile-Title": f"base64:{b64_title}",
                "Profile-Update-Interval": "12",
            },
        )
        with mock.patch("xhm_core.urllib.request.urlopen", return_value=resp1):
            cnt, _ = xhm_core.CustomConfigStore.add_subscription(sub_url)
        self.assertEqual(cnt, 1)
        subs1 = xhm_core.CustomConfigStore.load_subscriptions()
        self.assertEqual(subs1[0]["name"], "پنل پرسرعت")
        self.assertEqual(subs1[0]["userinfo"]["used"], 3000)
        self.assertEqual(subs1[0]["userinfo"]["remaining"], 7000)
        self.assertEqual(subs1[0]["update_interval_hours"], 12)

        # Single refresh updates both nodes and quota header
        resp2 = _DummyHTTPResponse(
            (n1 + "\n" + n2).encode("utf-8"),
            headers={"Subscription-Userinfo": "upload=1500; download=3500; total=10000; expire=1900000000"},
        )
        with mock.patch("xhm_core.urllib.request.urlopen", return_value=resp2):
            cnt2, msg2 = xhm_core.CustomConfigStore.update_subscription(sub_url)
        self.assertEqual(cnt2, 2)
        self.assertIn("2 active", msg2)
        subs2 = xhm_core.CustomConfigStore.load_subscriptions()
        self.assertEqual(subs2[0]["userinfo"]["used"], 5000)
        self.assertEqual(subs2[0]["userinfo"]["remaining"], 5000)
        self.assertEqual(subs2[0]["count"], 2)


class TestConfigBuildersAndCoreSchemas(_IsolatedXhmTestCase):
    def test_singbox_to_xray_non_tls_port_443_and_transports(self):
        vless_plain = xhm_core.parse_proxy_link(
            "vless://11111111-1111-1111-1111-111111111111@plain443.example.com:443"
            "?security=none&encryption=none&type=httpupgrade&path=%2Fhu&host=h.example.com#Plain443"
        )
        ob = xhm_core.singbox_to_xray_outbound(vless_plain)
        self.assertEqual(ob["streamSettings"]["security"], "none")
        self.assertEqual(ob["streamSettings"]["network"], "httpupgrade")
        self.assertEqual(ob["streamSettings"]["httpupgradeSettings"]["host"], "h.example.com")
        self.assertEqual(ob["settings"]["vnext"][0]["users"][0]["encryption"], "none")

        socks = xhm_core.parse_proxy_link("socks5://bob:sec@socks.example.com:1080#Socks")
        sob = xhm_core.singbox_to_xray_outbound(socks)
        self.assertEqual(sob["protocol"], "socks")
        self.assertEqual(sob["settings"]["servers"][0]["users"][0]["user"], "bob")

        h2_raw = {
            "type": "vless",
            "tag": "H2Node",
            "server": "h2.example.com",
            "server_port": 443,
            "uuid": "11111111-1111-1111-1111-111111111111",
            "tls": {"enabled": True, "server_name": "h2.example.com"},
            "transport": {"type": "h2", "host": ["cdn.example.com"], "path": "/h2p"},
        }
        h2_ob = xhm_core.singbox_to_xray_outbound(h2_raw)
        self.assertEqual(h2_ob["streamSettings"]["network"], "xhttp")
        self.assertEqual(h2_ob["streamSettings"]["xhttpSettings"]["host"], "cdn.example.com")
        self.assertEqual(h2_ob["streamSettings"]["xhttpSettings"]["path"], "/h2p")

    def test_build_xray_config_no_dns_leak_and_validates_with_xray_binary(self):
        sample_links = [
            "vless://11111111-1111-1111-1111-111111111111@v1.example.com:443?security=reality&sni=google.com&pbk=7p5vM2m2S6c4B3R1L8T9w2N5q0F3k6V1j4X7y8Z2cDA&sid=ab12&fp=chrome&type=tcp#R1",
            "vless://22222222-2222-2222-2222-222222222222@v2.example.com:443?security=tls&sni=v2.example.com&type=xhttp&path=%2Fx&host=x.example.com&mode=auto#X1",
            "vless://33333333-3333-3333-3333-333333333333@10.0.0.5:443?security=none&type=xhttp&path=%2Fx&host=x.local&mode=auto#XPlainLocal",
            "trojan://pass@t1.example.com:443?security=tls&sni=t1.example.com&type=ws&path=%2Ftws#T1",
            "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@198.51.100.10:8388#SS1",
            "socks5://alice:pass@198.51.100.11:1080#Socks1",
        ]
        with mock.patch("xhm_core.get_physical_interface", return_value=("192.0.2.10", None)):
            for idx, link in enumerate(sample_links):
                raw_ob = xhm_core.parse_proxy_link(link)
                ob = xhm_core.singbox_to_xray_outbound(raw_ob)
                cfg = xhm_core.build_xray_config(ob, proxy_port=39850, api_port=39852)

                for rule in cfg["routing"]["rules"]:
                    self.assertNotEqual(str(rule.get("port", "")), "53")
                self.assertEqual(cfg["dns"]["servers"][0]["domains"], ["localhost"])
                self.assertIn("0", cfg["policy"]["levels"])
                for ib in cfg["inbounds"]:
                    if ib["tag"] in ("mixed", "http-in"):
                        self.assertTrue(ib["sniffing"]["enabled"])

                if os.path.exists(xhm_core.XRAY_BIN):
                    cfg_path = os.path.join(self._tmpdir.name, f"xray_{idx}.json")
                    with open(cfg_path, "w", encoding="utf-8") as f:
                        json.dump(cfg, f)
                    res = subprocess.run(
                        [xhm_core.XRAY_BIN, "run", "-test", "-c", cfg_path],
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    self.assertEqual(res.returncode, 0, f"xray -test failed for {link}: {res.stdout}\n{res.stderr}")

            ssh_ob = {
                "protocol": "socks",
                "tag": "ssh-tunnel",
                "settings": {"servers": [{"address": "127.0.0.1", "port": 10855}]},
            }
            ssh_cfg = xhm_core.build_xray_config(ssh_ob, proxy_port=39850, api_port=39852, allow_lan=True)
            self.assertEqual(ssh_cfg["policy"]["levels"]["0"]["connIdle"], 60)
            self.assertEqual(ssh_cfg["inbounds"][0]["listen"], "0.0.0.0")
            self.assertEqual(ssh_cfg["routing"]["domainStrategy"], "AsIs")
            self.assertIsNone(ssh_cfg["outbounds"][0].get("targetStrategy"))
            if os.path.exists(xhm_core.XRAY_BIN):
                ssh_path = os.path.join(self._tmpdir.name, "xray_ssh_lan.json")
                with open(ssh_path, "w", encoding="utf-8") as f:
                    json.dump(ssh_cfg, f)
                ssh_res = subprocess.run(
                    [xhm_core.XRAY_BIN, "run", "-test", "-c", ssh_path],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(ssh_res.returncode, 0, f"xray -test failed for ssh+lan: {ssh_res.stdout}\n{ssh_res.stderr}")

    def test_build_singbox_run_and_tun_configs_valid_schema(self):
        with mock.patch("xhm_core.get_physical_interface", return_value=("192.0.2.10", None)), \
             mock.patch("xhm_core._resolve_server_cidrs", return_value=["198.51.100.20/32"]):
            for link in (
                "hy2://pw@hy.example.com:443?sni=hy.example.com&obfs=salamander&obfs-password=ob#Hy2",
                "tuic://11111111-1111-1111-1111-111111111111:pw@tuic.example.com:443?sni=tuic.example.com&congestion_control=bbr#TUIC",
            ):
                raw_ob = xhm_core.parse_proxy_link(link)
                raw_ob["is_custom"] = True
                raw_ob["ping"] = 50
                raw_ob["link"] = link
                cfg = xhm_core.build_singbox_run_config(raw_ob, proxy_port=39850, api_port=39852)
                proxy_ob = cfg["outbounds"][0]
                for meta in ("is_custom", "ping", "link", "ssh_config_type"):
                    self.assertNotIn(meta, proxy_ob)
                self.assertEqual(cfg["dns"]["servers"][0]["type"], "https")

                if os.path.exists(xhm_core.SING_BOX_BIN):
                    cfg_path = os.path.join(self._tmpdir.name, f"sb_{raw_ob['type']}.json")
                    with open(cfg_path, "w", encoding="utf-8") as f:
                        json.dump(cfg, f)
                    res = subprocess.run(
                        [xhm_core.SING_BOX_BIN, "check", "-c", cfg_path],
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    self.assertEqual(res.returncode, 0, f"sing-box check failed: {res.stdout}\n{res.stderr}")

            with mock.patch("xhm_core._has_ipv6_enabled", return_value=True):
                tun_v6 = xhm_core.build_singbox_tun_config(39850, active_node={"server": "hy.example.com"})
                ib = tun_v6["inbounds"][0]
                self.assertIn("fdfe:dcba:9876::1/126", ib["address"])
                self.assertIn("::1/128", ib["route_exclude_address"])
                self.assertIn("fe80::/10", ib["route_exclude_address"])
                self.assertEqual(tun_v6["dns"]["servers"][0]["type"], "https")
                if os.path.exists(xhm_core.SING_BOX_BIN):
                    p = os.path.join(self._tmpdir.name, "tun_v6.json")
                    with open(p, "w", encoding="utf-8") as f:
                        json.dump(tun_v6, f)
                    res = subprocess.run([xhm_core.SING_BOX_BIN, "check", "-c", p], capture_output=True, text=True, timeout=10)
                    self.assertEqual(res.returncode, 0, f"sing-box check tun_v6 failed: {res.stdout}\n{res.stderr}")

            with mock.patch("xhm_core._has_ipv6_enabled", return_value=False):
                tun_v4 = xhm_core.build_singbox_tun_config(39850)
                self.assertEqual(tun_v4["inbounds"][0]["address"], ["172.19.0.1/30"])
                self.assertEqual(tun_v4["dns"]["strategy"], "ipv4_only")
                self.assertEqual(tun_v4["dns"]["servers"][1]["type"], "tcp")

            with mock.patch("xhm_core._has_ipv6_enabled", return_value=True):
                tun_ssh = xhm_core.build_singbox_tun_config(39850, active_node={"type": "ssh", "server": "ssh.example.com"})
                self.assertEqual(tun_ssh["inbounds"][0]["address"], ["172.19.0.1/30"])
                self.assertEqual(tun_ssh["dns"]["strategy"], "ipv4_only")
                self.assertEqual(tun_ssh["dns"]["servers"][0]["type"], "tcp")
                self.assertEqual(tun_ssh["dns"]["servers"][1]["type"], "tcp")
                if os.path.exists(xhm_core.SING_BOX_BIN):
                    p_ssh = os.path.join(self._tmpdir.name, "tun_ssh.json")
                    with open(p_ssh, "w", encoding="utf-8") as f:
                        json.dump(tun_ssh, f)
                    res = subprocess.run([xhm_core.SING_BOX_BIN, "check", "-c", p_ssh], capture_output=True, text=True, timeout=10)
                    self.assertEqual(res.returncode, 0, f"sing-box check tun_ssh failed: {res.stdout}\n{res.stderr}")

    def test_dns_hosts_config_and_core_builders(self):
        default_cfg = xhm_core.load_dns_hosts_config()
        self.assertFalse(default_cfg["enabled"])
        self.assertGreaterEqual(len(default_cfg["entries"]), 3)
        self.assertEqual(xhm_core.get_active_dns_hosts_map(), {})

        saved = xhm_core.save_dns_hosts_config({
            "enabled": True,
            "entries": [
                {"domain": "https://Gemini.Google.com/app", "target": "www.google.com", "enabled": True},
                {"domain": "api.example.com", "target": "142.251.150.119", "enabled": True},
                {"domain": "disabled.example.com", "target": "1.1.1.1", "enabled": False},
            ],
        })
        self.assertTrue(saved["enabled"])
        self.assertEqual(saved["entries"][0]["domain"], "gemini.google.com")
        active_map = xhm_core.get_active_dns_hosts_map()
        self.assertEqual(active_map, {
            "gemini.google.com": "www.google.com",
            "api.example.com": "142.251.150.119",
        })

        with self.assertRaises(ValueError):
            xhm_core.save_dns_hosts_config({
                "enabled": True,
                "entries": [{"domain": "same.example.com", "target": "same.example.com", "enabled": True}],
            })
        with self.assertRaises(ValueError):
            xhm_core.save_dns_hosts_config({
                "enabled": True,
                "entries": [{"domain": "bad host!", "target": "1.1.1.1", "enabled": True}],
            })

        vless_raw = xhm_core.parse_proxy_link(
            "vless://11111111-1111-1111-1111-111111111111@vless.example.com:443?security=tls&sni=vless.example.com#V"
        )
        xray_ob = xhm_core.singbox_to_xray_outbound(vless_raw)
        xray_cfg = xhm_core.build_xray_config(xray_ob, proxy_port=39850, api_port=39852)
        self.assertEqual(xray_cfg["dns"].get("hosts"), active_map)
        self.assertEqual(xray_cfg["outbounds"][0].get("targetStrategy"), "UseIPv4")
        if os.path.exists(xhm_core.XRAY_BIN):
            cfg_path = os.path.join(self._tmpdir.name, "xray_hosts.json")
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(xray_cfg, f)
            res = subprocess.run([xhm_core.XRAY_BIN, "run", "-test", "-c", cfg_path], capture_output=True, text=True, timeout=10)
            self.assertEqual(res.returncode, 0, f"xray -test failed: {res.stdout}\n{res.stderr}")

        hy2_raw = xhm_core.parse_proxy_link("hy2://pass@hy.example.com:443?sni=hy.example.com#HY")
        sb_cfg = xhm_core.build_singbox_run_config(hy2_raw, proxy_port=39850, api_port=39852)
        self.assertEqual(sb_cfg["dns"]["servers"][0]["type"], "hosts")
        self.assertEqual(sb_cfg["dns"]["servers"][0]["predefined"], {"api.example.com": "142.251.150.119"})
        if os.path.exists(xhm_core.SING_BOX_BIN):
            sb_path = os.path.join(self._tmpdir.name, "sb_hosts.json")
            with open(sb_path, "w", encoding="utf-8") as f:
                json.dump(sb_cfg, f)
            res = subprocess.run([xhm_core.SING_BOX_BIN, "check", "-c", sb_path], capture_output=True, text=True, timeout=10)
            self.assertEqual(res.returncode, 0, f"sing-box check failed: {res.stdout}\n{res.stderr}")

    def test_direct_bypass_config_normalization_and_core_builders(self):
        default_cfg = xhm_core.load_direct_bypass_config()
        self.assertFalse(default_cfg["enabled"])
        self.assertEqual(default_cfg["entries"], [])
        self.assertEqual(default_cfg["domains"], [])
        self.assertEqual(default_cfg["ips"], [])
        self.assertEqual(default_cfg["proxy_domains"], [])
        self.assertEqual(default_cfg["proxy_ips"], [])

        for bad in ("not a domain!", "ir", "192.168.1.999", "*.bad domain"):
            with self.assertRaises(ValueError):
                xhm_core.normalize_direct_bypass_config({"enabled": True, "rules": [bad]})
        with self.assertRaises(ValueError):
            xhm_core.normalize_direct_bypass_config({
                "enabled": True,
                "entries": [{"pattern": ".ir", "action": "block", "enabled": True}],
            })
        with self.assertRaises(ValueError):
            xhm_core._parse_direct_bypass_token("")

        saved = xhm_core.save_direct_bypass_config({
            "enabled": True,
            "entries": [
                {"pattern": ".ir", "action": "direct", "enabled": True},
                {"pattern": "https://Special.ir/login", "action": "proxy", "enabled": True},
                {"pattern": "https://Digikala.com/path", "action": "direct", "enabled": True},
                {"pattern": "185.143.234.0/24", "action": "direct", "enabled": True},
                {"pattern": "185.143.234.5", "action": "proxy", "enabled": True},
                {"pattern": "disabled.com", "action": "direct", "enabled": False},
            ],
        })
        self.assertTrue(saved["enabled"])
        self.assertEqual(saved["domains"], [".ir", "digikala.com"])
        self.assertEqual(saved["ips"], ["185.143.234.0/24"])
        self.assertEqual(saved["proxy_domains"], ["special.ir"])
        self.assertEqual(saved["proxy_ips"], ["185.143.234.5/32"])
        self.assertNotIn("disabled.com", saved["domains"])

        xray_ob = xhm_core.singbox_to_xray_outbound(
            xhm_core.parse_proxy_link("vless://11111111-1111-1111-1111-111111111111@v1.example.com:443?security=tls&sni=v1.example.com#V1")
        )
        with mock.patch("xhm_core.get_physical_interface", return_value=("192.0.2.10", None)), \
             mock.patch("xhm_core._resolve_server_cidrs", return_value=["198.51.100.20/32"]), \
             mock.patch("xhm_core._has_ipv6_enabled", return_value=False):
            xray_cfg = xhm_core.build_xray_config(xray_ob, proxy_port=39850, api_port=39852)
            # Proxy DNS exception must precede local ISP DNS when direct + proxy domains coexist
            self.assertEqual(xray_cfg["dns"]["servers"][0]["domains"], ["domain:special.ir"])
            self.assertEqual(
                xray_cfg["dns"]["servers"][1]["domains"],
                ["domain:.ir", "domain:digikala.com", "localhost"],
            )
            rr = xray_cfg["routing"]["rules"]
            idx_proxy_dom = next(i for i, r in enumerate(rr) if r.get("domain") == ["domain:special.ir"] and r.get("outboundTag") == "V1")
            idx_direct_dom = next(i for i, r in enumerate(rr) if r.get("outboundTag") == "direct" and "domain" in r)
            idx_proxy_ip = next(i for i, r in enumerate(rr) if r.get("ip") == ["185.143.234.5/32"] and r.get("outboundTag") == "V1")
            idx_direct_ip = next(i for i, r in enumerate(rr) if r.get("ip") == ["185.143.234.0/24"] and r.get("outboundTag") == "direct")
            self.assertLess(idx_proxy_dom, idx_direct_dom)
            self.assertLess(idx_proxy_ip, idx_direct_ip)
            self.assertEqual(rr[idx_direct_dom]["domain"], ["domain:.ir", "domain:digikala.com", "localhost"])
            if os.path.exists(xhm_core.XRAY_BIN):
                xp = os.path.join(self._tmpdir.name, "xray_bypass.json")
                with open(xp, "w", encoding="utf-8") as f:
                    json.dump(xray_cfg, f)
                res = subprocess.run([xhm_core.XRAY_BIN, "run", "-test", "-c", xp], capture_output=True, text=True, timeout=10)
                self.assertEqual(res.returncode, 0, f"xray -test failed: {res.stdout}\n{res.stderr}")

            hy2_raw = xhm_core.parse_proxy_link("hy2://pass@hy.example.com:443?sni=hy.example.com#HY")
            sb_cfg = xhm_core.build_singbox_run_config(hy2_raw, proxy_port=39850, api_port=39852)
            expected_suffixes = [".ir", "digikala.com", "localhost", ".local", "local"]
            self.assertEqual(sb_cfg["dns"]["rules"][-2], {"domain_suffix": ["special.ir"], "server": "dns-remote"})
            self.assertEqual(sb_cfg["dns"]["rules"][-1], {"domain_suffix": expected_suffixes, "server": "dns-direct"})
            sb_rr = sb_cfg["route"]["rules"]
            self.assertLess(
                sb_rr.index({"domain_suffix": ["special.ir"], "outbound": "HY"}),
                sb_rr.index({"domain_suffix": expected_suffixes, "outbound": "direct"}),
            )
            self.assertLess(
                sb_rr.index({"ip_cidr": ["185.143.234.5/32"], "outbound": "HY"}),
                sb_rr.index({"ip_cidr": ["185.143.234.0/24"], "outbound": "direct"}),
            )
            if os.path.exists(xhm_core.SING_BOX_BIN):
                sbp = os.path.join(self._tmpdir.name, "sb_bypass.json")
                with open(sbp, "w", encoding="utf-8") as f:
                    json.dump(sb_cfg, f)
                res = subprocess.run([xhm_core.SING_BOX_BIN, "check", "-c", sbp], capture_output=True, text=True, timeout=10)
                self.assertEqual(res.returncode, 0, f"sing-box check failed: {res.stdout}\n{res.stderr}")

            tun_cfg = xhm_core.build_singbox_tun_config(39850, active_node={"server": "hy.example.com"})
            self.assertEqual(tun_cfg["dns"]["rules"][0], {"domain_suffix": ["special.ir"], "server": "dns-remote"})
            self.assertEqual(tun_cfg["dns"]["rules"][1], {"domain_suffix": expected_suffixes, "server": "dns-direct"})
            tun_rr = tun_cfg["route"]["rules"]
            self.assertLess(
                tun_rr.index({"domain_suffix": ["special.ir"], "outbound": "xhm-socks"}),
                tun_rr.index({"domain_suffix": expected_suffixes, "outbound": "direct"}),
            )
            self.assertLess(
                tun_rr.index({"ip_cidr": ["185.143.234.5/32"], "outbound": "xhm-socks"}),
                tun_rr.index({"ip_cidr": ["185.143.234.0/24"], "outbound": "direct"}),
            )
            # Overlapping CIDR (185.143.234.0/24) must NOT be excluded from TUN so 185.143.234.5 still enters TUN
            self.assertNotIn("185.143.234.0/24", tun_cfg["inbounds"][0]["route_exclude_address"])
            if os.path.exists(xhm_core.SING_BOX_BIN):
                tunp = os.path.join(self._tmpdir.name, "tun_bypass.json")
                with open(tunp, "w", encoding="utf-8") as f:
                    json.dump(tun_cfg, f)
                res = subprocess.run([xhm_core.SING_BOX_BIN, "check", "-c", tunp], capture_output=True, text=True, timeout=10)
                self.assertEqual(res.returncode, 0, f"sing-box tun check failed: {res.stdout}\n{res.stderr}")

            # Disabled state must preserve entries on disk while omitting rules from generated configs
            disabled = xhm_core.save_direct_bypass_config({"enabled": False})
            self.assertFalse(disabled["enabled"])
            self.assertEqual(disabled["domains"], [".ir", "digikala.com"])
            self.assertEqual(disabled["proxy_domains"], ["special.ir"])
            self.assertEqual(xhm_core.get_active_direct_bypass(), ([], []))
            xray_off = xhm_core.build_xray_config(xray_ob, proxy_port=39850, api_port=39852)
            self.assertEqual(xray_off["dns"]["servers"][0]["domains"], ["localhost"])
            sb_off = xhm_core.build_singbox_run_config(hy2_raw, proxy_port=39850, api_port=39852)
            self.assertEqual(sb_off["dns"]["rules"][-1]["domain_suffix"], ["localhost", ".local", "local"])
            tun_off = xhm_core.build_singbox_tun_config(39850)
            self.assertEqual(tun_off["dns"]["rules"][0]["domain_suffix"], ["localhost", ".local", "local"])

    def test_direct_bypass_os_proxy_and_env_formatters(self):
        import xhm_win

        cfg = {
            "enabled": True,
            "entries": [
                {"pattern": ".ir", "action": "direct", "enabled": True},
                {"pattern": "special.ir", "action": "proxy", "enabled": True},
                {"pattern": "digikala.com", "action": "direct", "enabled": True},
                {"pattern": "185.143.234.0/24", "action": "direct", "enabled": True},
                {"pattern": "1.2.3.4", "action": "direct", "enabled": True},
                {"pattern": "185.143.234.5", "action": "proxy", "enabled": True},
            ],
        }
        no_proxy = xhm_core.build_no_proxy_string(cfg)
        # .ir & 185.143.234.0/24 are shadowed by proxy rules so browsers send them through XHM for per-domain routing
        self.assertNotIn(",.ir", no_proxy)
        self.assertNotIn("185.143.234.0/24", no_proxy)
        self.assertIn("digikala.com", no_proxy)
        self.assertIn(",1.2.3.4", no_proxy)

        gnome_hosts = xhm_core.build_gnome_ignore_hosts(cfg)
        self.assertNotIn("'*.ir'", gnome_hosts)
        self.assertIn("'digikala.com'", gnome_hosts)
        self.assertIn("'*.digikala.com'", gnome_hosts)
        self.assertIn("'1.2.3.4'", gnome_hosts)

        win_bypass = xhm_core.build_windows_bypass_list(cfg)
        self.assertNotIn("*.ir", win_bypass)
        self.assertIn("digikala.com;*.digikala.com", win_bypass)
        self.assertIn("1.2.3.4;<local>", win_bypass)

        disabled_cfg = {"enabled": False, "domains": [".ir"], "ips": ["1.2.3.4/32"]}
        self.assertEqual(xhm_core.build_no_proxy_string(disabled_cfg), xhm_core.STANDARD_NO_PROXY)
        self.assertNotIn("*.ir", xhm_core.build_gnome_ignore_hosts(disabled_cfg))
        self.assertEqual(xhm_core.build_windows_bypass_list(disabled_cfg), xhm_win.WINDOWS_BYPASS_LIST)

        store = {}

        class _FakeKey:
            def __enter__(self): return self
            def __exit__(self, *args): return False

        class _FakeWinReg:
            HKEY_CURRENT_USER = object()
            KEY_READ = 1
            REG_DWORD = 4
            REG_SZ = 1
            @staticmethod
            def OpenKey(*args, **kwargs): raise FileNotFoundError()
            @staticmethod
            def CreateKey(*args, **kwargs): return _FakeKey()
            @staticmethod
            def SetValueEx(_key, name, _res, _typ, value): store[name] = value

        fake_ctypes = types.SimpleNamespace(
            windll=types.SimpleNamespace(
                wininet=types.SimpleNamespace(InternetSetOptionW=mock.MagicMock())
            )
        )
        ok = xhm_win.set_windows_proxy(
            True,
            socks_port=39850,
            http_port=39851,
            saved_proxy_file=os.path.join(self._tmpdir.name, "saved_win.json"),
            bypass_list=win_bypass,
            winreg_mod=_FakeWinReg,
            ctypes_mod=fake_ctypes,
        )
        self.assertTrue(ok)
        self.assertEqual(store["ProxyOverride"], win_bypass)

    def test_proxy_chain_config_normalize_save_and_validation(self):
        default_cfg = xhm_core.load_proxy_chain_config()
        self.assertFalse(default_cfg["enabled"])
        self.assertEqual(default_cfg["mode"], "split")
        self.assertIn("gemini.google.com", default_cfg["domains"])

        with self.assertRaises(ValueError):
            xhm_core.normalize_proxy_chain_config({"enabled": True, "exit_node_id": "", "domains": ["gemini.google.com"]})

        with self.assertRaises(ValueError):
            xhm_core.normalize_proxy_chain_config({"enabled": True, "mode": "split", "exit_node_id": "abc", "domains": []})

        with self.assertRaises(ValueError):
            xhm_core.normalize_proxy_chain_config({"enabled": False, "exit_node_id": "abc", "domains": ["bad domain"]})

        saved = xhm_core.save_proxy_chain_config({
            "enabled": True,
            "mode": "split",
            "exit_node_id": "exit123",
            "exit_node_tag": "NL-VLESS",
            "domains": ["HTTPS://Gemini.Google.com/app", "gemini.google.com", "aistudio.google.com:443"],
        })
        self.assertTrue(saved["enabled"])
        self.assertEqual(saved["domains"], ["gemini.google.com", "aistudio.google.com"])
        self.assertEqual(xhm_core.load_proxy_chain_config()["exit_node_tag"], "NL-VLESS")

    def test_proxy_chain_compatibility_rules(self):
        ssh_node = _wrap_node("ssh://user:pass@1.2.3.4:2053#MySSH")
        vless_node = _wrap_node("vless://11111111-1111-1111-1111-111111111111@exit.example.com:443?security=tls&sni=exit.example.com#NL-VLESS")
        hy2_node = _wrap_node("hysteria2://secret@hy.example.com:443?sni=hy.example.com#Hy2")

        self.assertFalse(xhm_core.check_chain_compatibility(ssh_node, ssh_node)[0])
        self.assertFalse(xhm_core.check_chain_compatibility(vless_node, ssh_node)[0])
        self.assertFalse(xhm_core.check_chain_compatibility(ssh_node, hy2_node)[0])
        self.assertTrue(xhm_core.check_chain_compatibility(ssh_node, vless_node)[0])
        self.assertTrue(xhm_core.check_chain_compatibility(hy2_node, vless_node)[0])
        self.assertTrue(xhm_core.check_chain_compatibility(vless_node, vless_node) == (False, "Primary node and 2nd-hop Exit Node cannot be the same server."))

    def test_build_xray_config_proxy_chain_split_full_and_ssh_tcp_dns(self):
        ssh_ob = {"protocol": "socks", "tag": "ssh-tunnel", "settings": {"servers": [{"address": "127.0.0.1", "port": 10855}]}}
        vless_node = _wrap_node("vless://11111111-1111-1111-1111-111111111111@exit.example.com:443?security=tls&sni=exit.example.com#NL-VLESS")
        exit_ob = xhm_core.singbox_to_xray_outbound(vless_node["raw"])

        split_cfg = xhm_core.build_xray_config(
            ssh_ob,
            39850,
            39852,
            dns_hosts={},
            chain_exit={"outbound": exit_ob, "mode": "split", "domains": ["gemini.google.com", "aistudio.google.com"]},
        )
        # SSH tunnels must use tcp:// DNS to avoid idle HTTP/2 DoH stalls
        self.assertIn("tcp://1.1.1.1", split_cfg["dns"]["servers"])
        self.assertIn("tcp://8.8.8.8", split_cfg["dns"]["servers"])
        chain_obs = [ob for ob in split_cfg["outbounds"] if ob.get("tag") == "chain-exit"]
        self.assertEqual(len(chain_obs), 1)
        self.assertEqual(chain_obs[0]["streamSettings"]["sockopt"]["dialerProxy"], "ssh-tunnel")
        self.assertNotIn("interface", chain_obs[0]["streamSettings"]["sockopt"])
        split_rule = split_cfg["routing"]["rules"][-1]
        self.assertEqual(split_rule["outboundTag"], "chain-exit")
        self.assertEqual(split_rule["domain"], ["domain:gemini.google.com", "domain:aistudio.google.com"])

        full_cfg = xhm_core.build_xray_config(
            ssh_ob,
            39850,
            39852,
            dns_hosts={},
            chain_exit={"outbound": exit_ob, "mode": "full", "domains": []},
        )
        self.assertEqual(full_cfg["outbounds"][0]["tag"], "ssh-tunnel")
        self.assertEqual(full_cfg["routing"]["rules"][-2], {"type": "field", "domain": ["full:exit.example.com"], "outboundTag": "ssh-tunnel"})
        self.assertEqual(full_cfg["routing"]["rules"][-1], {"type": "field", "network": "tcp,udp", "outboundTag": "chain-exit"})

        if os.path.exists(xhm_core.XRAY_BIN):
            for idx, cfg in enumerate((split_cfg, full_cfg)):
                p = os.path.join(self._tmpdir.name, f"xray_chain_{idx}.json")
                with open(p, "w", encoding="utf-8") as f:
                    json.dump(cfg, f)
                res = subprocess.run([xhm_core.XRAY_BIN, "run", "-test", "-c", p], capture_output=True, text=True, timeout=10)
                self.assertEqual(res.returncode, 0, f"xray -test failed: {res.stdout}\n{res.stderr}")

    def test_build_singbox_config_proxy_chain_split_and_full(self):
        hy2_node = _wrap_node("hysteria2://secret@hy.example.com:443?sni=hy.example.com#PrimaryHy2")
        vless_node = _wrap_node("vless://11111111-1111-1111-1111-111111111111@exit.example.com:443?security=tls&sni=exit.example.com#NL-VLESS")

        sb_split = xhm_core.build_singbox_run_config(
            hy2_node["raw"],
            39860,
            39862,
            dns_hosts={},
            chain_exit={"raw": vless_node["raw"], "mode": "split", "domains": ["gemini.google.com"]},
        )
        chain_obs = [ob for ob in sb_split["outbounds"] if ob.get("tag") == "chain-exit"]
        self.assertEqual(len(chain_obs), 1)
        self.assertEqual(chain_obs[0]["detour"], "PrimaryHy2")
        self.assertNotIn("bind_interface", chain_obs[0])
        self.assertEqual(sb_split["route"]["final"], "PrimaryHy2")
        self.assertEqual(sb_split["route"]["rules"][-1], {"domain_suffix": ["gemini.google.com"], "outbound": "chain-exit"})

        sb_full = xhm_core.build_singbox_run_config(
            hy2_node["raw"],
            39860,
            39862,
            dns_hosts={},
            chain_exit={"raw": vless_node["raw"], "mode": "full", "domains": []},
        )
        self.assertEqual(sb_full["route"]["final"], "chain-exit")

        if os.path.exists(xhm_core.SING_BOX_BIN):
            for idx, cfg in enumerate((sb_split, sb_full)):
                p = os.path.join(self._tmpdir.name, f"sb_chain_{idx}.json")
                with open(p, "w", encoding="utf-8") as f:
                    json.dump(cfg, f)
                res = subprocess.run([xhm_core.SING_BOX_BIN, "check", "-c", p], capture_output=True, text=True, timeout=10)
                self.assertEqual(res.returncode, 0, f"sing-box check failed: {res.stdout}\n{res.stderr}")

        # Domestic .ir relay exit nodes must dial direct instead of looping back through ssh-tunnel / primary
        ir_relay = _wrap_node("vmess://" + base64.b64encode(json.dumps({"v": "2", "ps": "IR-Relay", "add": "relay.example.ir", "port": 15443, "id": "11111111-1111-1111-1111-111111111111", "aid": 0, "net": "tcp", "type": "none"}).encode()).decode())
        ssh_ob = {"protocol": "socks", "tag": "ssh-tunnel", "settings": {"servers": [{"address": "127.0.0.1", "port": 10855}]}}
        ir_xray = xhm_core.build_xray_config(
            ssh_ob,
            39864,
            39866,
            dns_hosts={},
            chain_exit={"outbound": xhm_core.singbox_to_xray_outbound(ir_relay["raw"]), "mode": "split", "domains": ["gemini.google.com"]},
        )
        ir_xray_obs = [ob for ob in ir_xray["outbounds"] if ob.get("tag") == "chain-exit"]
        self.assertEqual(ir_xray_obs[0]["streamSettings"]["sockopt"]["dialerProxy"], "direct")

        ir_sb = xhm_core.build_singbox_run_config(
            hy2_node["raw"],
            39868,
            39870,
            dns_hosts={},
            chain_exit={"raw": ir_relay["raw"], "mode": "split", "domains": ["gemini.google.com"]},
        )
        ir_sb_obs = [ob for ob in ir_sb["outbounds"] if ob.get("tag") == "chain-exit"]
        self.assertEqual(ir_sb_obs[0]["detour"], "direct")

        insecure_vless = _wrap_node("vless://11111111-1111-1111-1111-111111111111@public.example.com:443?security=none#InsecureVLESS")
        self.assertFalse(xhm_core._is_xray_chain_candidate_valid(insecure_vless))
        self.assertTrue(xhm_core._is_xray_chain_candidate_valid(vless_node))

        # Country-agnostic Exit Dial Mode (auto / direct / chained)
        cfg_def = xhm_core.normalize_proxy_chain_config({"enabled": True, "exit_node_id": "id1", "domains": ["gemini.google.com"]})
        self.assertEqual(cfg_def["exit_dial"], "auto")
        cfg_dir = xhm_core.normalize_proxy_chain_config({"enabled": True, "exit_dial": "direct", "exit_node_id": "id1", "domains": ["gemini.google.com"]})
        self.assertEqual(cfg_dir["exit_dial"], "direct")
        cfg_chn = xhm_core.normalize_proxy_chain_config({"enabled": True, "exit_dial": "chained", "exit_node_id": "id1", "domains": ["gemini.google.com"]})
        self.assertEqual(cfg_chn["exit_dial"], "chained")
        with self.assertRaises(ValueError):
            xhm_core.normalize_proxy_chain_config({"exit_dial": "bogus"})

        raw_ip_local_relay = {"server": "93.184.216.34", "port": 15443, "ping": 12, "raw": {"server": "93.184.216.34", "server_port": 15443}}
        high_ping_foreign = {"server": "exit.example.com", "port": 443, "ping": 140, "raw": {"server": "exit.example.com", "server_port": 443}}
        ru_relay = {"server": "relay.example.ru", "port": 443, "ping": None, "raw": {"server": "relay.example.ru", "server_port": 443}}
        self.assertEqual(xhm_core.resolve_exit_dial_mode(raw_ip_local_relay, "auto"), "direct")
        self.assertEqual(xhm_core.resolve_exit_dial_mode(high_ping_foreign, "auto"), "chained")
        self.assertEqual(xhm_core.resolve_exit_dial_mode(ru_relay, "auto"), "direct")
        self.assertEqual(xhm_core.resolve_exit_dial_mode(high_ping_foreign, "direct"), "direct")
        self.assertEqual(xhm_core.resolve_exit_dial_mode(ir_relay, "chained"), "chained")

        # Explicit dial_mode overrides must govern builders regardless of domain TLD
        explicit_dir_xray = xhm_core.build_xray_config(
            ssh_ob, 39872, 39874, dns_hosts={},
            chain_exit={"outbound": xhm_core.singbox_to_xray_outbound(vless_node["raw"]), "mode": "split", "dial_mode": "direct", "domains": ["gemini.google.com"]},
        )
        self.assertEqual([ob for ob in explicit_dir_xray["outbounds"] if ob.get("tag") == "chain-exit"][0]["streamSettings"]["sockopt"]["dialerProxy"], "direct")

        explicit_chn_xray = xhm_core.build_xray_config(
            ssh_ob, 39876, 39878, dns_hosts={},
            chain_exit={"outbound": xhm_core.singbox_to_xray_outbound(ir_relay["raw"]), "mode": "split", "dial_mode": "chained", "domains": ["gemini.google.com"]},
        )
        self.assertEqual([ob for ob in explicit_chn_xray["outbounds"] if ob.get("tag") == "chain-exit"][0]["streamSettings"]["sockopt"]["dialerProxy"], "ssh-tunnel")

        explicit_dir_sb = xhm_core.build_singbox_run_config(
            hy2_node["raw"], 39880, 39882, dns_hosts={},
            chain_exit={"raw": vless_node["raw"], "mode": "split", "dial_mode": "direct", "domains": ["gemini.google.com"]},
        )
        self.assertEqual([ob for ob in explicit_dir_sb["outbounds"] if ob.get("tag") == "chain-exit"][0]["detour"], "direct")

        explicit_chn_sb = xhm_core.build_singbox_run_config(
            hy2_node["raw"], 39884, 39886, dns_hosts={},
            chain_exit={"raw": ir_relay["raw"], "mode": "split", "dial_mode": "chained", "domains": ["gemini.google.com"]},
        )
        self.assertEqual([ob for ob in explicit_chn_sb["outbounds"] if ob.get("tag") == "chain-exit"][0]["detour"], "PrimaryHy2")

        # test_chain_exit_node(..., dial_mode="auto") must fall back to direct if chained fails
        calls = []

        def fake_probe(_node, _port, d_choice, timeout=8.0):
            calls.append(d_choice)
            if d_choice == "chained":
                return {"reachable": False, "dial_used": "chained", "error": "timed out"}
            return {"reachable": True, "dial_used": "direct", "google_region": "Germany", "google_clean": True}

        with (
            mock.patch.object(xhm_core, "_is_executable", return_value=True),
            mock.patch.object(xhm_core, "resolve_exit_dial_mode", return_value="chained"),
            mock.patch.object(xhm_core, "_run_single_chain_probe", side_effect=fake_probe),
        ):
            probe_res = xhm_core.test_chain_exit_node(high_ping_foreign, 10850, dial_mode="auto")
            self.assertEqual(calls, ["chained", "direct"])
            self.assertTrue(probe_res["reachable"])
            self.assertEqual(probe_res["dial_used"], "direct")

    def test_scan_clean_exit_nodes_scope_filtering(self):
        primary = _wrap_node("ssh://user:pass@1.2.3.4:22#PrimarySSH")
        mine_node = _wrap_node("vless://11111111-1111-1111-1111-111111111111@my.example.com:443?security=tls&sni=my.example.com#MyExit")
        mine_node["profile"] = "Custom"
        comm_node = _wrap_node("vless://22222222-2222-2222-2222-222222222222@pub.example.com:443?security=tls&sni=pub.example.com#PubExit")
        comm_node["profile"] = "Community: VLESS (Filtered)"

        with (
            mock.patch.object(xhm_core, "_is_executable", return_value=True),
            mock.patch.object(xhm_core, "load_all_nodes", return_value=[comm_node]),
        ):
            res_mine = xhm_core.scan_clean_exit_nodes(primary, 39884, scope="mine")
            self.assertEqual(res_mine["tested"], 0)
            self.assertIn("My Servers", res_mine["message"])

        with (
            mock.patch.object(xhm_core, "_is_executable", return_value=True),
            mock.patch.object(xhm_core, "load_all_nodes", return_value=[mine_node]),
        ):
            res_comm = xhm_core.scan_clean_exit_nodes(primary, 39884, scope="community")
            self.assertEqual(res_comm["tested"], 0)
            self.assertIn("Community Free", res_comm["message"])

    def test_parse_google_country_and_clean_region_detection(self):
        iran_html = '<p><a>Country version:</a> Iran</p>'
        de_html = '<p><a role="button">Country version:</a> Germany</p>'
        self.assertEqual(xhm_core.parse_google_country_from_terms_html(iran_html), "Iran")
        self.assertFalse(xhm_core._is_google_region_clean("Iran"))
        self.assertEqual(xhm_core.parse_google_country_from_terms_html(de_html), "Germany")
        self.assertTrue(xhm_core._is_google_region_clean("Germany"))
        self.assertIsNone(xhm_core._is_google_region_clean(""))

        # Regression: Country version on policies.google.com/terms appears past 450 KB;
        # ensure _http_get_via_local_proxy reads past 256 KB and decompresses gzip.
        import gzip as _gzip
        large_html = ("<div>" + ("x" * 500000) + '<a role="button">Country version:</a> Netherlands</div>').encode("utf-8")
        gz_payload = _gzip.compress(large_html)

        class _FakeGzResp:
            status = 200
            headers = {"Content-Encoding": "gzip"}
            def __init__(self, payload):
                self._buf = payload
                self._pos = 0
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, n=-1):
                if n is None or n < 0:
                    chunk = self._buf[self._pos:]
                    self._pos = len(self._buf)
                    return chunk
                chunk = self._buf[self._pos:self._pos + n]
                self._pos += len(chunk)
                return chunk

        class _FakeOpener:
            def open(self, req, timeout=6.0):
                return _FakeGzResp(gz_payload)

        with mock.patch("xhm_core.urllib.request.build_opener", return_value=_FakeOpener()):
            code, body, _ = xhm_core._http_get_via_local_proxy(19851, "https://policies.google.com/terms?hl=en", timeout=4.0)
        self.assertEqual(code, 200)
        self.assertEqual(xhm_core.parse_google_country_from_terms_html(body), "Netherlands")


class TestEnvGnomeAndTrafficTracker(_IsolatedXhmTestCase):
    @unittest.skipIf(os.name == "nt", "POSIX shell proxy_env.sh test")
    def test_proxy_env_script_dynamic_ports_and_shell_syntax(self):
        xhm_core._write_proxy_env_script(True, 31234, 31235)
        with open(xhm_core.ENV_SCRIPT_FILE, "r", encoding="utf-8") as f:
            enabled_sh = f.read()
        self.assertIn("31234", enabled_sh)
        self.assertIn("31235", enabled_sh)
        self.assertNotIn("10808", enabled_sh)
        self.assertNotIn("10809", enabled_sh)
        self.assertIn('eval "_val=\\"\\${${_var}:-}\\""', enabled_sh)
        for shell_bin in ("bash", "sh"):
            if shutil.which(shell_bin):
                res = subprocess.run([shell_bin, "-n", xhm_core.ENV_SCRIPT_FILE], capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, f"{shell_bin} -n failed: {res.stderr}")

        xhm_core._write_proxy_env_script(False, 31234, 31235)
        with open(xhm_core.ENV_SCRIPT_FILE, "r", encoding="utf-8") as f:
            disabled_sh = f.read()
        self.assertIn("_xhm_clear_xhm_proxy", disabled_sh)
        for shell_bin in ("bash", "sh"):
            if shutil.which(shell_bin):
                res = subprocess.run([shell_bin, "-n", xhm_core.ENV_SCRIPT_FILE], capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, f"{shell_bin} -n failed on disable: {res.stderr}")
                # Execute inside a clean shell verifying XHM proxy var clears while foreign proxy survives
                cmd = (
                    f'export HTTP_PROXY="http://127.0.0.1:31235"; '
                    f'export ALL_PROXY="socks5://127.0.0.1:31234"; '
                    f'export https_proxy="http://10.0.0.1:8080"; '
                    f'. "{xhm_core.ENV_SCRIPT_FILE}"; '
                    f'[ -z "${{HTTP_PROXY:-}}" ] && [ -z "${{ALL_PROXY:-}}" ] && [ "${{https_proxy:-}}" = "http://10.0.0.1:8080" ]'
                )
                run_sh = subprocess.run([shell_bin, "-c", cmd], capture_output=True, text=True)
                self.assertEqual(run_sh.returncode, 0, f"{shell_bin} runtime clear failed: {run_sh.stderr}")

    @unittest.skipIf(os.name == "nt", "POSIX gsettings test")
    def test_set_gnome_proxy_restores_socks_only_and_handles_port_zero(self):
        prev_socks_only = {
            "mode": "manual",
            "http_host": "",
            "http_port": "0",
            "https_host": "",
            "https_port": "0",
            "socks_host": "10.10.0.5",
            "socks_port": "1080",
            "ignore_hosts": "['localhost', '127.0.0.0/8']",
        }
        calls = []

        def fake_subproc_run(cmd, *args, **kwargs):
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch("xhm_core.get_current_gnome_proxy", return_value=prev_socks_only), \
             mock.patch("xhm_core.is_port_in_use", side_effect=lambda p: int(p) == 1080), \
             mock.patch("xhm_core.subprocess.run", side_effect=fake_subproc_run):
            xhm_core.set_gnome_proxy(True, port=39850, http_port=39851)
            self.assertTrue(os.path.exists(xhm_core.SAVED_SYSTEM_PROXY_FILE))

            calls.clear()
            xhm_core.set_gnome_proxy(False, port=39850, http_port=39851)

        self.assertTrue(any(c[-2:] == ["host", "10.10.0.5"] for c in calls))
        self.assertTrue(any(c[-2:] == ["port", "1080"] for c in calls))
        self.assertFalse(os.path.exists(xhm_core.SAVED_SYSTEM_PROXY_FILE))

    @unittest.skipIf(os.name == "nt", "POSIX gsettings test")
    def test_get_gnome_proxy_state_scoped_to_xhm_ports(self):
        ext_proxy = {
            "mode": "manual",
            "http_host": "127.0.0.1",
            "http_port": "10809",
            "https_host": "127.0.0.1",
            "https_port": "10809",
            "socks_host": "127.0.0.1",
            "socks_port": "10808",
        }
        xhm_proxy = {
            "mode": "manual",
            "http_host": "127.0.0.1",
            "http_port": "39851",
            "https_host": "127.0.0.1",
            "https_port": "39851",
            "socks_host": "127.0.0.1",
            "socks_port": "39850",
        }
        with mock.patch("xhm_core.subprocess.run", return_value=subprocess.CompletedProcess(["gsettings"], 0, "'manual'\n", "")):
            with mock.patch("xhm_core.get_current_gnome_proxy", return_value=ext_proxy):
                self.assertTrue(xhm_core.get_gnome_proxy_state())
                self.assertFalse(xhm_core.get_gnome_proxy_state(39850))
                self.assertEqual(xhm_core.get_external_gnome_proxy_desc(39850), "127.0.0.1:10809")
            with mock.patch("xhm_core.get_current_gnome_proxy", return_value=xhm_proxy):
                self.assertTrue(xhm_core.get_gnome_proxy_state(39850))
                self.assertEqual(xhm_core.get_external_gnome_proxy_desc(39850), "")

    def test_traffic_tracker_end_session_invalid_month_latest_tag_and_reset(self):
        xhm_core.TrafficTracker.end_session(999, 100, 200)

        node = {"server": "tr.example.com", "port": 443, "type": "vless", "tag": "TagOld"}
        sid = xhm_core.TrafficTracker.start_session(node)
        xhm_core.TrafficTracker.record_traffic("tr.example.com:443:vless", "TagOld", 500, 300, session_id=sid)

        with xhm_core.TrafficTracker.db_session() as conn:
            conn.execute(
                "INSERT INTO traffic_hourly "
                "(timestamp_hour, year, month, day, hour, node_key, node_tag, down_bytes, up_bytes, total_bytes) "
                "VALUES ('9999-12-31 23', 9999, 12, 31, 23, 'tr.example.com:443:vless', 'TagNew', 10, 5, 15)"
            )

        nodes_info = xhm_core.TrafficTracker.get_nodes_traffic()
        self.assertEqual(nodes_info["map"]["tr.example.com:443:vless"]["node_tag"], "TagNew")

        daily = xhm_core.TrafficTracker.get_daily(month_str="not-a-month")
        self.assertIsInstance(daily, list)
        self.assertGreaterEqual(len(daily), 28)

        xhm_core.TrafficTracker.end_session(sid, 610, 355)
        self.assertTrue(xhm_core.TrafficTracker.reset_traffic())
        self.assertEqual(xhm_core.TrafficTracker.get_summary()["all_time"]["total_bytes"], 0)


class TestProxyManagerLifecycle(_IsolatedXhmTestCase):
    def _make_manager(self):
        with mock.patch("xhm_core.get_current_gnome_proxy", return_value={"mode": "none"}), \
             mock.patch("xhm_core.subprocess.run"):
            return xhm_core.ProxyManager(proxy_port=39850)

    def test_validate_node_before_stop_keeps_existing_connection_on_error(self):
        mgr = self._make_manager()
        old_proc = _FakePopenProc(alive=True)
        mgr.proc = old_proc
        mgr.connected = True
        mgr.active_node = _wrap_node(
            "vless://11111111-1111-1111-1111-111111111111@ok.example.com:443?security=none#OK"
        )
        mgr.status_msg = "Connected to OK"

        bad_node = {"server": "", "port": 0, "type": "unsupported_proto", "raw": {}}
        with mock.patch.object(mgr, "stop") as mock_stop, \
             mock.patch("xhm_core.subprocess.Popen") as mock_popen:
            ok = mgr.start(bad_node)

        self.assertFalse(ok)
        mock_stop.assert_not_called()
        mock_popen.assert_not_called()
        self.assertTrue(mgr.connected)
        self.assertEqual(mgr.active_node["tag"], "OK")

    def test_start_preserves_tun_across_switch_and_cleans_up_on_stop(self):
        mgr = self._make_manager()
        n1 = _wrap_node("vless://11111111-1111-1111-1111-111111111111@n1.example.com:443?security=none#N1")
        n2 = _wrap_node("vless://22222222-2222-2222-2222-222222222222@n2.example.com:443?security=none#N2")
        procs = []

        def fake_popen(*args, **kwargs):
            p = _FakePopenProc(alive=True)
            procs.append(p)
            return p

        tun_state = {"active": True}

        def fake_tun_detailed(enable, manager=None):
            tun_state["active"] = bool(enable)
            return True, f"TUN {enable}"

        fake_xray = os.path.join(self._tmpdir.name, "xray")
        with open(fake_xray, "w", encoding="utf-8") as f:
            f.write("#!/bin/sh\nexit 0\n")
        os.chmod(fake_xray, 0o755)

        with mock.patch("xhm_core.XRAY_BIN", fake_xray), \
             mock.patch("xhm_core.is_port_in_use", side_effect=lambda port: bool(procs)), \
             mock.patch("xhm_core.get_physical_interface", return_value=("192.0.2.10", None)), \
             mock.patch("xhm_core.subprocess.run", return_value=subprocess.CompletedProcess(["xray"], 0, "", "")), \
             mock.patch("xhm_core.subprocess.Popen", side_effect=fake_popen), \
             mock.patch("xhm_core.is_tun_active", side_effect=lambda: tun_state["active"]), \
             mock.patch("xhm_core.set_tun_mode_detailed", side_effect=fake_tun_detailed) as mock_tun, \
             mock.patch("xhm_core.set_gnome_proxy"), \
             mock.patch("xhm_core.get_current_gnome_proxy", return_value={"mode": "none"}), \
             mock.patch("xhm_core._revert_system_tun_dns"), \
             mock.patch.object(mgr, "verify_live_connectivity", return_value=True), \
             mock.patch.object(mgr, "_kill_pid_or_pgid"), \
             mock.patch.object(mgr, "_is_pid_alive", return_value=True):
            mgr.connected = True
            mgr.active_node = n1
            mgr.proc = _FakePopenProc(alive=True)
            ok = mgr.start(n2)

        self.assertTrue(ok)
        self.assertTrue(mgr.connected)
        self.assertEqual(mgr.active_node["tag"], "N2")
        self.assertIn(mock.call(True, manager=mgr), mock_tun.mock_calls)

        with mock.patch("xhm_core.is_tun_active", return_value=True), \
             mock.patch("xhm_core.set_tun_mode_detailed", return_value=(True, "stopped")) as mock_tun_off, \
             mock.patch("xhm_core.set_gnome_proxy"), \
             mock.patch("xhm_core.get_current_gnome_proxy", return_value={"mode": "manual", "http_port": "39851"}), \
             mock.patch("xhm_core._revert_system_tun_dns"), \
             mock.patch.object(mgr, "_read_core_counters", return_value=(400, 120)), \
             mock.patch.object(mgr, "_kill_pid_or_pgid"):
            mgr.stop()

        mock_tun_off.assert_called_once_with(False)
        self.assertFalse(mgr.connected)
        self.assertFalse(os.path.exists(xhm_core.STATE_FILE))
        self.assertEqual(xhm_core.TrafficTracker.get_summary()["all_time"]["down_bytes"], 400)

    def test_check_existing_recovers_unpolled_session_traffic(self):
        n1 = _wrap_node("vless://11111111-1111-1111-1111-111111111111@rec.example.com:443?security=none#Rec")
        sid = xhm_core.TrafficTracker.start_session(n1)
        xhm_core.TrafficTracker.record_traffic("rec.example.com:443:vless", "Rec", 1000, 500, session_id=sid)
        xhm_core._atomic_write_json(
            xhm_core.STATE_FILE,
            {
                "pid": 888888,
                "node": n1,
                "start_time": 1700000000,
                "proxy_port": 39850,
                "core": "Xray Core",
                "allow_lan": False,
                "system_proxy": True,
                "session_id": sid,
            },
        )
        with mock.patch.object(xhm_core.ProxyManager, "_is_pid_alive", return_value=True), \
             mock.patch.object(xhm_core.ProxyManager, "_read_core_counters", return_value=(1600, 750)):
            mgr = xhm_core.ProxyManager(proxy_port=39850)
            stats = mgr.query_traffic_stats()

        self.assertTrue(mgr.connected)
        self.assertEqual(mgr.session_down, 1600)
        self.assertEqual(mgr.session_up, 750)
        self.assertEqual(stats["down_bytes"], 1600)
        self.assertEqual(stats["up_bytes"], 750)

    def test_sync_with_external_state_adopts_and_handles_external_stop_without_reconnect(self):
        mgr = self._make_manager()
        n_cli = _wrap_node("vless://11111111-1111-1111-1111-111111111111@cli.example.com:443?security=none#CLI")
        xhm_core._atomic_write_json(
            xhm_core.STATE_FILE,
            {"pid": 777777, "node": n_cli, "start_time": 1700000000, "proxy_port": 39850, "core": "Xray Core"},
        )
        with mock.patch.object(mgr, "_is_pid_alive", return_value=True):
            mgr._sync_with_external_state()
        self.assertTrue(mgr.connected)
        self.assertEqual(mgr.active_node["tag"], "CLI")

        os.remove(xhm_core.STATE_FILE)
        with mock.patch.object(mgr, "_is_pid_alive", return_value=False), \
             mock.patch.object(mgr, "_trigger_auto_reconnect") as mock_reconn, \
             mock.patch.object(mgr, "stop") as mock_stop:
            stats = mgr.query_traffic_stats()

        mock_reconn.assert_not_called()
        mock_stop.assert_not_called()
        self.assertFalse(mgr.connected)
        self.assertTrue(mgr._manual_stop)
        self.assertEqual(stats["down_bytes"], 0)

    def test_set_tun_mode_rejects_unhealthy_proxy_path(self):
        with mock.patch("xhm_core.is_tun_supported", return_value=True), \
             mock.patch("xhm_core.has_external_tun", return_value=None), \
             mock.patch("xhm_core._find_active_proxy_context", return_value=(39850, {"tag": "N1", "server": "n1.example.com"})), \
             mock.patch("xhm_core.verify_http_proxy_live", return_value=False) as mock_live, \
             mock.patch("xhm_core.is_tun_active", return_value=False), \
             mock.patch("xhm_core.build_singbox_tun_config") as mock_build:
            ok, msg = xhm_core.set_tun_mode_detailed(True)

        self.assertFalse(ok)
        self.assertIn("not responding", msg.lower())
        mock_live.assert_called()
        mock_build.assert_not_called()

    def test_verify_tun_live_does_not_false_pass_when_curl_fails(self):
        with mock.patch("xhm_core.is_tun_active", return_value=True), \
             mock.patch("xhm_core.shutil.which", return_value="/usr/bin/curl"), \
             mock.patch("xhm_core.subprocess.run", return_value=subprocess.CompletedProcess(["curl"], 28, "", "timeout")), \
             mock.patch("xhm_core.verify_http_proxy_live", return_value=True) as mock_http_live:
            self.assertFalse(xhm_core.verify_tun_live(timeout=1.0))
            mock_http_live.assert_not_called()

    def test_prearmed_tun_starts_on_connect_and_stop_resists_db_error(self):
        mgr = self._make_manager()
        n1 = _wrap_node("vless://11111111-1111-1111-1111-111111111111@n1.example.com:443?security=none#N1")
        n2 = _wrap_node("vless://22222222-2222-2222-2222-222222222222@n2.example.com:443?security=none#N2")
        procs = []

        def fake_popen(*args, **kwargs):
            p = _FakePopenProc(alive=True)
            procs.append(p)
            return p

        fake_xray = os.path.join(self._tmpdir.name, "xray")
        with open(fake_xray, "w", encoding="utf-8") as f:
            f.write("#!/bin/sh\nexit 0\n")
        os.chmod(fake_xray, 0o755)

        mgr.tun_armed = True
        with mock.patch("xhm_core.XRAY_BIN", fake_xray), \
             mock.patch("xhm_core.is_port_in_use", side_effect=lambda port: bool(procs)), \
             mock.patch("xhm_core.get_physical_interface", return_value=("192.0.2.10", None)), \
             mock.patch("xhm_core.subprocess.run", return_value=subprocess.CompletedProcess(["xray"], 0, "", "")), \
             mock.patch("xhm_core.subprocess.Popen", side_effect=fake_popen), \
             mock.patch("xhm_core.is_tun_active", return_value=False), \
             mock.patch("xhm_core.set_tun_mode_detailed", return_value=(True, "TUN True")) as mock_tun, \
             mock.patch("xhm_core.set_gnome_proxy") as mock_gnome, \
             mock.patch("xhm_core.get_current_gnome_proxy", return_value={"mode": "none"}), \
             mock.patch("xhm_core.get_gnome_proxy_state", return_value=False), \
             mock.patch("xhm_core._revert_system_tun_dns"), \
             mock.patch.object(mgr, "verify_live_connectivity", return_value=True), \
             mock.patch.object(mgr, "_kill_pid_or_pgid"), \
             mock.patch.object(mgr, "_is_pid_alive", return_value=True):
            ok = mgr.start(n1)
            self.assertTrue(ok)
            self.assertFalse(mgr.tun_armed)
            mock_tun.assert_called_once_with(True, manager=mgr)

            # Simulate user turning System Proxy OFF before switching servers
            with open(xhm_core.STATE_FILE, "r", encoding="utf-8") as f:
                st = json.load(f)
            st["system_proxy"] = False
            xhm_core._atomic_write_json(xhm_core.STATE_FILE, st)
            mock_gnome.reset_mock()

            ok2 = mgr.start(n2)
            self.assertTrue(ok2)
            # Switch must preserve system_proxy=False and never call set_gnome_proxy(True)
            self.assertFalse(any(c.args[0] is True for c in mock_gnome.call_args_list))

        with mock.patch("xhm_core.TrafficTracker.end_session", side_effect=RuntimeError("db locked")), \
             mock.patch("xhm_core.is_tun_active", return_value=False), \
             mock.patch("xhm_core.set_gnome_proxy") as mock_gnome_off, \
             mock.patch("xhm_core.get_current_gnome_proxy", return_value={"mode": "manual", "http_port": "39851"}), \
             mock.patch("xhm_core.get_external_gnome_proxy_desc", return_value=""), \
             mock.patch("xhm_core._revert_system_tun_dns"), \
             mock.patch.object(mgr, "_read_core_counters", return_value=(0, 0)), \
             mock.patch.object(mgr, "_kill_pid_or_pgid"):
            mgr.stop()
            mock_gnome_off.assert_called_once_with(False, 39850, http_port=39851)
            self.assertFalse(mgr.connected)
            self.assertFalse(mgr.tun_armed)

    def test_path_health_check_reconnects_after_fail_streak(self):
        mgr = self._make_manager()
        node = _wrap_node("vless://11111111-1111-1111-1111-111111111111@dead.example.com:443?security=none#Dead")
        mgr.connected = True
        mgr.active_node = node
        mgr.proc = _FakePopenProc(alive=True)
        mgr._last_path_check = 0.0
        mgr._path_fail_streak = xhm_core.PATH_HEALTH_FAIL_THRESHOLD - 1
        mgr._path_healthy = False

        with mock.patch("xhm_core.verify_http_proxy_live", return_value=False), \
             mock.patch("xhm_core.is_tun_active", return_value=False), \
             mock.patch.object(mgr, "stop") as mock_stop, \
             mock.patch.object(mgr, "_trigger_auto_reconnect") as mock_reconn, \
             mock.patch.object(mgr, "_append_log"):
            mgr._run_path_health_check()

        mock_stop.assert_called_once_with(silent=True, unexpected=True)
        mock_reconn.assert_called_once()
        self.assertIn("half-dead", mock_reconn.call_args[0][1].lower())

    def test_path_health_check_restores_verified_status(self):
        mgr = self._make_manager()
        node = _wrap_node("vless://11111111-1111-1111-1111-111111111111@ok.example.com:443?security=none#OK")
        mgr.connected = True
        mgr.active_node = node
        mgr.proc = _FakePopenProc(alive=True)
        mgr._last_path_check = 0.0
        mgr._path_fail_streak = 2
        mgr._path_healthy = False
        mgr.status_msg = "⚠️ Connected to OK (Path Unhealthy — reconnecting soon)"

        with mock.patch("xhm_core.verify_http_proxy_live", return_value=True), \
             mock.patch.object(mgr, "_append_log"):
            mgr._run_path_health_check()

        self.assertTrue(mgr._path_healthy)
        self.assertEqual(mgr._path_fail_streak, 0)
        self.assertIn("Verified Live", mgr.status_msg)

    def test_path_health_skips_reconnect_under_lan_when_cores_alive(self):
        mgr = self._make_manager()
        node = _wrap_node("ssh://u:p@ssh.example.com:22#SSH1")
        mgr.connected = True
        mgr.allow_lan = True
        mgr.active_node = node
        mgr.proc = _FakePopenProc(alive=True)
        mgr.aux_proc = _FakePopenProc(alive=True)
        mgr._last_path_check = 0.0
        mgr._path_fail_streak = xhm_core.PATH_HEALTH_FAIL_THRESHOLD_LAN - 1
        mgr._path_healthy = False

        with mock.patch("xhm_core.verify_http_proxy_live", return_value=False), \
             mock.patch("xhm_core.is_tun_active", return_value=False), \
             mock.patch.object(mgr, "stop") as mock_stop, \
             mock.patch.object(mgr, "_trigger_auto_reconnect") as mock_reconn, \
             mock.patch.object(mgr, "_append_log") as mock_log:
            mgr._run_path_health_check()

        mock_stop.assert_not_called()
        mock_reconn.assert_not_called()
        self.assertTrue(any("Skipping path-health reconnect" in str(c) for c in mock_log.call_args_list))

    def test_path_health_skips_reconnect_under_tun_when_cores_alive(self):
        mgr = self._make_manager()
        node = _wrap_node("ssh://u:p@ssh.example.com:22#SSH1")
        mgr.connected = True
        mgr.allow_lan = False
        mgr.active_node = node
        mgr.proc = _FakePopenProc(alive=True)
        mgr.aux_proc = _FakePopenProc(alive=True)
        mgr._last_path_check = 0.0
        mgr._path_fail_streak = xhm_core.PATH_HEALTH_FAIL_THRESHOLD_LAN - 1
        mgr._path_healthy = False

        with mock.patch("xhm_core.verify_http_proxy_live", return_value=False), \
             mock.patch("xhm_core.is_tun_active", return_value=True), \
             mock.patch.object(mgr, "stop") as mock_stop, \
             mock.patch.object(mgr, "_trigger_auto_reconnect") as mock_reconn, \
             mock.patch.object(mgr, "_append_log") as mock_log:
            mgr._run_path_health_check()

        mock_stop.assert_not_called()
        mock_reconn.assert_not_called()
        self.assertTrue(any("Skipping path-health reconnect" in str(c) for c in mock_log.call_args_list))

    def test_reconnect_keeps_tun_armed_when_tun_start_fails(self):
        mgr = self._make_manager()
        node = _wrap_node("vless://11111111-1111-1111-1111-111111111111@n1.example.com:443?security=none#N1")
        procs = []

        def fake_popen(*args, **kwargs):
            p = _FakePopenProc(alive=True)
            procs.append(p)
            return p

        fake_xray = os.path.join(self._tmpdir.name, "xray")
        with open(fake_xray, "w", encoding="utf-8") as f:
            f.write("#!/bin/sh\nexit 0\n")
        os.chmod(fake_xray, 0o755)

        with mock.patch("xhm_core.XRAY_BIN", fake_xray), \
             mock.patch("xhm_core.is_port_in_use", side_effect=lambda port: bool(procs)), \
             mock.patch("xhm_core.get_physical_interface", return_value=("192.0.2.10", None)), \
             mock.patch("xhm_core.subprocess.run", return_value=subprocess.CompletedProcess(["xray"], 0, "", "")), \
             mock.patch("xhm_core.subprocess.Popen", side_effect=fake_popen), \
             mock.patch("xhm_core.is_tun_active", return_value=False), \
             mock.patch("xhm_core.set_tun_mode_detailed", return_value=(False, "transient fail")), \
             mock.patch("xhm_core.set_gnome_proxy"), \
             mock.patch("xhm_core.get_current_gnome_proxy", return_value={"mode": "none"}), \
             mock.patch("xhm_core._revert_system_tun_dns"), \
             mock.patch.object(mgr, "verify_live_connectivity", return_value=True), \
             mock.patch.object(mgr, "_kill_pid_or_pgid"), \
             mock.patch.object(mgr, "_is_pid_alive", return_value=True):
            ok = mgr.start(node, _from_reconnect=True, _restore_tun=True)

        self.assertTrue(ok)
        self.assertTrue(mgr.tun_armed)

    def test_proxy_chain_failover_config_and_manager_auto_failover(self):
        ssh_node = xhm_core.CustomConfigStore.add_node_from_link("ssh://user:pass@1.2.3.4:2053#MySSH")
        exit_a = xhm_core.CustomConfigStore.add_node_from_link(
            "vless://11111111-1111-1111-1111-111111111111@a.example.com:443?security=tls&sni=a.example.com#ExitA"
        )
        exit_b = xhm_core.CustomConfigStore.add_node_from_link(
            "vless://22222222-2222-2222-2222-222222222222@b.example.com:443?security=tls&sni=b.example.com#ExitB"
        )
        saved = xhm_core.save_proxy_chain_config({
            "enabled": True,
            "mode": "split",
            "exit_node_id": exit_a["id"],
            "exit_node_tag": "ExitA",
            "domains": ["gemini.google.com"],
            "auto_failover": True,
            "fallback_exit_ids": [exit_a["id"], exit_b["id"], exit_b["id"], ""],
        })
        self.assertTrue(saved["auto_failover"])
        self.assertEqual(saved["fallback_exit_ids"], [exit_b["id"]])

        mgr = self._make_manager()
        mgr.connected = True
        mgr.active_node = ssh_node
        mgr._path_healthy = True
        mgr._active_chain_info = {
            "active": True,
            "mode": "split",
            "exit_node_id": exit_a["id"],
            "exit_node_tag": "ExitA",
            "domain_count": 1,
            "auto_failover": True,
            "fallback_count": 1,
            "last_failover": "",
            "warning": "",
        }
        mgr._last_chain_check = 0.0
        mgr._last_chain_failover = 0.0

        with mock.patch("xhm_core.probe_active_chain_exit", return_value=False), \
             mock.patch("xhm_core.select_working_fallback_exit", return_value=exit_b) as mock_pick, \
             mock.patch.object(mgr, "start", return_value=True) as mock_start:
            # 1st failure increments streak (1/2), no failover yet
            mgr._run_chain_health_check()
            self.assertEqual(mgr._chain_fail_streak, 1)
            mock_pick.assert_not_called()

            # Allow next check past interval; 2nd failure triggers failover to ExitB
            mgr._last_chain_check = 0.0
            mgr._run_chain_health_check()
            mock_pick.assert_called_once()
            mock_start.assert_called_once_with(ssh_node)

        updated = xhm_core.load_proxy_chain_config()
        self.assertEqual(updated["exit_node_id"], exit_b["id"])
        self.assertEqual(updated["exit_node_tag"], "ExitB")
        self.assertEqual(updated["fallback_exit_ids"], [exit_a["id"]])
        self.assertIn("ExitB", mgr.get_proxy_chain_runtime()["last_failover"])

        # Cooldown suppresses immediate second failover even after 2 failures
        mgr._chain_fail_streak = xhm_core.CHAIN_FAILOVER_THRESHOLD - 1
        mgr._last_chain_check = 0.0
        with mock.patch("xhm_core.probe_active_chain_exit", return_value=False), \
             mock.patch.object(mgr, "failover_chain_exit") as mock_failover:
            mgr._run_chain_health_check()
            mock_failover.assert_not_called()

    def test_fetch_subscription_proxy_port_fallback(self):
        vless_line = "vless://11111111-1111-1111-1111-111111111111@srv.example.com:443?security=none#SubNode"

        class _FakeResp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self): return vless_line.encode("utf-8")

        class _FakeOpener:
            def __init__(self, should_fail):
                self.should_fail = should_fail
            def open(self, req, timeout=12):
                if self.should_fail:
                    raise OSError("proxy down")
                return _FakeResp()

        with mock.patch("xhm_core.urllib.request.build_opener", return_value=_FakeOpener(False)) as mock_opener:
            nodes = xhm_core.fetch_subscription("https://example.com/sub.txt", default_name="S", http_proxy_port=19851)
            self.assertEqual(len(nodes), 1)
            mock_opener.assert_called_once()

        with mock.patch("xhm_core.urllib.request.build_opener", return_value=_FakeOpener(True)), \
             mock.patch("xhm_core.urllib.request.urlopen", return_value=_FakeResp()) as mock_direct:
            nodes2 = xhm_core.fetch_subscription("https://example.com/sub.txt", default_name="S", http_proxy_port=19851)
            self.assertEqual(len(nodes2), 1)
            mock_direct.assert_called_once()


class TestWebServerApi(_IsolatedXhmTestCase):
    def setUp(self):
        super().setUp()
        self.orig_mgr = web_server.manager
        with mock.patch("xhm_core.get_current_gnome_proxy", return_value={"mode": "none"}), \
             mock.patch("xhm_core.subprocess.run"):
            self.test_mgr = xhm_core.ProxyManager(proxy_port=39850)
        web_server.manager = self.test_mgr
        self.server = web_server.XhmHttpServer(("127.0.0.1", 0), web_server.XhmApiHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        web_server.manager = self.orig_mgr
        super().tearDown()

    def _request(self, method, path, body=None, headers=None):
        req_headers = dict(headers or {})
        data = None
        if body is not None:
            if isinstance(body, (dict, list)):
                data = json.dumps(body).encode("utf-8")
                req_headers.setdefault("Content-Type", "application/json")
            else:
                data = body
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=data,
            headers=req_headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as e:
            try:
                return e.code, dict(e.headers), e.read()
            finally:
                e.close()

    def test_static_security_and_cors_headers(self):
        code, _, _ = self._request("GET", "/server.py")
        self.assertEqual(code, 404)

        code2, _, _ = self._request("GET", "/../lib/xhm_core.py")
        self.assertEqual(code2, 404)

        code3, hdrs3, body3 = self._request("GET", "/index.html")
        self.assertEqual(code3, 200)
        self.assertNotIn("Access-Control-Allow-Origin", hdrs3)
        self.assertIn(b"XHM", body3)

        code4, hdrs4, _ = self._request(
            "GET", "/api/nodes", headers={"Origin": f"http://127.0.0.1:{self.port}"}
        )
        self.assertEqual(code4, 200)
        self.assertEqual(hdrs4.get("Access-Control-Allow-Origin"), f"http://127.0.0.1:{self.port}")

    def test_csrf_origin_check_allows_local_and_curl_blocks_foreign(self):
        link = "vless://11111111-1111-1111-1111-111111111111@api.example.com:443?security=none#APINode"
        code_evil, _, _ = self._request(
            "POST",
            "/api/add-config",
            body={"text": link},
            headers={"Origin": "https://evil.example"},
        )
        self.assertEqual(code_evil, 403)

        code_ref_evil, _, _ = self._request(
            "POST",
            "/api/add-config",
            body={"text": link},
            headers={"Referer": "https://evil.example/attack.html"},
        )
        self.assertEqual(code_ref_evil, 403)

        code_curl, _, _ = self._request("POST", "/api/add-config", body={"text": link})
        self.assertEqual(code_curl, 200)

        code_local, hdrs_local, _ = self._request(
            "POST",
            "/api/add-config",
            body={"text": link},
            headers={"Origin": "http://127.0.0.1:18501"},
        )
        self.assertEqual(code_local, 200)
        self.assertEqual(hdrs_local.get("Access-Control-Allow-Origin"), "http://127.0.0.1:18501")

    def test_api_add_config_replace_id_and_bad_payloads(self):
        link1 = "vless://11111111-1111-1111-1111-111111111111@old.example.com:443?security=none#OldName"
        code, _, _ = self._request("POST", "/api/add-config", body={"text": link1})
        self.assertEqual(code, 200)
        nodes = xhm_core.CustomConfigStore.load_nodes()
        self.assertEqual(len(nodes), 1)
        nid = nodes[0]["id"]

        link2 = "vless://22222222-2222-2222-2222-222222222222@new.example.com:443?security=none#NewName"
        code2, _, _ = self._request("POST", "/api/add-config", body={"text": link2, "replace_id": nid})
        self.assertEqual(code2, 200)
        nodes2 = xhm_core.CustomConfigStore.load_nodes()
        self.assertEqual(len(nodes2), 1)
        self.assertEqual(nodes2[0]["tag"], "NewName")
        self.assertEqual(nodes2[0]["server"], "new.example.com")
        self.assertNotIn(nid, [n["id"] for n in nodes2])

        code_arr, _, _ = self._request("POST", "/api/add-config", body=["not", "an", "object"])
        self.assertEqual(code_arr, 400)

        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
            s.sendall(b"POST /api/add-config HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: notanint\r\n\r\n")
            resp_line = s.recv(1024).decode("ascii", errors="replace").splitlines()[0]
        self.assertIn("400", resp_line)

    def test_api_logs_and_clear_logs_tun_source_and_bad_traffic_query(self):
        with open(xhm_core.LOG_FILE, "w", encoding="utf-8") as f:
            f.write("core line\n")
        with open(xhm_core.TUN_LOG_FILE, "w", encoding="utf-8") as f:
            f.write("tun line 1\ntun line 2\n")

        c1, _, b1 = self._request("GET", "/api/logs?source=tun")
        self.assertEqual(c1, 200)
        self.assertEqual(json.loads(b1)["logs"], ["tun line 1", "tun line 2"])

        c2, _, _ = self._request("POST", "/api/clear-logs", body={"source": "tun"})
        self.assertEqual(c2, 200)
        with open(xhm_core.LOG_FILE, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), "core line\n")
        with open(xhm_core.TUN_LOG_FILE, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), "")

        c3, _, b3 = self._request("GET", "/api/traffic-stats?view=monthly&year=badyear&limit=notint")
        self.assertEqual(c3, 200)
        self.assertIsInstance(json.loads(b3), list)

    def test_status_and_toggle_lan_expose_lan_ip(self):
        with mock.patch("xhm_core.get_physical_interface_ip", return_value="192.0.2.55"):
            code, _, body = self._request("GET", "/api/status")
            self.assertEqual(code, 200)
            status = json.loads(body)
            self.assertEqual(status.get("lan_ip"), "192.0.2.55")
            self.assertEqual(status.get("http_port"), self.test_mgr.proxy_port + 1)
            self.assertIn("path_healthy", status)

            code2, _, body2 = self._request("POST", "/api/toggle-lan", body={"enable": True})
            self.assertEqual(code2, 200)
            toggled = json.loads(body2)
            self.assertTrue(toggled.get("success"))
            self.assertTrue(toggled.get("allow_lan"))
            self.assertEqual(toggled.get("lan_ip"), "192.0.2.55")
            self.assertEqual(toggled.get("http_port"), self.test_mgr.proxy_port + 1)
            self.assertTrue(self.test_mgr.allow_lan)

    def test_api_prearm_tun_while_disconnected_and_clear_logs_permission_fallback(self):
        with mock.patch("xhm_core.is_tun_supported", return_value=True), \
             mock.patch("xhm_core.has_external_tun", return_value=None), \
             mock.patch("xhm_core.is_tun_active", return_value=False):
            c1, _, b1 = self._request("POST", "/api/toggle-tun", body={"enable": True})
            self.assertEqual(c1, 200)
            d1 = json.loads(b1)
            self.assertTrue(d1["success"])
            self.assertTrue(d1["tun_armed"])
            self.assertFalse(d1["tun_mode"])

            c2, _, b2 = self._request("POST", "/api/toggle-tun", body={"enable": False})
            self.assertEqual(c2, 200)
            d2 = json.loads(b2)
            self.assertTrue(d2["success"])
            self.assertFalse(d2["tun_armed"])

        alt_tun = f"{xhm_core.TUN_LOG_FILE}.{xhm_core._uid_suffix()}"
        with open(xhm_core.TUN_LOG_FILE, "w", encoding="utf-8") as f:
            f.write("root log\n")
        with open(alt_tun, "w", encoding="utf-8") as f:
            f.write("user log\n")

        orig_open = open

        def fake_open(path, mode="r", *args, **kwargs):
            if path == xhm_core.TUN_LOG_FILE and "w" in mode:
                raise PermissionError("owned by root")
            return orig_open(path, mode, *args, **kwargs)

        with mock.patch("builtins.open", side_effect=fake_open):
            c3, _, _ = self._request("POST", "/api/clear-logs", body={"source": "tun"})
        self.assertEqual(c3, 200)
        with open(alt_tun, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), "")

    def test_gui_managed_client_leave_and_shutdown_stops_everything(self):
        srv = web_server.XhmHttpServer(("127.0.0.1", 0), web_server.XhmApiHandler, gui_managed=True, shutdown_grace_sec=0.15)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()

        def req(method, path, body=None):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            headers = {}
            payload = None
            if body is not None:
                payload = json.dumps(body).encode("utf-8")
                headers["Content-Type"] = "application/json"
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
            conn.close()
            return resp.status, raw

        try:
            with mock.patch.object(self.test_mgr, "stop") as mock_stop:
                # Simulate F5 reload: leave then quick re-register cancels shutdown
                st1, _ = req("GET", "/api/status?cid=tab1")
                self.assertEqual(st1, 200)
                st2, _ = req("POST", "/api/client-leave", {"cid": "tab1"})
                self.assertEqual(st2, 200)
                st3, _ = req("GET", "/api/status?cid=tab1_reloaded")
                self.assertEqual(st3, 200)
                time.sleep(0.25)
                self.assertFalse(srv.shutting_down)
                mock_stop.assert_not_called()

                # Simulate closing last window: grace expires -> manager.stop() + server exits
                st4, _ = req("POST", "/api/client-leave", {"cid": "tab1_reloaded"})
                self.assertEqual(st4, 200)
                th.join(timeout=3.0)
                self.assertFalse(th.is_alive())
                self.assertTrue(srv.shutting_down)
                mock_stop.assert_called_once()
        finally:
            try:
                srv.shutdown()
            except Exception:
                pass
            srv.server_close()
            th.join(timeout=1.0)

    def test_api_dns_hosts_get_save_and_reload(self):
        st_code, _, st_body = self._request("GET", "/api/status")
        self.assertEqual(st_code, 200)
        st_json = json.loads(st_body.decode("utf-8"))
        self.assertIn("dns_hosts", st_json)
        self.assertFalse(st_json["dns_hosts"]["enabled"])

        g_code, _, g_body = self._request("GET", "/api/dns-hosts")
        self.assertEqual(g_code, 200)
        g_json = json.loads(g_body.decode("utf-8"))
        self.assertGreaterEqual(len(g_json["entries"]), 3)

        bad_code, _, bad_body = self._request(
            "POST",
            "/api/dns-hosts",
            body={"enabled": True, "entries": [{"domain": "bad domain", "target": "1.1.1.1"}]},
        )
        self.assertEqual(bad_code, 400)
        self.assertIn("Invalid domain", bad_body.decode("utf-8"))

        self.test_mgr.connected = True
        self.test_mgr.active_node = {"tag": "test", "server": "1.2.3.4", "port": 443, "type": "ssh"}
        with mock.patch.object(self.test_mgr, "start", return_value=True) as mock_start:
            p_code, _, p_body = self._request("POST", "/api/dns-hosts", body={"enabled": True})
            self.assertEqual(p_code, 200)
            p_json = json.loads(p_body.decode("utf-8"))
            self.assertTrue(p_json["success"])
            self.assertTrue(p_json["reloaded"])
            self.assertTrue(p_json["dns_hosts"]["enabled"])
            mock_start.assert_called_once_with(self.test_mgr.active_node)

    def test_api_direct_bypass_get_save_and_reload(self):
        st_code, _, st_body = self._request("GET", "/api/status")
        self.assertEqual(st_code, 200)
        st_json = json.loads(st_body.decode("utf-8"))
        self.assertIn("direct_bypass", st_json)
        self.assertFalse(st_json["direct_bypass"]["enabled"])
        self.assertEqual(st_json["direct_bypass"]["entries"], [])
        self.assertEqual(st_json["direct_bypass"]["domains"], [])

        g_code, _, g_body = self._request("GET", "/api/direct-bypass")
        self.assertEqual(g_code, 200)
        g_json = json.loads(g_body.decode("utf-8"))
        self.assertIn("presets", g_json)
        self.assertIn("ru", g_json["presets"])

        bad_code, _, bad_body = self._request(
            "POST",
            "/api/direct-bypass",
            body={"enabled": True, "entries": [{"pattern": "invalid domain!", "action": "direct"}]},
        )
        self.assertEqual(bad_code, 400)
        self.assertIn("Invalid direct bypass rule", bad_body.decode("utf-8"))

        self.test_mgr.connected = True
        self.test_mgr.system_proxy = True
        self.test_mgr.active_node = {"tag": "test", "server": "1.2.3.4", "port": 443, "type": "ssh"}
        with mock.patch.object(self.test_mgr, "start", return_value=True) as mock_start, \
             mock.patch("xhm_core.set_gnome_proxy") as mock_sys_proxy, \
             mock.patch("xhm_core.is_tun_active", return_value=False):
            p_code, _, p_body = self._request(
                "POST",
                "/api/direct-bypass",
                body={
                    "enabled": True,
                    "entries": [
                        {"pattern": ".ir", "action": "direct", "enabled": True},
                        {"pattern": "special.ir", "action": "proxy", "enabled": True},
                        {"pattern": "digikala.com", "action": "direct", "enabled": True},
                        {"pattern": "185.143.234.0/24", "action": "direct", "enabled": True},
                    ],
                },
            )
            self.assertEqual(p_code, 200)
            p_json = json.loads(p_body.decode("utf-8"))
            self.assertTrue(p_json["success"])
            self.assertTrue(p_json["reloaded"])
            self.assertEqual(p_json["direct_bypass"]["domains"], [".ir", "digikala.com"])
            self.assertEqual(p_json["direct_bypass"]["proxy_domains"], ["special.ir"])
            self.assertEqual(p_json["direct_bypass"]["ips"], ["185.143.234.0/24"])
            mock_start.assert_called_once_with(self.test_mgr.active_node)
            mock_sys_proxy.assert_called_once()

    def test_api_proxy_chain_get_save_reject_incompatible_test_and_scan(self):
        ssh_node = xhm_core.CustomConfigStore.add_node_from_link("ssh://user:pass@1.2.3.4:2053#MySSH")
        vless_node = xhm_core.CustomConfigStore.add_node_from_link(
            "vless://11111111-1111-1111-1111-111111111111@exit.example.com:443?security=tls&sni=exit.example.com#NL-VLESS"
        )
        hy2_node = xhm_core.CustomConfigStore.add_node_from_link("hysteria2://secret@hy.example.com:443?sni=hy.example.com#Hy2")

        st_code, _, st_body = self._request("GET", "/api/status")
        self.assertEqual(st_code, 200)
        st_json = json.loads(st_body.decode("utf-8"))
        self.assertIn("proxy_chain", st_json)
        self.assertIn("proxy_chain_runtime", st_json)

        g_code, _, g_body = self._request("GET", "/api/proxy-chain")
        self.assertEqual(g_code, 200)
        g_json = json.loads(g_body.decode("utf-8"))
        self.assertIn("presets", g_json)
        self.assertIn("gemini", g_json["presets"])

        self.test_mgr.connected = True
        self.test_mgr.active_node = ssh_node

        # Reject incompatible UDP-only exit on SSH primary
        bad_code, _, bad_body = self._request(
            "POST",
            "/api/proxy-chain",
            body={"enabled": True, "mode": "split", "exit_node_id": hy2_node["id"], "domains": ["gemini.google.com"]},
        )
        self.assertEqual(bad_code, 400)
        self.assertIn("TCP", bad_body.decode("utf-8"))

        # Save valid Split chain & verify core reloads
        with mock.patch.object(self.test_mgr, "start", return_value=True) as mock_start:
            ok_code, _, ok_body = self._request(
                "POST",
                "/api/proxy-chain",
                body={"enabled": True, "mode": "split", "exit_node_id": vless_node["id"], "domains": ["gemini.google.com"]},
            )
            self.assertEqual(ok_code, 200)
            ok_json = json.loads(ok_body.decode("utf-8"))
            self.assertTrue(ok_json["success"])
            self.assertTrue(ok_json["reloaded"])
            self.assertEqual(ok_json["proxy_chain"]["exit_node_tag"], "NL-VLESS")
            mock_start.assert_called_once_with(self.test_mgr.active_node)

        # Mock test & scan endpoints
        fake_probe = {
            "id": vless_node["id"],
            "tag": "NL-VLESS",
            "reachable": True,
            "exit_ip": "1.1.1.1",
            "exit_country": "NL",
            "google_region": "Netherlands",
            "google_clean": True,
            "gemini_http_code": 200,
            "gemini_ready": True,
            "latency_ms": 210,
        }
        with mock.patch.object(xhm_core, "test_chain_exit_node", return_value=fake_probe) as mock_test:
            t_code, _, t_body = self._request("POST", "/api/proxy-chain/test", body={"exit_node_id": vless_node["id"]})
            self.assertEqual(t_code, 200)
            t_json = json.loads(t_body.decode("utf-8"))
            self.assertTrue(t_json["result"]["gemini_ready"])
            mock_test.assert_called_once()

        with mock.patch.object(xhm_core, "scan_clean_exit_nodes", return_value={"tested": 1, "clean_count": 1, "results": [fake_probe]}) as mock_scan:
            s_code, _, s_body = self._request("POST", "/api/proxy-chain/scan", body={"max_candidates": 8, "scope": "mine"})
            self.assertEqual(s_code, 200)
            s_json = json.loads(s_body.decode("utf-8"))
            self.assertEqual(s_json["clean_count"], 1)
            mock_scan.assert_called_once()
            self.assertEqual(mock_scan.call_args.kwargs.get("scope"), "mine")

    def test_api_community_subscriptions_and_chain_failover(self):
        g_code, _, g_body = self._request("GET", "/api/community-subscriptions")
        self.assertEqual(g_code, 200)
        g_json = json.loads(g_body.decode("utf-8"))
        self.assertIn("security_notice", g_json)
        self.assertGreaterEqual(len(g_json["sources"]), 3)
        self.assertFalse(g_json["sources"][0]["added"])

        bad_code, _, _ = self._request("POST", "/api/community-subscriptions/import", body={"source_id": "unknown-src"})
        self.assertEqual(bad_code, 400)

        src = g_json["sources"][0]
        fake_node = _wrap_node("vless://33333333-3333-3333-3333-333333333333@pub.example.com:443?security=tls&sni=pub.example.com#PubVLESS")
        fake_node["profile"] = src["name"]
        fake_node["profile_id"] = "subscription"
        fake_node["subscription_url"] = src["url"]
        fake_node["is_custom"] = False

        with mock.patch("xhm_core.fetch_subscription", return_value=[fake_node]):
            imp_code, _, imp_body = self._request("POST", "/api/community-subscriptions/import", body={"source_id": src["id"]})
            self.assertEqual(imp_code, 200)
            imp_json = json.loads(imp_body.decode("utf-8"))
            self.assertTrue(imp_json["success"])
            self.assertEqual(imp_json["count"], 1)

        g2_code, _, g2_body = self._request("GET", "/api/community-subscriptions")
        self.assertEqual(g2_code, 200)
        g2_json = json.loads(g2_body.decode("utf-8"))
        self.assertTrue(g2_json["sources"][0]["added"])

        with mock.patch.object(self.test_mgr, "failover_chain_exit", return_value=(True, "Switched exit node to ExitB", {"enabled": True, "exit_node_tag": "ExitB"})):
            f_code, _, f_body = self._request("POST", "/api/proxy-chain/failover", body={})
            self.assertEqual(f_code, 200)
            f_json = json.loads(f_body.decode("utf-8"))
            self.assertTrue(f_json["success"])
            self.assertIn("ExitB", f_json["message"])

    def test_is_community_node_and_bulk_delete_with_tombstones(self):
        c_node = xhm_core.CustomConfigStore.add_node_from_link(
            "vless://11111111-1111-1111-1111-111111111111@my.example.com:443?security=none#MyServer"
        )
        comm_src = xhm_core.COMMUNITY_SUBSCRIPTION_SOURCES[0]
        sub_n1 = _wrap_node("vless://22222222-2222-2222-2222-222222222222@c1.example.com:443?security=none#Free1")
        sub_n2 = _wrap_node("vless://33333333-3333-3333-3333-333333333333@c2.example.com:443?security=none#Free2")
        for sn in (sub_n1, sub_n2):
            sn["profile"] = comm_src["name"]
            sn["profile_id"] = "subscription"
            sn["subscription_url"] = comm_src["url"]
            sn["is_custom"] = False

        with mock.patch("xhm_core.fetch_subscription", return_value=[sub_n1, sub_n2]):
            cnt, _ = xhm_core.CustomConfigStore.add_subscription(comm_src["url"], name=comm_src["name"])
            self.assertEqual(cnt, 2)

        loaded = xhm_core.load_all_nodes()
        by_id = {n["id"]: n for n in loaded}
        self.assertFalse(by_id[c_node["id"]]["is_community"])
        self.assertTrue(by_id[sub_n1["id"]]["is_community"])

        deleted = xhm_core.CustomConfigStore.delete_nodes_bulk([c_node["id"], sub_n1["id"]])
        self.assertEqual(deleted, 2)
        remaining = xhm_core.load_all_nodes()
        self.assertEqual([n["id"] for n in remaining], [sub_n2["id"]])

        # Verify tombstone keeps deleted community node gone after subscription refresh
        with mock.patch("xhm_core.fetch_subscription", return_value=[sub_n1, sub_n2]):
            synced, _ = xhm_core.CustomConfigStore.update_all_subscriptions()
            self.assertEqual(synced, 1)
        self.assertEqual([n["id"] for n in xhm_core.load_all_nodes()], [sub_n2["id"]])

    def test_api_delete_configs_bulk(self):
        n1 = xhm_core.CustomConfigStore.add_node_from_link(
            "vless://11111111-1111-1111-1111-111111111111@b1.example.com:443?security=none#Bulk1"
        )
        n2 = xhm_core.CustomConfigStore.add_node_from_link(
            "vless://22222222-2222-2222-2222-222222222222@b2.example.com:443?security=none#Bulk2"
        )
        bad_code, _, _ = self._request("POST", "/api/delete-configs-bulk", body={"ids": []})
        self.assertEqual(bad_code, 400)

        ok_code, _, ok_body = self._request("POST", "/api/delete-configs-bulk", body={"ids": [n1["id"], n2["id"]]})
        self.assertEqual(ok_code, 200)
        ok_json = json.loads(ok_body.decode("utf-8"))
        self.assertTrue(ok_json["success"])
        self.assertEqual(ok_json["deleted"], 2)
        self.assertEqual(xhm_core.load_all_nodes(), [])

    def test_api_update_subscriptions_single_and_all_with_subscriptions_list(self):
        sub_url = "https://sub-api.example.com/feed"
        with mock.patch.object(xhm_core.CustomConfigStore, "update_subscription", return_value=(3, "Refreshed one")) as m_one:
            c1, _, b1 = self._request("POST", "/api/update-subscriptions", body={"url": sub_url})
            self.assertEqual(c1, 200)
            d1 = json.loads(b1.decode("utf-8"))
            self.assertTrue(d1["success"])
            self.assertEqual(d1["count"], 3)
            self.assertIn("subscriptions", d1)
            m_one.assert_called_once()

        with mock.patch.object(xhm_core.CustomConfigStore, "update_all_subscriptions", return_value=(5, "Updated all")) as m_all:
            c2, _, b2 = self._request("POST", "/api/update-subscriptions", body={})
            self.assertEqual(c2, 200)
            d2 = json.loads(b2.decode("utf-8"))
            self.assertTrue(d2["success"])
            self.assertEqual(d2["count"], 5)
            self.assertIn("subscriptions", d2)
            m_all.assert_called_once()


class TestCliAndTuiHelpers(_IsolatedXhmTestCase):
    def test_ping_sni_for_node(self):
        vless_tls = _wrap_node(
            "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=tls&sni=tls.example.com#TLS"
        )
        self.assertEqual(cli_mod._ping_sni_for_node(vless_tls), "tls.example.com")

        ssh_plain = _wrap_node("ssh://u:p@1.2.3.4:22#PlainSSH")
        self.assertEqual(cli_mod._ping_sni_for_node(ssh_plain), "")

        ssh_tls = _wrap_node("ssh://u:p@1.2.3.4:443?sshConfigType=SSH-TLS&sni=cdn.ssh#SSHTLS")
        self.assertEqual(cli_mod._ping_sni_for_node(ssh_tls), "cdn.ssh")

    def test_cli_on_unmatched_target_exits_1_without_starting(self):
        xhm_core.CustomConfigStore.add_node_from_link(
            "vless://11111111-1111-1111-1111-111111111111@srv.example.com:443?security=none#Germany1"
        )
        fake_mgr = mock.MagicMock()
        args = types.SimpleNamespace(command="on", target="nonexistent-server")
        with self.assertRaises(SystemExit) as cm:
            cli_mod.handle_cli_args(args, fake_mgr)
        self.assertEqual(cm.exception.code, 1)
        fake_mgr.start.assert_not_called()

    def test_terminal_width_and_sanitize_helpers(self):
        self.assertEqual(cli_mod._char_cols("\ufe0f"), 0)
        self.assertEqual(cli_mod._char_cols("\u200d"), 0)
        self.assertEqual(cli_mod._char_cols("\u0301"), 0)
        self.assertEqual(cli_mod._char_cols("中"), 2)
        self.assertEqual(cli_mod._display_width("e\u0301\ufe0fA"), 2)
        self.assertEqual(cli_mod.safe_clip("تست-سریع", 4), "تست-")
        self.assertEqual(cli_mod._sanitize_term_msg("🟢 Connected\ufe0f  to  Iran "), "Connected to Iran")

    @unittest.skipIf(curses is None, "curses not available on Windows")
    def test_key_matching_supports_unicode_and_ints(self):
        self.assertTrue(cli_mod._key_is("q", ord("q"), "Q"))
        self.assertTrue(cli_mod._key_is(ord("q"), "q"))
        self.assertTrue(cli_mod._key_is(curses.KEY_UP, curses.KEY_UP, "k"))
        self.assertTrue(cli_mod._key_is("\x1b", 27))
        self.assertFalse(cli_mod._key_is("س", "q", 27))

    def test_cli_status_prints_traffic_without_tofu_emojis(self):
        fake_mgr = mock.MagicMock()
        fake_mgr.connected = True
        fake_mgr.active_node = {"tag": "TehranNode", "type": "vless", "server": "1.2.3.4", "port": 443}
        fake_mgr.proxy_port = 10850
        fake_mgr.core_name = "Xray Core"
        fake_mgr.start_time = 100
        fake_mgr.query_traffic_stats.return_value = {
            "down_total_fmt": "12 MB",
            "down_speed_fmt": "400 KB/s",
            "up_total_fmt": "2 MB",
            "up_speed_fmt": "50 KB/s",
        }
        buf = io.StringIO()
        args = types.SimpleNamespace(command="status", target=None)
        with (
            mock.patch.object(cli_mod, "get_gnome_proxy_state", return_value=False),
            mock.patch.object(xhm_core, "is_tun_active", return_value=False),
            mock.patch.object(cli_mod.time, "time", return_value=165),
            contextlib.redirect_stdout(buf),
            self.assertRaises(SystemExit) as cm,
        ):
            cli_mod.handle_cli_args(args, fake_mgr)
        self.assertEqual(cm.exception.code, 0)
        out = buf.getvalue()
        self.assertIn("[ON] Connected", out)
        self.assertIn("127.0.0.1:10850 (SOCKS5) / :10851 (HTTP)", out)
        self.assertIn("Down 12 MB (400 KB/s)", out)
        for bad_glyph in ("🟢", "🔴", "⚡", "❌"):
            self.assertNotIn(bad_glyph, out)

    @unittest.skipIf(curses is None, "curses not available on Windows")
    def test_tui_unicode_filter_and_escape_clears_before_exit(self):
        xhm_core.CustomConfigStore.add_node_from_link(
            "vless://11111111-1111-1111-1111-111111111111@srv.example.com:443?security=none#Germany1"
        )
        fake_mgr = mock.MagicMock()
        fake_mgr.connected = False
        fake_mgr.active_node = None
        fake_mgr._reconnecting = False
        fake_mgr.status_msg = ""
        fake_mgr.proxy_port = 10850
        fake_mgr.core_name = "Xray Core"
        fake_mgr.query_traffic_stats.return_value = {}

        class _FakeStdscr:
            def __init__(self, keys):
                self._keys = list(keys)
                self.drawn = []

            def nodelay(self, _v): pass
            def timeout(self, _v): pass
            def getmaxyx(self): return (24, 90)
            def erase(self): self.drawn.clear()
            def attron(self, _a): pass
            def attroff(self, _a): pass
            def refresh(self): pass
            def addstr(self, y, x, text, *_args): self.drawn.append((y, x, text))
            def get_wch(self):
                if not self._keys:
                    raise AssertionError("Should have exited cleanly on second Escape")
                return self._keys.pop(0)

        # '/', 'س' (unmatched), Enter, 1st Esc clears filter, 2nd Esc quits
        scr = _FakeStdscr(["/", "س", "\n", "\x1b", "\x1b"])
        with (
            mock.patch.multiple(
                cli_mod.curses,
                curs_set=lambda _v: None,
                use_default_colors=lambda: None,
                init_pair=lambda *_a: None,
                color_pair=lambda n: n,
            ),
            mock.patch.object(cli_mod, "get_gnome_proxy_state", return_value=False),
            mock.patch.object(xhm_core, "is_tun_active", return_value=False),
        ):
            cli_mod.draw_ui(scr, fake_mgr)

        self.assertEqual(scr._keys, [])
        self.assertGreaterEqual(fake_mgr.query_traffic_stats.call_count, 5)


class TestWebUiAssets(unittest.TestCase):
    def test_ui_accessibility_contrast_and_js_syntax(self):
        with open(os.path.join(WEB_DIR, "manifest.json"), "r", encoding="utf-8") as f:
            manifest = json.load(f)
        self.assertEqual(manifest.get("theme_color"), "#10121a")

        with open(os.path.join(WEB_DIR, "index.html"), "r", encoding="utf-8") as f:
            html = f.read()

        self.assertIn("color-scheme: dark;", html)
        self.assertIn(".btn-action.active", html)
        self.assertRegex(html, r"#addModal\s*\{[^}]*z-index:\s*1050")
        self.assertIn('id="toastContainer" role="status" aria-live="polite"', html)
        self.assertIn('id="lanShareHint"', html)
        self.assertIn("lan_ip", html)
        self.assertIn("path_healthy", html)
        self.assertIn("Path unhealthy", html)

        for modal_id in ("addModal", "inspectorModal", "subsModal", "trafficModal", "dnsHostsModal", "proxyChainModal", "directBypassModal", "confirmModal", "updateModal"):
            self.assertRegex(html, rf'id="{modal_id}"[^>]*role="dialog"[^>]*aria-modal="true"')
        self.assertIn('id="swDnsHosts"', html)
        self.assertIn('id="btnOpenDnsHosts"', html)
        self.assertIn("dns_hosts", html)
        self.assertIn('id="swDirectBypass"', html)
        self.assertIn('id="btnOpenDirectBypass"', html)
        self.assertIn('id="directBypassRowsList"', html)
        self.assertIn("addDirectBypassRow", html)
        self.assertIn("direct_bypass", html)
        self.assertIn("saveDirectBypassModal", html)
        self.assertIn('id="swProxyChain"', html)
        self.assertIn('id="btnOpenProxyChain"', html)
        self.assertIn('id="chkProxyChainFailover"', html)
        self.assertIn('id="btnChainDialAuto"', html)
        self.assertIn('id="chainExitPickerList"', html)
        self.assertIn('id="chainExitSearchInput"', html)
        self.assertIn('id="btnChainScopeMine"', html)
        self.assertIn('id="btnChainScopeCommunity"', html)
        self.assertIn('id="proxyChainAdvancedDetails"', html)
        self.assertIn('id="chainHeroExit"', html)
        self.assertIn("setProxyChainDial", html)
        self.assertIn("exit_dial", html)
        self.assertIn('id="communitySubsList"', html)
        self.assertIn('id="serverScopeTabs"', html)
        self.assertIn('id="bulkActionBar"', html)
        self.assertIn('id="langToggleBtn"', html)
        self.assertIn('id="langMenu"', html)
        self.assertIn("LANG_META", html)
        self.assertIn("ru:", html)
        self.assertIn("zh:", html)
        self.assertIn("_updateCardPingDom", html)
        self.assertIn("delete-configs-bulk", html)
        self.assertIn("toggleLanguage", html)
        self.assertIn("community-subscriptions", html)
        self.assertIn("proxy_chain", html)
        self.assertIn('id="updatePill"', html)
        self.assertIn('id="btnRefreshSubs"', html)
        self.assertIn('id="subQuotaStrip"', html)
        self.assertIn("refreshAllSubscriptions", html)
        self.assertIn("buildSubQuotaHtml", html)
        brand_block = re.search(r'<div class="brand">(.*?)<div class="status-card"', html, re.S)
        self.assertIsNotNone(brand_block)
        # updatePill must sit outside .brand so it cannot squeeze the flag picker
        self.assertNotIn('id="updatePill"', brand_block.group(1).split("</div>\n\n", 1)[0])

        style_m = re.search(r"<style>(.*?)</style>", html, re.S)
        self.assertIsNotNone(style_m)
        declared = set(re.findall(r"(--[a-zA-Z0-9_-]+)\s*:", style_m.group(1)))
        used = set(re.findall(r"var\((--[a-zA-Z0-9_-]+)\)", html))
        self.assertEqual(used - declared, set())

        node_bin = shutil.which("node")
        if node_bin:
            scripts = re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", html, re.S)
            self.assertGreaterEqual(len(scripts), 1)
            with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as tf:
                tf.write(scripts[-1])
                js_path = tf.name
            try:
                res = subprocess.run([node_bin, "--check", js_path], capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, msg=res.stderr)
            finally:
                os.unlink(js_path)


class TestGitUpdateAndInstaller(_IsolatedXhmTestCase):
    def test_github_url_parsing_and_update_cache(self):
        self.assertEqual(
            xhm_core.extract_github_owner_repo("git@github.com:Man30ur/xhm.git"),
            ("Man30ur", "xhm"),
        )
        self.assertEqual(
            xhm_core.extract_github_owner_repo("https://github.com/Man30ur/xhm"),
            ("Man30ur", "xhm"),
        )
        self.assertEqual(
            xhm_core.normalize_github_https("git@github.com:Man30ur/xhm.git"),
            "https://github.com/Man30ur/xhm.git",
        )

        meta = {
            "version": "1.0.0",
            "commit": "1111111111111111111111111111111111111111",
            "short_commit": "1111111",
            "branch": "main",
            "remote_url": "https://github.com/Man30ur/xhm.git",
            "repo_dir": "",
        }
        with open(xhm_core.INSTALL_META_FILE, "w", encoding="utf-8") as f:
            json.dump(meta, f)

        fake_cmp = {
            "status": "ahead",
            "ahead_by": 2,
            "html_url": "https://github.com/Man30ur/xhm/compare/1111111...main",
            "commits": [
                {
                    "sha": "2222222222222222222222222222222222222222",
                    "commit": {
                        "message": "feat: add update notifier\n\nmore details",
                        "author": {"date": "2026-11-14T00:00:00Z"},
                    },
                }
            ],
        }
        with (
            mock.patch.object(xhm_core, "_urlopen_json", return_value=fake_cmp) as m_url,
            mock.patch.object(xhm_core, "is_port_in_use", return_value=False),
        ):
            res1 = xhm_core.check_for_updates(force=True)
            self.assertTrue(res1["update_available"])
            self.assertEqual(res1["ahead_by"], 2)
            self.assertEqual(res1["latest_short"], "2222222")
            self.assertEqual(res1["commit_message"], "feat: add update notifier")
            self.assertFalse(res1["cached"])
            self.assertEqual(m_url.call_count, 1)

            res2 = xhm_core.check_for_updates(force=False)
            self.assertTrue(res2["cached"])
            self.assertTrue(res2["update_available"])
            self.assertEqual(m_url.call_count, 1)

        with (
            mock.patch.object(xhm_core, "_fetch_remote_head_info", side_effect=OSError("offline")),
            mock.patch.object(xhm_core, "is_port_in_use", return_value=False),
        ):
            res_off = xhm_core.check_for_updates(force=True)
            self.assertFalse(res_off["update_available"])
            self.assertTrue(res_off["offline"])
            self.assertIn("offline", res_off["error"])

    def test_unknown_commit_does_not_false_positive_without_version_bump(self):
        with open(xhm_core.INSTALL_META_FILE, "w", encoding="utf-8") as f:
            json.dump({
                "version": "1.0.0",
                "commit": "",
                "short_commit": "",
                "branch": "main",
                "remote_url": "https://github.com/Man30ur/xhm.git",
                "repo_dir": "",
            }, f)

        fake_branch = {
            "sha": "829d8b46443295d310ac3771597e695b6ff427ca",
            "html_url": "https://github.com/Man30ur/xhm/commit/829d8b46443295d310ac3771597e695b6ff427ca",
            "commit": {"message": "latest", "author": {"date": "2026-11-16T15:30:31Z"}},
        }
        with (
            mock.patch.object(xhm_core, "_urlopen_json", return_value=fake_branch),
            mock.patch.object(xhm_core, "_urlopen_text", return_value="1.0.0\n"),
            mock.patch.object(xhm_core, "is_port_in_use", return_value=False),
        ):
            res_same = xhm_core.check_for_updates(force=True)
            self.assertFalse(res_same["update_available"])
            self.assertEqual(res_same["compare_status"], "unknown_commit")

        with (
            mock.patch.object(xhm_core, "_urlopen_json", return_value=fake_branch),
            mock.patch.object(xhm_core, "_urlopen_text", return_value="1.1.0\n"),
            mock.patch.object(xhm_core, "is_port_in_use", return_value=False),
        ):
            res_newer = xhm_core.check_for_updates(force=True)
            self.assertTrue(res_newer["update_available"])
            self.assertEqual(res_newer["compare_status"], "version_ahead")

    def test_apply_git_update_guards_dirty_repo_and_updates_clean_repo(self):
        fake_repo = os.path.join(self._tmpdir.name, "repo")
        os.makedirs(os.path.join(fake_repo, ".git"), exist_ok=True)
        with open(xhm_core.INSTALL_META_FILE, "w", encoding="utf-8") as f:
            json.dump({
                "version": "1.0.0",
                "commit": "aaaaaaa000000000000000000000000000000000",
                "short_commit": "aaaaaaa",
                "branch": "main",
                "remote_url": "https://github.com/Man30ur/xhm.git",
                "repo_dir": fake_repo,
            }, f)

        # 1. Dirty repo must refuse auto-pull cleanly
        dirty_meta = {
            "version": "1.0.0",
            "commit": "aaaaaaa000000000000000000000000000000000",
            "short_commit": "aaaaaaa",
            "branch": "main",
            "remote_url": "https://github.com/Man30ur/xhm.git",
            "repo_dir": fake_repo,
            "has_git_repo": True,
            "local_head": "aaaaaaa000000000000000000000000000000000",
            "local_short": "aaaaaaa",
            "repo_clean": False,
            "sync_needed": False,
        }
        with mock.patch.object(xhm_core, "get_installed_meta", return_value=dirty_meta):
            res_dirty = xhm_core.apply_git_update()
            self.assertFalse(res_dirty["success"])
            self.assertTrue(res_dirty["dirty"])

        # 2. Clean repo runs git pull --ff-only cleanly
        clean_before = dict(dirty_meta, repo_clean=True)
        clean_after = dict(
            dirty_meta,
            repo_clean=True,
            commit="bbbbbbb000000000000000000000000000000000",
            short_commit="bbbbbbb",
            local_head="bbbbbbb000000000000000000000000000000000",
            local_short="bbbbbbb",
        )
        ok_proc = mock.Mock(returncode=0, stdout="Updating aaaaaaa..bbbbbbb\n", stderr="")
        with (
            mock.patch.object(xhm_core, "get_installed_meta", side_effect=[clean_before, clean_after]),
            mock.patch.object(xhm_core.subprocess, "run", return_value=ok_proc) as m_run,
            mock.patch.object(xhm_core, "is_port_in_use", return_value=False),
        ):
            res_ok = xhm_core.apply_git_update()
            self.assertTrue(res_ok["success"])
            self.assertTrue(res_ok["updated"])
            self.assertTrue(res_ok["restart_required"])
            self.assertEqual(res_ok["new_short"], "bbbbbbb")
            self.assertEqual(m_run.call_args_list[0][0][0], ["git", "-C", fake_repo, "pull", "--ff-only"])

    def test_server_update_endpoints_isolated(self):
        orig_mgr = web_server.manager
        with mock.patch("xhm_core.get_current_gnome_proxy", return_value={"mode": "none"}), \
             mock.patch("xhm_core.subprocess.run"):
            web_server.manager = xhm_core.ProxyManager(proxy_port=39850)

        server = web_server.XhmHttpServer(("127.0.0.1", 0), web_server.XhmApiHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with mock.patch.object(
                xhm_core,
                "check_for_updates",
                return_value={"update_available": True, "installed_version": "1.0.0", "latest_short": "deadbee"},
            ):
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/check-update?force=1", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    data = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(data["update_available"])
                    self.assertEqual(data["latest_short"], "deadbee")

            with mock.patch.object(
                xhm_core,
                "apply_git_update",
                return_value={"success": True, "updated": True, "restart_required": True, "message": "Updated cleanly"},
            ):
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/apply-update",
                    data=b"{}",
                    method="POST",
                    headers={"Content-Type": "application/json"},
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    post_data = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(post_data["success"])
                    self.assertTrue(post_data["restart_required"])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
            web_server.manager = orig_mgr

    def test_cli_update_check(self):
        fake_mgr = mock.Mock()
        fake_mgr.connected = False
        fake_mgr.proxy_port = 10850
        args = argparse.Namespace(command="update", target=None, check=True)
        out_buf = io.StringIO()
        with (
            mock.patch.object(
                xhm_core,
                "check_for_updates",
                return_value={
                    "installed_version": "1.0.0",
                    "installed_short": "1111111",
                    "latest_short": "2222222",
                    "branch": "main",
                    "commit_message": "fix: stability",
                    "update_available": True,
                },
            ),
            contextlib.redirect_stdout(out_buf),
        ):
            with self.assertRaises(SystemExit) as cm:
                cli_mod.handle_cli_args(args, fake_mgr)
        self.assertEqual(cm.exception.code, 0)
        output = out_buf.getvalue()
        self.assertIn("[UPDATE]", output)
        self.assertIn("2222222", output)

    def test_cli_chain_status_on_off_and_test(self):
        vless_node = xhm_core.CustomConfigStore.add_node_from_link(
            "vless://11111111-1111-1111-1111-111111111111@exit.example.com:443?security=tls&sni=exit.example.com#NL-VLESS"
        )
        xhm_core.save_proxy_chain_config({
            "enabled": False,
            "mode": "split",
            "exit_node_id": vless_node["id"],
            "exit_node_tag": "NL-VLESS",
            "domains": ["gemini.google.com"],
        })
        fake_mgr = mock.MagicMock()
        fake_mgr.connected = True
        fake_mgr.proxy_port = 10850
        fake_mgr.active_node = {"tag": "MySSH", "type": "ssh", "server": "1.2.3.4", "port": 2053}
        fake_mgr.get_proxy_chain_runtime.return_value = {"active": False, "warning": ""}

        out_on = io.StringIO()
        with contextlib.redirect_stdout(out_on):
            with self.assertRaises(SystemExit) as cm:
                cli_mod.handle_cli_args(argparse.Namespace(command="chain", target="on", check=False), fake_mgr)
        self.assertEqual(cm.exception.code, 0)
        self.assertIn("[ON]", out_on.getvalue())
        self.assertTrue(xhm_core.load_proxy_chain_config()["enabled"])
        fake_mgr.start.assert_called_once_with(fake_mgr.active_node)

        out_off = io.StringIO()
        with contextlib.redirect_stdout(out_off):
            with self.assertRaises(SystemExit) as cm2:
                cli_mod.handle_cli_args(argparse.Namespace(command="chain", target="off", check=False), fake_mgr)
        self.assertEqual(cm2.exception.code, 0)
        self.assertIn("[OFF]", out_off.getvalue())
        self.assertFalse(xhm_core.load_proxy_chain_config()["enabled"])

        fake_mgr.failover_chain_exit.return_value = (True, "Switched exit node to NL-VLESS", {"enabled": True})
        out_fo = io.StringIO()
        with contextlib.redirect_stdout(out_fo):
            with self.assertRaises(SystemExit) as cm3:
                cli_mod.handle_cli_args(argparse.Namespace(command="chain", target="failover", check=False), fake_mgr)
        self.assertEqual(cm3.exception.code, 0)
        self.assertIn("[OK]", out_fo.getvalue())
        fake_mgr.failover_chain_exit.assert_called_once()

    @unittest.skipIf(os.name == "nt", "POSIX bash install.sh test")
    def test_install_script_syntax_and_isolated_home_install_and_bootstrap(self):
        install_sh = os.path.join(REPO_ROOT, "install.sh")
        syn = subprocess.run(["bash", "-n", install_sh], capture_output=True, text=True)
        self.assertEqual(syn.returncode, 0, msg=syn.stderr)

        fake_home = os.path.join(self._tmpdir.name, "home_direct")
        os.makedirs(fake_home, exist_ok=True)
        env = os.environ.copy()
        env["HOME"] = fake_home
        res = subprocess.run(
            ["bash", install_sh, "--no-deps", "--no-grant-tun-cap", "--user-only"],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + "\n" + res.stderr)
        self.assertTrue(os.path.isfile(os.path.join(fake_home, ".local", "bin", "xhm-gui")))
        self.assertTrue(os.path.islink(os.path.join(fake_home, ".local", "bin", "xhm")))
        self.assertTrue(os.path.isfile(os.path.join(fake_home, ".local", "share", "xhm", "VERSION")))
        meta_path = os.path.join(fake_home, ".local", "share", "xhm", "install_meta.json")
        self.assertTrue(os.path.isfile(meta_path))
        with open(meta_path, "r", encoding="utf-8") as f:
            meta = json.load(f)
        self.assertEqual(meta["repo_dir"], os.path.realpath(REPO_ROOT))
        self.assertTrue(meta["version"])
        self.assertFalse(meta["bootstrap_mode"])

        # Self-bootstrap mode from standalone install.sh using a local temporary repo clone
        boot_dir = os.path.join(self._tmpdir.name, "standalone")
        os.makedirs(boot_dir, exist_ok=True)
        boot_script = os.path.join(boot_dir, "install.sh")
        shutil.copy2(install_sh, boot_script)
        seed_repo = os.path.join(self._tmpdir.name, "seed_repo")
        shutil.copytree(REPO_ROOT, seed_repo, ignore=shutil.ignore_patterns(".venv", "__pycache__"))
        subprocess.run(["git", "-C", seed_repo, "add", "-A"], check=True, capture_output=True)
        subprocess.run(
            ["git", "-C", seed_repo, "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "--allow-empty", "-q", "-m", "snapshot"],
            check=True,
            capture_output=True,
        )
        fake_home2 = os.path.join(self._tmpdir.name, "home_boot")
        boot_repo_dest = os.path.join(fake_home2, ".local", "share", "xhm", "repo")
        env2 = os.environ.copy()
        env2["HOME"] = fake_home2
        env2["XHM_REPO_URL"] = f"file://{seed_repo}"
        env2["XHM_REPO_DIR"] = boot_repo_dest
        res_boot = subprocess.run(
            ["bash", boot_script, "--no-deps", "--no-grant-tun-cap", "--user-only"],
            capture_output=True,
            text=True,
            env=env2,
            timeout=30,
        )
        self.assertEqual(res_boot.returncode, 0, msg=res_boot.stdout + "\n" + res_boot.stderr)
        with open(os.path.join(fake_home2, ".local", "share", "xhm", "install_meta.json"), "r", encoding="utf-8") as f:
            meta2 = json.load(f)
        self.assertTrue(meta2["bootstrap_mode"])
        self.assertEqual(meta2["repo_dir"], os.path.realpath(boot_repo_dest))


class TestWindowsCrossPlatformSupport(_IsolatedXhmTestCase):
    def test_windows_proxy_parser_and_registry_restore_cycle(self):
        import xhm_win

        parsed_single = xhm_win.parse_windows_proxy_server("127.0.0.1:10851")
        self.assertEqual(parsed_single["http_host"], "127.0.0.1")
        self.assertEqual(parsed_single["http_port"], "10851")
        self.assertEqual(parsed_single["https_port"], "10851")

        parsed_multi = xhm_win.parse_windows_proxy_server(
            "http=127.0.0.1:8080;https=127.0.0.1:8443;socks=127.0.0.1:1080"
        )
        self.assertEqual(parsed_multi["http_port"], "8080")
        self.assertEqual(parsed_multi["https_port"], "8443")
        self.assertEqual(parsed_multi["socks_port"], "1080")

        store = {
            "ProxyEnable": 1,
            "ProxyServer": "10.0.0.2:8080",
            "ProxyOverride": "localhost;<local>",
        }

        class _FakeKey:
            def __enter__(self): return self
            def __exit__(self, *args): return False

        class _FakeWinReg:
            HKEY_CURRENT_USER = object()
            KEY_READ = 1
            REG_DWORD = 4
            REG_SZ = 1

            @staticmethod
            def OpenKey(*args, **kwargs): return _FakeKey()

            @staticmethod
            def CreateKey(*args, **kwargs): return _FakeKey()

            @staticmethod
            def QueryValueEx(_key, name):
                if name not in store:
                    raise FileNotFoundError(name)
                return store[name], 1

            @staticmethod
            def SetValueEx(_key, name, _res, _typ, value):
                store[name] = value

        fake_ctypes = types.SimpleNamespace(
            windll=types.SimpleNamespace(
                wininet=types.SimpleNamespace(InternetSetOptionW=mock.MagicMock())
            )
        )
        saved_file = os.path.join(self._tmpdir.name, "saved_win_proxy.json")

        cur = xhm_win.get_current_windows_proxy(winreg_mod=_FakeWinReg)
        self.assertEqual(cur["mode"], "manual")
        self.assertEqual(cur["http_port"], "8080")

        ok_on = xhm_win.set_windows_proxy(
            True,
            socks_port=39850,
            http_port=39851,
            saved_proxy_file=saved_file,
            verify_http_fn=lambda p, _t=2.0: int(p) == 8080,
            winreg_mod=_FakeWinReg,
            ctypes_mod=fake_ctypes,
        )
        self.assertTrue(ok_on)
        self.assertEqual(store["ProxyEnable"], 1)
        self.assertEqual(store["ProxyServer"], "127.0.0.1:39851")
        self.assertTrue(os.path.isfile(saved_file))
        self.assertEqual(fake_ctypes.windll.wininet.InternetSetOptionW.call_count, 2)

        ok_off = xhm_win.set_windows_proxy(
            False,
            socks_port=39850,
            http_port=39851,
            saved_proxy_file=saved_file,
            verify_http_fn=lambda p, _t=2.0: int(p) == 8080,
            winreg_mod=_FakeWinReg,
            ctypes_mod=fake_ctypes,
        )
        self.assertTrue(ok_off)
        self.assertEqual(store["ProxyEnable"], 1)
        self.assertEqual(store["ProxyServer"], "10.0.0.2:8080")
        self.assertFalse(os.path.exists(saved_file))

    def test_windows_core_helpers_ssh_singbox_and_packaging_assets(self):
        import py_compile
        import xhm_win

        ps1_path = os.path.join(self._tmpdir.name, "proxy_env.ps1")
        xhm_win.write_windows_proxy_env_script(ps1_path, True, 31234, 31235, "localhost")
        with open(ps1_path, "r", encoding="utf-8") as f:
            ps1_on = f.read()
        self.assertIn("$env:HTTP_PROXY", ps1_on)
        self.assertIn("31235", ps1_on)
        self.assertIn("31234", ps1_on)

        ssh_node = {
            "tag": "WinSSH",
            "type": "ssh",
            "server": "1.2.3.4",
            "port": 22,
            "raw": {"type": "ssh", "tag": "WinSSH", "server": "1.2.3.4", "server_port": 22, "user": "u", "password": "p"},
        }
        with (
            mock.patch.object(xhm_core, "IS_WINDOWS", True),
            mock.patch.object(xhm_core, "SING_BOX_BIN", shutil.which("sing-box") or "/usr/local/bin/sing-box"),
            mock.patch.object(xhm_core, "_is_executable", return_value=True),
        ):
            self.assertEqual(xhm_core._uid_suffix(), "win")
            kw = xhm_core._popen_bg_kwargs()
            self.assertIn("creationflags", kw)
            self.assertTrue(xhm_core._ssh_uses_singbox(ssh_node))
            self.assertTrue(xhm_core._node_uses_singbox_core(ssh_node))
            self.assertIn("install.ps1", xhm_core._build_update_command({"has_git_repo": False}))

        fake_win = mock.MagicMock()
        fake_win.is_windows_admin.return_value = False
        with (
            mock.patch.object(xhm_core, "IS_WINDOWS", True),
            mock.patch.object(xhm_core, "_get_win", return_value=fake_win),
            mock.patch.object(xhm_core, "is_tun_supported", return_value=True),
            mock.patch.object(xhm_core, "_find_active_proxy_context", return_value=(10850, {"tag": "n1", "server": "1.2.3.4", "type": "vless"})),
            mock.patch.object(xhm_core, "verify_http_proxy_live", return_value=True),
            mock.patch.object(xhm_core, "is_tun_active", return_value=False),
            mock.patch.object(xhm_core.subprocess, "run", return_value=subprocess.CompletedProcess(["sing-box"], 0, "", "")),
        ):
            ok_tun, msg_tun = xhm_core.set_tun_mode_detailed(True)
            self.assertFalse(ok_tun)
            self.assertIn("Administrator", msg_tun)

        # Verify Python launcher compiles cleanly and cross-platform distribution files exist
        py_compile.compile(os.path.join(REPO_ROOT, "lib", "xhm_win.py"), doraise=True)
        py_compile.compile(os.path.join(REPO_ROOT, "bin", "xhm-gui.py"), doraise=True)
        for rel in (
            "install.ps1",
            os.path.join("packaging", "windows", "build-portable.ps1"),
            os.path.join(".github", "workflows", "ci.yml"),
            os.path.join(".github", "workflows", "release.yml"),
        ):
            self.assertTrue(os.path.isfile(os.path.join(REPO_ROOT, rel)), msg=f"Missing {rel}")


if __name__ == "__main__":
    unittest.main()
