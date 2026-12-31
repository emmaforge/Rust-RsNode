#!/usr/bin/env python3
"""Simulated Xboard Panel for testing RsNode protocol implementations."""

import argparse
import base64
import hashlib
import json
import os
import signal
import sys
import threading
import time
import uuid
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

SS_CIPHER = os.environ.get("SS_CIPHER", "2022-blake3-aes-128-gcm").strip()


def ss_server_key(cipher):
    if cipher == "2022-blake3-aes-128-gcm":
        return "vaR5nc1yDpQ707N7bRV2aA=="
    if cipher == "2022-blake3-aes-256-gcm":
        return base64.b64encode(b"0123456789abcdef0123456789abcdef").decode()
    return ""


SS_SERVER_KEY = ss_server_key(SS_CIPHER)
# audit21 L11: an unknown SS_CIPHER silently produced an empty
# server_key and a confusing downstream auth failure.
# audit22 L12: any unknown cipher (not just 2022-*) fails loud;
# non-2022 ciphers use the plain password, no server_key needed.
SS_KNOWN_CIPHERS = {
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
    "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305", "aes-128-ctr", "aes-256-ctr",
    "aes-128-cfb", "aes-256-cfb", "chacha20-ietf", "rc4-md5",
    "none", "plain",
}
if SS_CIPHER not in SS_KNOWN_CIPHERS:
    raise SystemExit(f"unsupported SS_CIPHER for simulated panel: {SS_CIPHER}")


def self_signed_cert_config():
    return {"cert_mode": "self_signed"}


def base_node_config(protocol, server_port, extra=None):
    cfg = {
        "protocol": protocol,
        "listen_ip": "127.0.0.1",
        "server_port": server_port,
        "server_name": "node-test.local",
        "network": "",
        "network_settings": None,
        "tls": 1,
        "tls_settings": {"server_name": "node-test.local", "allow_insecure": True},
        "reality_settings": {},
        "multiplex": None,
        "host": "",
        "cipher": "",
        "plugin": "",
        "plugin_opts": "",
        "server_key": "",
        "flow": "",
        "decryption": "",
        "version": None,
        "up_mbps": None,
        "down_mbps": None,
        "obfs": None,
        "is_obfs": False,
        "obfs_password": "",
        "congestion_control": "",
        "auth_timeout": "",
        "zero_rtt_handshake": False,
        "heartbeat": "30",
        "transport": None,
        "traffic_pattern": "",
        "nonce_pattern": "",
        "alpn": [],
        "packet_encoding": "",
        "global_padding": False,
        "authenticated_length": False,
        "fallbacks": None,
        "fallback": None,
        "fallback_for_alpn": None,
        "ignore_client_bandwidth": False,
        "masquerade": None,
        "udp_relay_mode": "native",
        "udp_over_stream": False,
        "padding_scheme": [],
        "routes": [],
        "custom_outbounds": [],
        "custom_routes": [],
        "cert_config": self_signed_cert_config(),
        "base_config": None,
    }
    if extra:
        cfg.update(extra)
    # Strip keys set to None (for protocols without TLS etc.)
    cfg = {k: v for k, v in cfg.items() if v is not None}
    return cfg


PROTOCOL_CONFIGS = {
    "shadowsocks": lambda port: base_node_config(
        "shadowsocks", port,
        {"network": "tcp,udp", "cipher": SS_CIPHER,
         "server_key": SS_SERVER_KEY,
         "tls": None, "tls_settings": None,
         "reality_settings": None, "cert_config": None,
         "udp_relay_mode": "native"}),
    "hysteria2": lambda port: base_node_config(
        "hysteria2", port,
        {"network": "udp", "version": 2, "up_mbps": 100,
         "server_key": "hy2-test-obfs-secret", "congestion_control": "bbr",
         "udp_relay_mode": "native"}),
    "mieru": lambda port: base_node_config(
        "mieru", port,
        {"network": "tcp", "tls": None, "tls_settings": None,
         "reality_settings": None, "cert_config": None}),
    "sudoku": lambda port: base_node_config(
        "sudoku", port,
        {"network": "tcp", "tls": None, "tls_settings": None,
         "reality_settings": None, "cert_config": None,
         "sudoku": {"aead": "chacha20-poly1305", "table_type": "prefer_entropy",
                    "padding_min": 5, "padding_max": 15, "enable_pure_downlink": False,
                    "multiplex": "off", "http_mask": False}}),
    "trojan": lambda port: base_node_config(
        "trojan", port,
        {"network": "tcp", "udp_relay_mode": "native"}),
    "tuic": lambda port: base_node_config(
        "tuic", port,
        {"network": "udp", "congestion_control": "bbr", "udp_relay_mode": "native",
         "alpn": ["h3"]}),
    "vless": lambda port: base_node_config(
        "vless", port,
        {"network": "tcp", "flow": "", "udp_relay_mode": "native"}),
    "vmess": lambda port: base_node_config(
        "vmess", port,
        {"network": "tcp", "tls": None, "tls_settings": None,
         "reality_settings": None, "cert_config": None, "udp_relay_mode": "native"}),
    "anytls": lambda port: base_node_config(
        "anytls", port,
        {"network": "tcp"}),
}

DEFAULT_USERS = [
    {"id": 1001, "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf",
     "password": "test-password-1001", "alter_id": 0, "speed_limit": 0, "device_limit": 0},
    {"id": 1002, "uuid": "b4593f99-797b-5b69-9237-aa0de075c8cf",
     "password": "test-password-1002", "alter_id": 0, "speed_limit": 0, "device_limit": 0},
]

# Match Xboard's UUID-derived user keys.
SS_USER_KEYS = {
    user["id"]: base64.b64encode(user["uuid"].encode()[:16 if SS_CIPHER == "2022-blake3-aes-128-gcm" else 32]).decode()
    for user in DEFAULT_USERS
}
SS_CLIENT_PASSWORD = (
    f"{SS_SERVER_KEY}:{SS_USER_KEYS[DEFAULT_USERS[0]['id']]}"
    if SS_CIPHER.startswith("2022-") else DEFAULT_USERS[0]["password"])


class PanelHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        print(f"[panel] {self.address_string()} - {format % args}")

    def _send_json(self, status, data):
        body = json.dumps(data, indent=2).encode("utf-8")
        # Stable content ETag: identical config polls must look
        # unchanged (a per-second ETag made every poll a config
        # change and restarted listeners). Honour If-None-Match.
        etag = '"' + hashlib.sha256(body).hexdigest() + '"'
        if status == 200 and self.headers.get("If-None-Match") == etag:
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("ETag", etag)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _parse_path(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        return parsed.path, {k: v[0] if v else "" for k, v in qs.items()}

    def do_GET(self):
        self._handle()

    def do_POST(self):
        # Drain the request body (bounded) so keep-alive
        # connections do not parse it as the next request.
        try:
            length = min(int(self.headers.get("Content-Length") or 0), 1_000_000)
        except ValueError:
            length = 0
        if length > 0:
            self.rfile.read(length)
        self._handle()

    def _handle(self):
        path, qs = self._parse_path()
        try:
            if path == "/api/v2/server/handshake":
                self._send_json(200, {"websocket": {"enabled": False, "ws_url": ""}})
            elif path == "/api/v2/server/machine/nodes":
                self._send_json(200, {
                    "nodes": [{"id": self.server.node_id, "type": self.server.protocol,
                               "name": f"test-{self.server.protocol}"}],
                    "base_config": None})
            elif path == "/api/v2/server/machine/status":
                self._send_json(200, {})
            elif path == "/api/v2/server/config":
                cfg = self._node_config()
                self._send_json(200, cfg)
            elif path == "/api/v2/server/user":
                if self.server.protocol == "shadowsocks":
                    if (self.server.cipher or SS_CIPHER).startswith("2022-"):
                        users = [{**user, "password": ""} for user in DEFAULT_USERS]
                    else:
                        users = [DEFAULT_USERS[0]]
                    self._send_json(200, {"users": users})
                else:
                    self._send_json(200, {"users": DEFAULT_USERS})
            elif path == "/api/v2/server/report":
                self._send_json(200, {})
            else:
                # audit24 L23: do not echo the request path.
                self._send_json(404, {"error": "unknown endpoint"})
        except Exception as exc:
            print(f"[panel] ERROR: {exc}")
            # audit24 L23: log detail locally, generic body.
            print(f"[panel] handler error: {exc!r}", file=sys.stderr)
            try:
                self._send_json(500, {"error": "internal error"})
            except Exception:
                pass

    def _node_config(self):
        # Fixed node port for the panel's lifetime: incrementing
        # per fetch made the node rebind/restart on every poll.
        port = self.server.port_base
        proto = self.server.protocol
        if proto not in PROTOCOL_CONFIGS:
            raise ValueError(f"unknown protocol: {proto}")
        cfg = PROTOCOL_CONFIGS[proto](port)
        if self.server.cipher:
            cfg["cipher"] = self.server.cipher
            if proto == "shadowsocks":
                cfg["server_key"] = ss_server_key(self.server.cipher)
        self.server.last_built_port = port
        return cfg


class SimulatedPanel(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, handler, protocol, node_id, port_base, cipher=None):
        super().__init__(address, handler)
        self.protocol = protocol
        self.cipher = cipher
        self.node_id = node_id
        self.port_base = port_base
        self.last_built_port = port_base


def main():
    parser = argparse.ArgumentParser(description="Simulated Xboard Panel", allow_abbrev=False)
    parser.add_argument("--protocol", default="shadowsocks")
    parser.add_argument("--cipher", default="")
    parser.add_argument("--node-id", type=int, default=42)
    parser.add_argument("--port", type=int, default=18080)
    parser.add_argument("--port-base", type=int, default=20000)
    seen_flags = set()
    value_flags = {"--protocol", "--cipher", "--node-id",
                   "--port", "--port-base"}
    argv = sys.argv[1:]
    i = 0
    while i < len(argv):
        tok = argv[i]
        i += 1
        if tok == "--":
            break
        if tok.startswith("--"):
            flag = tok.split("=", 1)[0]
            if flag in seen_flags:
                parser.error(f"duplicate flag: {flag}")
            seen_flags.add(flag)
            if flag in value_flags and "=" not in tok:
                i += 1
    args = parser.parse_args()
    for _name, _val in (("--port", args.port), ("--port-base", args.port_base)):
        if not 1 <= _val <= 65535:
            parser.error(f"{_name} out of range: {_val}")
    if not 1 <= args.node_id <= 2**31 - 1:
        parser.error(f"--node-id out of range: {args.node_id}")
    if args.cipher and args.cipher.strip() not in SS_KNOWN_CIPHERS:
        parser.error(f"unsupported --cipher: {args.cipher}")

    if args.protocol not in PROTOCOL_CONFIGS:
        parser.error(
            f"unknown protocol {args.protocol!r}; "
            f"expected one of {sorted(PROTOCOL_CONFIGS)}")
    cipher_override = args.cipher.strip() if args.cipher else None
    # audit23 L12: cipher is single-sourced from SS_CIPHER;
    # a differing --cipher would desync users/client password.
    if cipher_override and cipher_override != SS_CIPHER:
        parser.error(
            f"--cipher {cipher_override} differs from SS_CIPHER {SS_CIPHER}; "
            "set SS_CIPHER instead")

    server = SimulatedPanel(("127.0.0.1", args.port), PanelHandler,
                            protocol=args.protocol, node_id=args.node_id,
                            port_base=args.port_base, cipher=cipher_override)
    print(f"[panel] protocol={args.protocol} node_id={args.node_id} on :{args.port}")
    print(f"[panel] port_base={args.port_base}")

    def shutdown(*_):
        # shutdown() blocks until serve_forever() returns, so it
        # must run on another thread than the signal handler
        # (which interrupts serve_forever on the main thread).
        print("\n[panel] shutting down...")
        threading.Thread(target=server.shutdown, daemon=True).start()
    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)
    server.serve_forever()


if __name__ == "__main__":
    main()
