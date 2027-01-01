#!/usr/bin/env python3
"""End-to-end protocol test through mihomo (Clash Meta) as the client.

For each protocol, this script:
1. Starts a simulated Xboard panel serving that protocol's config
2. Starts RsNode connected to the panel
3. Waits for RsNode to pull config and start the Aerion protocol server
4. Generates a mihomo YAML config with a proxy pointing at the RsNode server
5. Starts mihomo with the generated config
6. Runs TCP echo and (where supported) UDP echo tests through mihomo's SOCKS5 port

Usage:
  python test_all_protocols_mihomo.py [--protocol hysteria2] [--only-protocols X,Y]
       [--aerion-bin PATH] [--rsnode-bin PATH] [--mihomo-bin PATH] [--verbose]
"""

import argparse
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from simulated_panel import SS_CIPHER, SS_CLIENT_PASSWORD

ROOT = Path(os.environ.get("GITHUB_WORKSPACE", Path(__file__).resolve().parent.parent))
# audit22 L12: default sibling checkout may be named Aerion or
# Rust-Aerion (the Cargo.toml git repo name); env overrides.
_aerion_default = ROOT.parent / "Aerion"
if not _aerion_default.exists() and (ROOT.parent / "Rust-Aerion").exists():
    _aerion_default = ROOT.parent / "Rust-Aerion"
AERION_DIR = Path(os.environ.get("AERION_DIR", _aerion_default))
BIN_SUFFIX = ".exe" if sys.platform == "win32" else ""
MACHINE_ID = 1
NODE_ID = 42
# audit20 L11: node port allocated per run via free_port()
# (fixed 22000 collided with parallel runs / local services).
PANEL_TOKEN = "test-token-rsnode-e2e"

PROTOCOLS = [
    "shadowsocks", "hysteria2", "mieru",
    "trojan", "tuic", "vless", "vmess", "anytls", "sudoku",
]

DEFAULT_PASSWORD = "test-password-1001"
DEFAULT_UUID = "a3482e88-686a-4a58-8126-99c9df64b7bf"

NATIVE_UDP_PROTOCOLS = {
    "shadowsocks", "hysteria2", "mieru", "trojan", "tuic", "vless", "vmess",
    "anytls", "sudoku",
}

def free_port(exclude=()):
    # Best-effort ephemeral port (inherent TOCTOU: the socket is
    # closed before the child binds). `exclude` prevents two
    # roles in the same test from being handed the same port.
    for _ in range(100):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        if port in exclude:
            continue
        # audit21 L11: UDP protocols bind the same port number;
        # a TCP-free port may still be UDP-taken (echo servers).
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
                u.bind(("127.0.0.1", port))
        except OSError:
            continue
        return port
    raise RuntimeError("could not allocate a distinct free port")


def recv_exact(sock, count):
    # A single recv() is not guaranteed to return `count` bytes;
    # loop until the greeting/reply is complete or the peer closes.
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ConnectionError(
                f"peer closed after {len(data)}/{count} bytes: {data.hex()}")
        data += chunk
    return data

def kill_process(proc, name="process"):
    if proc is None:
        return
    # audit23 L12: even if the leader already exited,
    # surviving group members still get signalled (the group
    # id is the leader pid for new-session children). Windows
    # has no SIGKILL/process groups here: terminate/kill only.
    if sys.platform == "win32":
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=2)
                except Exception:
                    pass
        return
    pgid = None
    pgid_verified_live = False
    try:
        candidate = os.getpgid(proc.pid)
        if candidate == proc.pid:
            pgid = candidate
            pgid_verified_live = proc.poll() is None
    except OSError:
        # audit24 L09: leader already exited -- the old pgid
        # may have been reused by an unrelated group. Only
        # signal it if a /proc member still belongs to the
        # leader's session (session id == leader pid) and
        # started no earlier than the leader.
        if proc.poll() is not None:
            leader_start = getattr(proc, "_rsnode_start_ticks", None)
            try:
                for entry in os.listdir("/proc"):
                    if not entry.isdigit():
                        continue
                    try:
                        with open(f"/proc/{entry}/stat", "rb") as fh:
                            fields = fh.read().rsplit(b")", 1)[1].split()
                        # fields[0]=state, [2]=pgrp, [3]=session,
                        # [19]=starttime (stat fields 3,5,6,22)
                        if int(fields[2]) == proc.pid and int(fields[3]) == proc.pid:
                            if leader_start is None or int(fields[19]) >= leader_start:
                                pgid = proc.pid
                                break
                    except (OSError, ValueError, IndexError):
                        continue
            except OSError:
                # audit27: no /proc (macOS/BSD) and leader
                # exited: the pgid stored at spawn (session
                # leader => pgid == pid) is still the best
                # identity we have; group members must not
                # leak forever. Reuse risk in a test harness
                # is accepted and bounded by the short window.
                pgid = getattr(proc, "_rsnode_pgid", None)
    def _signal(sig):
        if pgid is not None:
            try:
                os.killpg(pgid, sig)
                return True
            except OSError:
                pass
        if proc.poll() is None:
            try:
                proc.send_signal(sig)
                return True
            except Exception:
                pass
        return False
    if proc.poll() is not None and pgid is None:
        return
    _signal(signal.SIGTERM)
    try:
        proc.wait(timeout=3)
    except Exception:
        pass
    if pgid is not None:
        try:
            os.killpg(pgid, 0)
        except OSError:
            return
        # audit25 L11: re-verify group identity right before
        # SIGKILL (leader may have exited and pgid been reused
        # during the TERM grace).
        leader_start = getattr(proc, "_rsnode_start_ticks", None)
        member_ok = proc.poll() is None
        if not member_ok:
            try:
                for entry in os.listdir("/proc"):
                    if not entry.isdigit():
                        continue
                    try:
                        with open(f"/proc/{entry}/stat", "rb") as fh:
                            fields = fh.read().rsplit(b")", 1)[1].split()
                        if int(fields[2]) == pgid and int(fields[3]) == proc.pid \
                                and (leader_start is None or int(fields[19]) >= leader_start):
                            member_ok = True
                            break
                    except (OSError, ValueError, IndexError):
                        continue
            except OSError:
                # audit26 L06: no /proc (macOS/BSD): a pgid
                # verified while the leader was alive is still
                # ours; without that, do not guess.
                member_ok = pgid_verified_live or getattr(
                    proc, "_rsnode_pgid", None) == pgid
        if not member_ok:
            return
        _signal(signal.SIGKILL)
        try:
            proc.wait(timeout=2)
        except Exception:
            pass

def run_in_background(args, **kwargs):
    kwargs.setdefault("encoding", "utf-8")
    kwargs.setdefault("errors", "replace")
    kwargs.setdefault("start_new_session", sys.platform != "win32")
    proc = subprocess.Popen(
        args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs)
    # audit24 L09: remember leader start ticks so a later
    # group kill can tell our group from a reused pgid.
    try:
        with open(f"/proc/{proc.pid}/stat", "rb") as fh:
            proc._rsnode_start_ticks = int(
                fh.read().rsplit(b")", 1)[1].split()[19])
    except (OSError, ValueError, IndexError):
        proc._rsnode_start_ticks = None
    # audit27: start_new_session makes the leader a session/
    # group leader, so pgid == pid even after it exits.
    proc._rsnode_pgid = proc.pid if kwargs.get("start_new_session") else None
    return proc

def wait_for_server(host, port, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1):
                return True
        except (ConnectionRefusedError, OSError):
            time.sleep(0.3)
    return False

def wait_for_log(proc, marker, timeout=30):
    deadline = time.time() + timeout
    buf = ""
    marker_lower = marker.lower()
    streams = [s for s in [proc.stdout, proc.stderr] if s is not None]

    if not streams:
        while time.time() < deadline and proc.poll() is None:
            time.sleep(0.1)
        return False, "no streams"

    if sys.platform == "win32":
        # Windows: use threads for non-blocking reads (select only works on sockets)
        buf_lock = threading.Lock()
        found_event = threading.Event()

        def reader(s):
            nonlocal buf
            try:
                while True:
                    data = s.read(4096)
                    if data:
                        with buf_lock:
                            buf += data
                            if len(buf) > 1_000_000:
                                buf = buf[-(500_000 + len(marker_lower)):]
                        if marker_lower in buf.lower():
                            found_event.set()
                    else:
                        break
            except Exception:
                pass

        threads = [threading.Thread(target=reader, args=(s,), daemon=True) for s in streams]
        for t in threads:
            t.start()
        # audit24 L09: readers own the streams for the proc's
        # lifetime; drain reads this buffer, never the stream.
        proc._win_reader_state = (threads, buf_lock, lambda: buf)

        while time.time() < deadline and proc.poll() is None and not found_event.is_set():
            time.sleep(0.1)

        # audit23 L12: reader threads own the streams until
        # EOF; the main thread never reads concurrently.
        for t in threads:
            t.join(timeout=2)
        with buf_lock:
            return marker_lower in buf.lower(), buf

    # Linux: use fcntl + select for non-blocking reads
    import select
    import fcntl
    for s in streams:
        fd = s.fileno()
        fl = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, fl | os.O_NONBLOCK)

    while time.time() < deadline:
        if proc.poll() is not None and not buf:
            break
        try:
            readable, _, _ = select.select(streams, [], [], 0.3)
        except ValueError:
            streams = [s for s in streams if not s.closed]
            if not streams:
                break
            continue
        for s in readable:
            try:
                data = s.read(4096)
                if data:
                    buf += data
                    if marker_lower in buf.lower():
                        return True, buf
                    # audit21 L11: cap retained log (keep tail;
                    # marker search above already covered it).
                    if len(buf) > 1_000_000:
                        buf = buf[-(500_000 + len(marker_lower)):]
            except Exception:
                pass
        if proc.poll() is not None:
            # audit22 L12: drain until empty (bounded), marker may
            # sit past the first 4096 buffered bytes.
            drain_deadline = time.time() + 5
            for s in streams:
                if not s.closed:
                    while time.time() < drain_deadline:
                        try:
                            data = s.read(65536)
                        except Exception:
                            break
                        if not data:
                            break
                        buf += data
                        if marker_lower in buf.lower():
                            return True, buf
                        if len(buf) > 1_000_000:
                            buf = buf[-(500_000 + len(marker_lower)):]
            break

    return marker_lower in buf.lower(), buf


def drain_proc_output(proc, timeout=2.0):
    """Non-blocking drain of proc stdout/stderr for debugging."""
    if sys.platform == "win32":
        # audit24 L09: bounded, and never a second concurrent
        # reader on a stream wait_for_log's threads own.
        state = getattr(proc, "_win_reader_state", None)
        if state is not None:
            threads, buf_lock, get_buf = state
            deadline = time.time() + timeout
            for t in threads:
                t.join(timeout=max(0, deadline - time.time()))
            with buf_lock:
                return get_buf()
        result = []
        def _drain(s):
            try:
                while True:
                    data = s.read(4096)
                    if not data:
                        break
                    result.append(data)
            except Exception:
                pass
        threads = [threading.Thread(target=_drain, args=(s,), daemon=True)
                   for s in [proc.stdout, proc.stderr]
                   if s is not None and not s.closed]
        for t in threads:
            t.start()
        deadline = time.time() + timeout
        for t in threads:
            t.join(timeout=max(0, deadline - time.time()))
        return "".join(result)
    import select
    import fcntl
    streams = [s for s in [proc.stdout, proc.stderr] if s is not None and not s.closed]
    for s in streams:
        try:
            fd = s.fileno()
            fl = fcntl.fcntl(fd, fcntl.F_GETFL)
            fcntl.fcntl(fd, fcntl.F_SETFL, fl | os.O_NONBLOCK)
        except Exception:
            pass
    result = ""
    deadline = time.time() + timeout
    while time.time() < deadline and streams:
        try:
            readable, _, _ = select.select(streams, [], [], 0.2)
        except (ValueError, OSError):
            break
        if not readable:
            continue
        for s in readable:
            try:
                data = s.read(4096)
                if data:
                    result += data
                    if len(result) > 1_000_000:
                        result = result[-500_000:]
                else:
                    streams.remove(s)
            except Exception:
                pass
    return result


class TcpEchoServer:
    def __init__(self):
        self.socket = None
        self.thread = None
        self.running = False
        self.port = 0

    def start(self):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.socket.bind(("127.0.0.1", 0))
        self.socket.listen(5)
        self.port = self.socket.getsockname()[1]
        self.running = True
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()
        return self.port

    def _serve(self):
        while self.running:
            try:
                conn, _ = self.socket.accept()
                threading.Thread(target=self._echo, args=(conn,), daemon=True).start()
            except Exception:
                break

    def _echo(self, conn):
        try:
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                conn.sendall(data)
        except Exception:
            pass
        finally:
            conn.close()

    def stop(self):
        self.running = False
        if self.socket:
            # Wake accept() so the thread exits promptly.
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=1).close()
            except OSError:
                pass
            self.socket.close()
        if self.thread:
            self.thread.join(timeout=2)

class UdpEchoServer:
    def __init__(self):
        self.socket = None
        self.running = False
        self.port = 0

    def start(self):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 0))
        self.port = self.socket.getsockname()[1]
        self.running = True
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()
        return self.port

    def _serve(self):
        while self.running:
            try:
                self.socket.settimeout(0.5)
                data, addr = self.socket.recvfrom(4096)
                self.socket.sendto(data, addr)
            except socket.timeout:
                continue
            except Exception:
                pass

    def stop(self):
        self.running = False
        if self.socket:
            self.socket.close()

def generate_mihomo_config(protocol, server_port, password, uuid_val, mixed_port, socks_port):
    proxy_name = f"test-{protocol}"
    proxy = {"name": proxy_name}

    if protocol == "shadowsocks":
        proxy.update({
            "type": "ss", "server": "127.0.0.1", "port": server_port,
            "cipher": SS_CIPHER,
            "password": password, "udp": True,
        })
    elif protocol == "hysteria2":
        proxy.update({
            "type": "hysteria2", "server": "127.0.0.1", "port": server_port,
            "password": password, "sni": "node-test.local",
            "skip-cert-verify": True, "udp": True,
        })
    elif protocol == "mieru":
        proxy.update({
            "type": "mieru", "server": "127.0.0.1", "port": server_port,
            "transport": "TCP",
            "username": uuid_val or DEFAULT_UUID, "password": uuid_val or DEFAULT_UUID, "udp": True,
        })
    elif protocol == "sudoku":
        proxy.update({
            "type": "sudoku", "server": "127.0.0.1", "port": server_port,
            "key": uuid_val or DEFAULT_UUID, "aead-method": "chacha20-poly1305",
            "table-type": "prefer_entropy", "enable-pure-downlink": False,
            "padding-min": 5, "padding-max": 15, "multiplex": "off",
            "http-mask": False, "udp": True,
        })
    elif protocol == "trojan":
        proxy.update({
            "type": "trojan", "server": "127.0.0.1", "port": server_port,
            "password": uuid_val or DEFAULT_UUID, "sni": "node-test.local",
            "skip-cert-verify": True, "udp": True,
        })
    elif protocol == "tuic":
        if not uuid_val:
            uuid_val = DEFAULT_UUID
        proxy.update({
            "type": "tuic", "server": "127.0.0.1", "port": server_port,
            "uuid": uuid_val, "password": password,
            "sni": "node-test.local", "skip-cert-verify": True, "udp": True,
            "alpn": ["h3"],
        })
    elif protocol == "vless":
        if not uuid_val:
            uuid_val = DEFAULT_UUID
        proxy.update({
            "type": "vless", "server": "127.0.0.1", "port": server_port,
            "uuid": uuid_val, "tls": True, "servername": "node-test.local",
            "skip-cert-verify": True, "udp": True,
        })
    elif protocol == "vmess":
        if not uuid_val:
            uuid_val = DEFAULT_UUID
        proxy.update({
            "type": "vmess", "server": "127.0.0.1", "port": server_port,
            "uuid": uuid_val, "cipher": "auto", "udp": True, "alterId": 0,
        })
    elif protocol == "anytls":
        proxy.update({
            "type": "anytls", "server": "127.0.0.1", "port": server_port,
            "password": uuid_val or DEFAULT_UUID, "sni": "node-test.local",
            "udp": True,
            "skip-cert-verify": True,
        })

    return {
        "mixed-port": mixed_port,
        "socks-port": socks_port,
        "allow-lan": False,
        "bind-address": "127.0.0.1",
        "mode": "rule",
        "log-level": "info",
        "ipv6": False,
        "proxies": [proxy],
        "proxy-groups": [{"name": "proxy", "type": "select", "proxies": [proxy_name]}],
        "rules": ["MATCH,proxy"],
    }


class MihomoProtocolTester:
    def __init__(self, protocol, aerion_bin, rsnode_bin, mihomo_bin, verbose):
        self.protocol = protocol
        self.aerion_bin = aerion_bin
        self.rsnode_bin = rsnode_bin
        self.mihomo_bin = mihomo_bin
        self.verbose = verbose
        self.panel_proc = None
        self.rsnode_proc = None
        self.mihomo_proc = None
        self.tcp_echo = TcpEchoServer()
        self.udp_echo = UdpEchoServer()
        self.workdir = None
        self.mixed_port = 0
        self.socks_port = 0

    def log(self, msg):
        # audit21 L11: --verbose actually changes output.
        prefix = f"  [{self.protocol}] "
        if self.verbose:
            prefix += f"({time.strftime('%H:%M:%S')}) "
        print(prefix + msg, flush=True)

    def run(self):
        self.log("starting with mihomo...")
        try:
            tcp_echo_port = self.tcp_echo.start()
            udp_echo_port = self.udp_echo.start()
            self.log(f"echo TCP:{tcp_echo_port} UDP:{udp_echo_port}")

            # 1. Start simulated panel
            panel_port = free_port(exclude={tcp_echo_port, udp_echo_port})
            node_port = free_port(exclude={panel_port, tcp_echo_port, udp_echo_port})
            self.panel_proc = run_in_background([
                sys.executable,
                str(ROOT / "workflows" / "simulated_panel.py"),
                "--protocol", self.protocol,
                "--node-id", str(NODE_ID),
                "--cipher", "",  # shadowsocks uses SS2022 default
                "--port", str(panel_port),
                "--port-base", str(node_port),
            ], env={**os.environ, "PYTHONUNBUFFERED": "1"})
            time.sleep(0.5)
            if self.panel_proc.poll() is not None:
                stderr = self.panel_proc.stderr.read() if self.panel_proc.stderr else ""
                return False, f"panel died: {stderr}"

            # 2. Create RsNode config
            self.workdir = tempfile.mkdtemp(prefix=f"rsnode-mihomo-{self.protocol}-")
            config_path = os.path.join(self.workdir, "config.toml")
            with open(config_path, "w") as f:
                # Local simulated panel is plain http; the
                # https guard requires the explicit opt-in.
                f.write(f'[panel]\napi = "http://127.0.0.1:{panel_port}"\n')
                f.write("allow_insecure_panel = true\n")
                f.write(f'key = "{PANEL_TOKEN}"\n')
                f.write(f"machine_id = {MACHINE_ID}\n")
                # Echo targets are 127.0.0.1; the private-IP
                # SSRF block (default on) would drop every
                # protocol's traffic. Local test opt-out only.
                f.write("[routing]\nblock_private = false\n")

            # 3. Start RsNode
            self.rsnode_proc = run_in_background(
                [str(self.rsnode_bin), config_path], cwd=self.workdir)

            # 4. Wait for protocol runtime
            marker = "server listening on"
            found, log_out = wait_for_log(self.rsnode_proc, marker, timeout=90)
            if not found:
                self._dump_logs(log_out)
                rc = self.rsnode_proc.poll()
                if rc is not None:
                    return False, f"RsNode exited {rc}: {log_out[-400:]}"
                return False, f"server did not start: {log_out[-300:]}"

            # 5. Extract server port
            server_port = self._extract_server_port(log_out)
            if not server_port:
                return False, "could not determine server port"
            # TCP connect doesn't work for QUIC/UDP protocols (hysteria2, tuic)
            if self.protocol not in ("hysteria2", "tuic"):
                if not wait_for_server("127.0.0.1", server_port, timeout=10):
                    return False, f"server not reachable :{server_port}"
            else:
                time.sleep(2)  # give QUIC server time to bind
            self.log(f"server :{server_port}")

            # 6. Mihomo config
            self.mixed_port = free_port(
                exclude={panel_port, server_port, tcp_echo_port, udp_echo_port})
            self.socks_port = free_port(
                exclude={panel_port, server_port, self.mixed_port,
                         tcp_echo_port, udp_echo_port})
            pw = SS_CLIENT_PASSWORD if self.protocol == "shadowsocks" else DEFAULT_PASSWORD
            uuid_val = DEFAULT_UUID

            # SS UDP via mihomo Alpha panics in sing-shadowsocks2 v0.2.7 read-waiter
            # (addr=0x20). Drive SS with the Aerion SOCKS5 client so TCP+UDP both go
            # through a known-good SS2022 implementation.
            if self.protocol == "shadowsocks":
                aerion_toml = os.path.join(self.workdir, "aerion-client.toml")
                with open(aerion_toml, "w") as f:
                    f.write("[client]\n")
                    f.write('protocol = "shadowsocks"\n')
                    f.write(f'listen = "127.0.0.1:{self.mixed_port}"\n')
                    f.write(f'server = "127.0.0.1:{server_port}"\n')
                    f.write(f'password = "{pw}"\n')
                    f.write(f'security = "{SS_CIPHER}"\n')
                    f.write("udp = true\n")
                self.mihomo_proc = run_in_background(
                    [str(self.aerion_bin), "run", "--config", aerion_toml],
                    cwd=self.workdir,
                    env={**os.environ, "RUST_LOG": "aerion=info"},
                )
                if not wait_for_server("127.0.0.1", self.mixed_port, timeout=15):
                    rc = self.mihomo_proc.poll()
                    logs = drain_proc_output(self.mihomo_proc, timeout=2.0)
                    return False, f"aerion client not started (rc={rc}): {logs[-500:] if logs else 'no output'}"
                self.log("aerion SOCKS5 client ready")
            else:
                # Issue #12: a wrong credential must reach HTTP/3 auth and be
                # rejected; the correct credential must then pass TCP and UDP.
                if self.protocol == "hysteria2":
                    rejected, reason = self._hy2_wrong_password_test(
                        server_port, tcp_echo_port, pw, uuid_val)
                    if not rejected:
                        return False, f"HY2 negative authentication: {reason}"
                    self.log("wrong password rejected at HTTP/3 auth (PASS)")

                config = generate_mihomo_config(
                    self.protocol, server_port, pw, uuid_val,
                    self.mixed_port, self.socks_port)
                import yaml
                mihomo_yaml = os.path.join(self.workdir, "config.yaml")
                with open(mihomo_yaml, "w") as f:
                    yaml.dump(config, f, default_flow_style=False, allow_unicode=True)

                # 7. Start mihomo
                self.mihomo_proc = run_in_background(
                    [str(self.mihomo_bin), "-f", mihomo_yaml,
                     "-d", self.workdir], cwd=self.workdir)
                if not wait_for_server("127.0.0.1", self.mixed_port, timeout=15):
                    import select as _sel
                    stderr = ""
                    if self.mihomo_proc.stderr:
                        try:
                            import fcntl
                            fd = self.mihomo_proc.stderr.fileno()
                            fl = fcntl.fcntl(fd, fcntl.F_GETFL)
                            fcntl.fcntl(fd, fcntl.F_SETFL, fl | os.O_NONBLOCK)
                        except Exception:
                            pass
                        for _ in range(50):
                            if self.mihomo_proc.poll() is not None:
                                break
                            try:
                                data = self.mihomo_proc.stderr.read(4096)
                                if data:
                                    stderr += data
                            except Exception:
                                pass
                    try:
                        self.mihomo_proc.stderr.close()
                    except Exception:
                        pass
                    rc = self.mihomo_proc.poll()
                    return False, f"mihomo not started (rc={rc}): {stderr[-500:-1] if stderr else 'no stderr'}"
                self.log("mihomo ready")

            # 8. TCP echo
            tcp_ok, tcp_msg = self._socks_echo_test(
                self.mixed_port, tcp_echo_port, b"tcp")
            if not tcp_ok:
                for name, proc in [("rsnode", self.rsnode_proc), ("mihomo", self.mihomo_proc)]:
                    logs = drain_proc_output(proc, timeout=2.0)
                    for line in logs[-3000:].strip().split("\n"):
                        self.log(f"  [{name}] {line}")
                return False, f"TCP: {tcp_msg}"
            self.log("TCP PASS")

            # 9. UDP echo
            udp_msg = "skipped"
            if self.protocol in NATIVE_UDP_PROTOCOLS:
                udp_ok, udp_msg = self._udp_echo_test(
                    self.mixed_port, udp_echo_port)
                if udp_ok:
                    self.log("UDP PASS")
                else:
                    self.log(f"UDP FAIL ({udp_msg})")
                    rsnode_logs = drain_proc_output(self.rsnode_proc, timeout=2.0)
                    mihomo_logs = drain_proc_output(self.mihomo_proc, timeout=2.0)
                    if rsnode_logs:
                        for line in rsnode_logs[-3000:].strip().split("\n"):
                            self.log(f"  [rsnode] {line}")
                    if mihomo_logs:
                        for line in mihomo_logs[-3000:].strip().split("\n"):
                            self.log(f"  [mihomo] {line}")
                    return False, f"UDP: {udp_msg}"

            return True, f"TCP ok, UDP {udp_msg}"

        except Exception as exc:
            return False, str(exc)
        finally:
            self.cleanup()

    def _hy2_wrong_password_test(self, server_port, echo_port, password, uuid_val):
        import yaml

        # Use a fresh mihomo process and an isolated config directory so no
        # authenticated QUIC connection or cached config is reused.
        with tempfile.TemporaryDirectory(prefix="hy2-wrong-", dir=self.workdir) as workdir:
            # audit22 L12: exclude server/echo ports already bound.
            port = free_port(exclude={server_port, echo_port})
            socks_port = free_port(exclude={server_port, echo_port, port})
            config = generate_mihomo_config(
                "hysteria2", server_port, password + "-wrong", uuid_val,
                port, socks_port)
            config_path = Path(workdir) / "config.yaml"
            log_path = Path(workdir) / "mihomo.log"
            config_path.write_text(yaml.safe_dump(config), encoding="utf-8")

            with log_path.open("w", encoding="utf-8") as log:
                proc = subprocess.Popen(
                    [str(self.mihomo_bin), "-f", str(config_path), "-d", workdir],
                    cwd=workdir, stdout=log, stderr=subprocess.STDOUT,
                    start_new_session=sys.platform != "win32")
                try:
                    if not wait_for_server("127.0.0.1", port, timeout=15):
                        return False, "wrong-password mihomo did not start"
                    ok, detail = self._socks_echo_test(port, echo_port, b"wrong-auth")
                    if ok:
                        return False, "wrong password unexpectedly reached TCP echo"
                    if proc.poll() is not None:
                        return False, "wrong-password mihomo exited during test"
                finally:
                    kill_process(proc, "mihomo wrong-password")

            logs = log_path.read_text(encoding="utf-8", errors="replace")
            # Both the reported and current releases emit this error after
            # receiving an HTTP response other than HY2's success status 233.
            # A TLS failure, timeout, or dead client must not count as success.
            if "authentication failed, status code: 200" not in logs:
                return False, f"{detail}; missing HTTP/3 auth rejection: {logs[-1500:]}"
            return True, detail

    def _extract_server_port(self, log_out):
        import re
        for line in log_out.split("\n"):
            # audit21/23 L11/L12: only an explicit protocol
            # server listener line counts; health/panel words
            # elsewhere on that line do not disqualify it.
            if "server listening on" not in line.lower():
                continue
            # Bracket IPv6 first: [::1]:8080 (the naive regex
            # captured the 1 inside the address).
            m = re.search(r"server listening on\s+\[[^\]]+\]:(\d{1,5})\b",
                          line, re.IGNORECASE)
            if not m:
                m = re.search(r"server listening on\s+\S+:(\d{1,5})\b",
                              line, re.IGNORECASE)
            if m and 1 <= int(m.group(1)) <= 65535:
                return int(m.group(1))
        return None  # audit16 L24: never guess a port

    def _socks_echo_test(self, proxy_port, echo_port, label):
        try:
            sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=10)
            sock.sendall(b"\x05\x01\x00")
            resp = recv_exact(sock, 2)
            if resp != b"\x05\x00":
                return False, f"bad greeting {resp.hex()}"
            req = b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", echo_port)
            sock.sendall(req)
            # audit22 L12: reply bound-addr length depends on atyp
            # (IPv4/domain/IPv6), not always 10 bytes.
            head = recv_exact(sock, 4)
            if head[0] != 5 or head[1] != 0:
                return False, f"connect rejected ({head[1]})"
            if head[3] == 1:
                recv_exact(sock, 6)
            elif head[3] == 4:
                recv_exact(sock, 18)
            elif head[3] == 3:
                recv_exact(sock, recv_exact(sock, 1)[0] + 2)
            else:
                return False, f"bad atyp {head[3]}"
            # Small delay to let the proxy relay fully establish
            sock.settimeout(15)
            time.sleep(0.3)
            payload = b"hello-" + label + b"-" + self.protocol.encode()[:12]
            sock.sendall(payload)
            echoed = b""
            while len(echoed) < len(payload):
                chunk = sock.recv(len(payload) - len(echoed))
                if not chunk:
                    break
                echoed += chunk
            sock.close()
            if echoed == payload:
                return True, "OK"
            return False, f"mismatch: got {echoed[:50]!r}"
        except Exception as exc:
            return False, str(exc)

    def _udp_echo_test(self, proxy_port, echo_port):
        try:
            control = socket.create_connection(("127.0.0.1", proxy_port), timeout=10)
            control.sendall(b"\x05\x01\x00")
            resp = recv_exact(control, 2)
            if resp != b"\x05\x00":
                control.close()
                return False, f"bad greeting {resp.hex()}"
            control.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
            # Reply length depends on atyp; read the fixed head
            # first, then the address tail, never index blind.
            head = recv_exact(control, 4)
            if head[0] != 5 or head[1] != 0:
                control.close()
                return False, f"UDP assoc rejected ({head[1]})"
            atyp = head[3]
            if atyp == 1:
                resp = recv_exact(control, 6)
                relay_ip = socket.inet_ntoa(resp[0:4])
                relay_port = struct.unpack("!H", resp[4:6])[0]
            elif atyp == 4:
                resp = recv_exact(control, 18)
                relay_ip = socket.inet_ntop(socket.AF_INET6, resp[0:16])
                relay_port = struct.unpack("!H", resp[16:18])[0]
            elif atyp == 3:
                resp = recv_exact(control, recv_exact(control, 1)[0] + 2)
                relay_ip = resp[:-2].decode()
                relay_port = struct.unpack("!H", resp[-2:])[0]
            else:
                control.close()
                return False, f"bad atyp {atyp}"
            family = socket.AF_INET6 if ":" in relay_ip else socket.AF_INET
            udp_sock = socket.socket(family, socket.SOCK_DGRAM)
            udp_sock.settimeout(5)
            target_ip = socket.inet_aton("127.0.0.1")
            payload = b"hello-udp-" + self.protocol.encode()[:12]
            packet = b"\x00\x00\x00\x01" + target_ip + struct.pack("!H", echo_port) + payload
            udp_sock.sendto(packet, (relay_ip, relay_port))
            try:
                response, _ = udp_sock.recvfrom(4096)
                # Relay header addr length depends on atyp.
                if len(response) < 4 or response[:3] != b"\x00\x00\x00":
                    udp_sock.close()
                    control.close()
                    return False, f"bad UDP relay header: {response[:10].hex()}"
                hdr = {1: 10, 4: 22}.get(response[3])
                if response[3] == 3 and len(response) > 4:
                    hdr = 4 + 1 + response[4] + 2
                if hdr is None or len(response) < hdr:
                    udp_sock.close()
                    control.close()
                    return False, f"bad UDP relay header: {response[:10].hex()}"
                echoed = response[hdr:]
                udp_sock.close()
                control.close()
                if echoed == payload:
                    return True, "OK"
                return False, f"mismatch: got {echoed[:50]!r}"
            except socket.timeout:
                udp_sock.close()
                control.close()
                return False, "timeout"
        except Exception as exc:
            return False, str(exc)

    def _dump_logs(self, log_output):
        if not self.workdir:
            return
        log_path = os.path.join(self.workdir, "rsnode.log")
        with open(log_path, "w") as f:
            f.write(log_output)

    def cleanup(self):
        kill_process(self.mihomo_proc, "mihomo")
        kill_process(self.rsnode_proc, "rsnode")
        kill_process(self.panel_proc, "panel")
        self.tcp_echo.stop()
        self.udp_echo.stop()
        if self.workdir:
            import shutil
            try:
                shutil.rmtree(self.workdir, ignore_errors=True)
            except Exception:
                pass


def main():
    parser = argparse.ArgumentParser(
        description="RsNode + Aerion -> mihomo E2E protocol test",
        allow_abbrev=False)
    parser.add_argument("--protocol", help="Test a single protocol")
    parser.add_argument("--only-protocols", help="Comma-separated protocols")
    parser.add_argument("--aerion-bin", help="Path to aerion binary")
    parser.add_argument("--rsnode-bin", dest="rsnode_bin", help="Path to rsnode binary")
    parser.add_argument("--mihomo-bin", help="Path to mihomo binary")
    parser.add_argument("--verbose", "-v", action="store_true")
    # audit22 L12: repeated single-value flags must not last-win.
    seen_flags = set()
    value_flags = {"--protocol", "--only-protocols", "--aerion-bin",
                   "--rsnode-bin", "--mihomo-bin"}
    argv = sys.argv[1:]
    i = 0
    while i < len(argv):
        tok = argv[i]
        i += 1
        if tok == "--":
            break
        if tok.startswith("--"):
            flag = tok.split("=", 1)[0]
            if flag in seen_flags and flag != "--verbose":
                parser.error(f"duplicate flag: {flag}")
            seen_flags.add(flag)
            # audit24 L23: a value shaped like --protocol is
            # the previous flag's value, not a flag.
            if flag in value_flags and "=" not in tok:
                i += 1
    args = parser.parse_args()

    aerion_bin = args.aerion_bin or str(AERION_DIR / "target" / "debug" / f"aerion{BIN_SUFFIX}")
    rsnode_bin = args.rsnode_bin or str(ROOT / "target" / "debug" / f"rsnode{BIN_SUFFIX}")
    mihomo_bin = args.mihomo_bin or os.path.join(os.environ.get("TEMP", "/tmp"), f"mihomo{BIN_SUFFIX}")

    for name, path in [("aerion", aerion_bin), ("rsnode", rsnode_bin), ("mihomo", mihomo_bin)]:
        if not (os.path.isfile(path) and os.access(path, os.X_OK)):
            print(f"ERROR: {name} binary not found: {path}")
            return 1

    if args.only_protocols and args.protocol:
        print("ERROR: --protocol and --only-protocols are mutually exclusive")
        return 2
    if args.only_protocols:
        protocols = [p.strip().lower() for p in
                     args.only_protocols.replace(" ", ",").split(",") if p.strip()]
        if len(set(protocols)) != len(protocols):
            print(f"ERROR: duplicate protocol(s) in --only-protocols: {protocols}")
            return 2
    elif args.protocol:
        protocols = [args.protocol.strip().lower()]
    else:
        protocols = PROTOCOLS
    # audit16 L24: typo'd protocol must fail before any panel
    # starts, not silently test nothing / pass.
    unknown = [p for p in protocols if p not in PROTOCOLS]
    if unknown or not protocols:
        print(f"ERROR: unknown protocol(s): {unknown or protocols}; known: {PROTOCOLS}")
        return 2

    print("=" * 70)
    print("RsNode + Aerion -> mihomo Protocol Integration Test")
    print(f"  aerion: {aerion_bin}")
    print(f"  rsnode: {rsnode_bin}")
    print(f"  mihomo: {mihomo_bin}")
    print(f"  protocols: {protocols}")
    print("=" * 70)

    results = {}
    details = {}
    for proto in protocols:
        print(f"\n--- {proto} (mihomo) ---")
        tester = MihomoProtocolTester(
            proto, aerion_bin, rsnode_bin, mihomo_bin, args.verbose)
        ok, msg = tester.run()
        status = "PASS" if ok else "FAIL"
        print(f"  [{proto}] => {status}: {msg}")
        results[proto] = ok
        details[proto] = msg

    print("\n" + "=" * 70)
    n_pass = sum(1 for v in results.values() if v)
    n_fail = len(results) - n_pass
    print(f"RESULTS: {n_pass}/{len(results)} passed, {n_fail} failed")
    for proto in sorted(results.keys()):
        ok = results[proto]
        print(f"  {proto:20s} {'PASS' if ok else 'FAIL'}  ({details[proto]})")
    print("=" * 70)
    return 0 if n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
