"""A loopback-only EasyTier/AWG peer and TCP responder for a disposable Android emulator."""
import json
from pathlib import Path
import secrets
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
import uuid
from urllib.parse import urlsplit


class FixtureError(RuntimeError):
    """Contains only diagnostics suitable for public CI logs."""


def free_port(kind):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class MarkerHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(2)
        try:
            if self.rfile.readline(64) == b"EasyTier probe\n":
                self.wfile.write(self.server.reply)
        except OSError:
            pass


def profile(path, *, name, hostname, instance_id, ip, secret, listeners,
            routes=None, peer=None, exit_node=None, banner_port=None, dns=False):
    lines = [
        f'instance_name = "{name}"',
        f'instance_id = "{instance_id}"',
        f'hostname = "{hostname}"',
        f'ipv4 = "{ip}/24"',
        f'listeners = {json.dumps(listeners)}',
        'stun_servers = []',
        'stun_servers_v6 = []',
        'tcp_stun_servers = []',
    ]
    if routes is not None:
        lines.append(f'routes = {json.dumps(routes)}')
    if exit_node:
        lines.append(f'exit_nodes = {json.dumps([exit_node])}')
    if banner_port is not None:
        lines.append(f'tcp_whitelist = ["{banner_port}"]')
    if peer:
        lines.extend(['[[peer]]', f'uri = "{peer}"'])
    if dns:
        lines.extend(['[dns]', 'domain = "easytier.test."'])
    lines.extend([
        '[network_identity]',
        f'network_name = "{name}"',
        f'network_secret = "{secret}"',
        '[flags]',
        f'accept_dns = {str(dns).lower()}',
        f'no_tun = {str(banner_port is not None).lower()}',
        'enable_ipv6 = false',
        'bind_device = false',
        'disable_p2p = true',
        'disable_upnp = true',
        'disable_udp_hole_punching = true',
        'disable_tcp_hole_punching = true',
        'disable_sym_hole_punching = true',
    ])
    with path.open("x", encoding="utf-8") as output:
        path.chmod(0o600)
        output.write("\n".join(lines) + "\n")


def direct_connection(pairs, hostname, listener, generation):
    empty = {"direct": False, "generation": generation}
    if not isinstance(pairs, list):
        raise FixtureError("Unexpected peer-list format")
    for pair in pairs:
        route = pair.get("route") or {}
        peer = pair.get("peer") or {}
        peer_id = route.get("peer_id")
        if (route.get("hostname") != hostname or not peer_id or route.get("cost") != 1
                or route.get("next_hop_peer_id") != peer_id or peer.get("peer_id") != peer_id):
            continue
        for conn in peer.get("conns", []):
            tunnel = conn.get("tunnel") or {}
            local = (tunnel.get("local_addr") or {}).get("url", "")
            remote = (tunnel.get("remote_addr") or {}).get("url", "")
            # The protobuf serializer omits boolean fields with their default value (false).
            if (conn.get("peer_id") != peer_id or conn.get("is_client", False) is not False
                    or conn.get("is_closed", False) is not False or not conn.get("conn_id")
                    or tunnel.get("tunnel_type") != "awg" or local != listener
                    or urlsplit(remote).scheme != "awg" or urlsplit(remote).hostname != "127.0.0.1"):
                continue
            stats = conn.get("stats") or {}
            return {"direct": True, "generation": generation, "connection_id": conn["conn_id"],
                    "peer_id": peer_id, "next_hop_peer_id": route["next_hop_peer_id"],
                    "rx_bytes": int(stats.get("rx_bytes", 0)), "tx_bytes": int(stats.get("tx_bytes", 0)),
                    "local_endpoint": local, "remote_endpoint": remote}
    return empty


class RoutingFixture:
    ip = "10.239.118.1"
    client_ip = "10.239.118.2"
    client_cidr = "10.239.118.0/24"
    second_ip = "10.240.119.2"
    second_cidr = "10.240.119.0/24"

    def __init__(self, directory, core, cli):
        self.directory = Path(directory)
        self.core = Path(core).resolve()
        self.cli = Path(cli).resolve()
        tag = secrets.token_hex(4)
        self.client_name = "awg-ci-" + tag
        self.second_name = "local-ci-" + tag
        self.client_hostname = "android-" + tag
        self.second_hostname = "local-" + tag
        self.host_name = "peer-" + tag
        self.host = self.host_name + ".easytier.test"
        self.host_id = str(uuid.uuid4())
        self.client_id = str(uuid.uuid4())
        self.second_id = str(uuid.uuid4())
        self.marker = "EasyTier-" + secrets.token_hex(12)
        self.generation = 0
        self.process = None

    def __enter__(self):
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(prefix="routing-", dir=self.directory)
        self.root = Path(self.temp.name).resolve()
        self.android_profile = self.root / "android.toml"
        self.second_profile = self.root / "local.toml"
        self.host_profile = self.root / "peer.toml"
        self.server = None
        self.thread = None
        try:
            self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), MarkerHandler)
            self.server.daemon_threads = True
            self.server.reply = (self.marker + "\n").encode("ascii")
            self.probe_port = self.server.server_address[1]
            self.rpc = f"127.0.0.1:{free_port(socket.SOCK_STREAM)}"
            awg_port = free_port(socket.SOCK_DGRAM)
            self.listener = f"awg://127.0.0.1:{awg_port}"
            self.awg_target = f"awg://10.0.2.2:{awg_port}"
            secret = secrets.token_urlsafe(32)
            profile(self.host_profile, name=self.client_name, hostname=self.host_name,
                    instance_id=self.host_id, ip=self.ip, secret=secret, listeners=[self.listener],
                    banner_port=self.probe_port)
            profile(self.android_profile, name=self.client_name, hostname=self.client_hostname,
                    instance_id=self.client_id, ip=self.client_ip, secret=secret, listeners=[],
                    routes=[self.client_cidr, "10.0.2.2/32"], peer=self.awg_target, exit_node=self.ip, dns=True)
            profile(self.second_profile, name=self.second_name, hostname=self.second_hostname,
                    instance_id=self.second_id, ip=self.second_ip, secret=secrets.token_urlsafe(32),
                    listeners=[], routes=[self.second_cidr])
            self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
            self.thread.start()
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def start(self):
        if self.process is not None:
            raise FixtureError("Peer already started")
        self.process = subprocess.Popen(
            [str(self.core), "--state-dir", str(self.root / "state"), "--config-file",
             str(self.host_profile), "--rpc-portal", self.rpc],
            cwd=self.root, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.generation += 1
        deadline = time.monotonic() + 30
        while self.process.poll() is None and time.monotonic() < deadline:
            try:
                self.snapshot()
                return
            except FixtureError:
                time.sleep(0.3)
        code = self.process.poll()
        self.stop()
        raise FixtureError(f"Peer did not open its instance RPC (exit code {code})")

    def snapshot(self):
        if self.process is None or self.process.poll() is not None:
            raise FixtureError("Peer process is not running")
        try:
            result = subprocess.run(
                [str(self.cli), "--rpc-portal", self.rpc, "--instance-id", self.host_id,
                 "--output", "json", "--verbose", "peer", "list"], check=True, timeout=4,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            pairs = json.loads(result.stdout)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            raise FixtureError("Peer RPC did not return valid JSON") from error
        return direct_connection(pairs, self.client_hostname, self.listener, self.generation)

    def stop(self):
        if self.process is None:
            return
        self.process.terminate()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=5)
        self.process = None

    def __exit__(self, exc_type, value, trace):
        try:
            self.stop()
        finally:
            if self.server is not None:
                if self.thread is not None and self.thread.is_alive():
                    self.server.shutdown()
                    self.thread.join()
                self.server.server_close()
            self.temp.cleanup()
