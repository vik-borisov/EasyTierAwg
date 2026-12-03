#!/usr/bin/env python3
"""Probe stock Go AWG and EasyTier's pinned WireSock engine on kernel TUNs."""

import argparse
import base64
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import platform
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time
import uuid


OUTER = ("192.0.2.1", "192.0.2.2")
INNER = ("10.197.83.1", "10.197.83.2")
INNER_V6 = ("2001:db8:20::1", "2001:db8:20::2")
S = (20, 24, 28, 32)
H = (169887817, 390382747, 1033691040, 1526332224)
PORT = 31123
APP_PORT = 32400
MTU = 1280
SIZE = 256 * 1024
RPC = "127.0.0.1:25888"


def command(*args, ns=None, timeout=8, check=True, **kwargs):
    argv = ["ip", "netns", "exec", ns, *args] if ns else args
    return subprocess.run(argv, capture_output=True, timeout=timeout, check=check, **kwargs)


def start(ns, logfile, *args):
    with logfile.open("wb") as stream:
        return subprocess.Popen(["ip", "netns", "exec", ns, *args], stdout=stream, stderr=subprocess.STDOUT)


def stop(process, sig=signal.SIGTERM):
    if process.poll() is not None:
        return
    process.send_signal(sig)
    try:
        process.wait(3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def wait_for(predicate, seconds, processes=()):
    deadline = time.monotonic() + seconds
    while True:
        for process in processes:
            if process.poll() is not None:
                raise RuntimeError(f"helper exited with {process.returncode}")
        result = predicate()
        if result or time.monotonic() >= deadline:
            return result
        time.sleep(0.10)


def sha256(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def keypair(directory, name):
    path = directory / f"{name}.pem"
    command("openssl", "genpkey", "-algorithm", "X25519", "-out", path)
    secret = command("openssl", "pkey", "-in", path, "-outform", "DER").stdout[-32:]
    public = command("openssl", "pkey", "-in", path, "-outform", "DER", "-pubout").stdout[-32:]
    return secret, public


@contextmanager
def isolated_link():
    token = uuid.uuid4().hex[:8]
    names = (f"awg007-{token}-a", f"awg007-{token}-b")
    interfaces = (f"awgr{token}", f"awgg{token}")
    created = []
    try:
        for ns in names:
            command("ip", "netns", "add", ns)
            created.append(ns)
        command("ip", "-n", names[0], "link", "add", "underlay", "type", "veth",
                "peer", "name", "underlay", "netns", names[1])
        for index, ns in enumerate(names):
            command("ip", "-n", ns, "addr", "add", f"{OUTER[index]}/30", "dev", "underlay")
            command("ip", "-n", ns, "link", "set", "underlay", "mtu", str(MTU), "up")
            command("ip", "-n", ns, "link", "set", "lo", "up")
            for family in ("-4", "-6"):
                require(not command("ip", "-n", ns, family, "route", "show", "default").stdout.strip(),
                        "unexpected underlay default route")
        yield names, interfaces
    finally:
        for ns in reversed(created):
            command("ip", "netns", "delete", ns)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


@contextmanager
def capture(names, output, label):
    processes = []
    try:
        for side, ns in zip(("a", "b"), names, strict=True):
            pcap = output / f"{label}-{side}.pcap"
            log = pcap.with_suffix(".tcpdump.log")
            process = start(ns, log, "tcpdump", "--immediate-mode", "-nn", "-U", "-i", "underlay",
                            "-s", "1536", "-c", "64", "-Z", "root", "-w", pcap,
                            "ip and host 192.0.2.1 and host 192.0.2.2")
            processes.append((process, log))
            require(wait_for(lambda: b"listening on" in log.read_bytes(), 5, (process,)), "capture startup")
        yield
    finally:
        for process, _ in processes:
            stop(process, signal.SIGINT)
    for process, log in processes:
        require(process.returncode == 0 and b"0 packets dropped by kernel" in log.read_bytes(),
                f"invalid capture {log.name}")


def uapi(path, action, settings=()):
    request = "\n".join((f"{action}=1", *settings)) + "\n\n"
    with socket.socket(socket.AF_UNIX) as control:
        control.settimeout(4)
        control.connect(str(path))
        control.sendall(request.encode())
        data = bytearray()
        while not data.endswith(b"\n\n"):
            part = control.recv(4096)
            if not part:
                break
            data.extend(part)
    state = dict(line.split("=", 1) for line in data.decode().splitlines() if "=" in line)
    require(state.get("errno") == "0", f"UAPI {action} failed for {path.name}, errno {state.get('errno')}")
    return state


def configure(path, private, remote_public, index, header_key, endpoint=True, fast=True):
    entries = [f"private_key={private.hex()}", f"listen_port={PORT + index}", "replace_peers=true",
               "jc=0", "jmin=0", "jmax=0"]
    if header_key is not None:
        entries.append(f"header_protection_key={header_key.hex()}")
    for field, (size, magic) in enumerate(zip(S, H, strict=True), 1):
        entries.extend((f"s{field}={size}", f"h{field}={magic}-{magic + 5}"))
    if fast:
        entries.extend(("rekey_after_time=2", "rekey_timeout=1"))
    entries.append(f"public_key={remote_public.hex()}")
    if endpoint:
        entries.append(f"endpoint={OUTER[1 - index]}:{PORT + 1 - index}")
    entries.extend((f"allowed_ip={INNER[1 - index]}/32", f"allowed_ip={INNER_V6[1 - index]}/128"))
    if not endpoint:
        entries.append("allowed_ip=0.0.0.0/0")
    uapi(path, "set", entries)


def handshake(path):
    state = uapi(path, "get")
    return int(state.get("last_handshake_time_sec", "0")) * 1_000_000_000 + int(
        state.get("last_handshake_time_nsec", "0"))


def link_state(ns, name):
    result = command("ip", "-n", ns, "-j", "-d", "link", "show", "dev", name, check=False)
    return json.loads(result.stdout)[0] if result.returncode == 0 else None


def add_tun_addresses(ns, name, index):
    command("ip", "-n", ns, "link", "set", "dev", name, "mtu", str(MTU), "up")
    command("ip", "-n", ns, "addr", "add", f"{INNER[index]}/24", "dev", name)
    command("ip", "-n", ns, "-6", "addr", "add", f"{INNER_V6[index]}/64", "dev", name, "nodad")


def require_tun(ns, name, index, expected_mtu=MTU):
    state = link_state(ns, name)
    require(state and state.get("linkinfo", {}).get("info_kind") == "tun", f"{name} must be a real kernel TUN")
    require(expected_mtu is None or state["mtu"] == expected_mtu,
            f"{name} reports MTU {state['mtu']}, expected {expected_mtu}")
    route = command("ip", "-n", ns, "-j", "route", "get", INNER[1 - index]).stdout
    require(json.loads(route)[0].get("dev") == name, f"peer route bypasses {name}")
    return {"name": name, "kind": state["linkinfo"]["info_kind"], "mtu": state["mtu"]}


def payload(seed, token, side):
    return hashlib.shake_256(f"awg-linux-interop/{seed}/{token}/{side}".encode()).digest(SIZE)


def receive(connection, expected):
    received = bytearray()
    while len(received) < SIZE:
        part = connection.recv(min(65536, SIZE - len(received)))
        if not part:
            break
        received.extend(part)
    require(received == expected, f"received {len(received)} invalid bytes")
    return {"bytes": len(received), "sha256": hashlib.sha256(received).hexdigest()}


def exchange(side, token, seed):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as app:
        app.settimeout(7)
        app.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, 1000)
        wanted = payload(seed, token, 1 - side)
        sent = payload(seed, token, side)
        if side == 1:
            app.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            app.bind((INNER[1], APP_PORT))
            app.listen(1)
            print("READY", flush=True)
            connection, address = app.accept()
            with connection:
                require(address[0] == INNER[0], "incorrect TUN peer")
                connection.settimeout(7)
                observation = receive(connection, wanted)
                connection.sendall(sent)
        else:
            app.bind((INNER[0], 0))
            app.connect((INNER[1], APP_PORT))
            app.sendall(sent)
            observation = receive(app, wanted)
    print(json.dumps(observation), flush=True)


def transfer(names, token, seed, directory):
    log = directory / f"{token}-payload.log"
    args = (sys.executable, __file__, "--token", token, "--seed", str(seed))
    server = start(names[1], log, *args, "--exchange", "1")
    try:
        require(wait_for(lambda: log.read_text().startswith("READY\n"), 4, (server,)), "payload receiver did not start")
        result = command(*args, "--exchange", "0", ns=names[0], timeout=15)
        require(server.wait(8) == 0, "payload receiver did not confirm SHA-256")
        return {"a_to_b": json.loads(log.read_text().splitlines()[-1]),
                "b_to_a": json.loads(result.stdout)}
    finally:
        stop(server)


def ping(names, interfaces, side, ip_size=84, v6=False):
    header = 48 if v6 else 28
    dest = (INNER_V6 if v6 else INNER)[1 - side]
    output = command("ping", "-6" if v6 else "-4", "-n", "-c", "1", "-W", "2", "-M", "do",
                     "-I", interfaces[side], "-s", str(ip_size - header), dest,
                     ns=names[side], check=False, timeout=4)
    return {"direction": "a_to_b" if side == 0 else "b_to_a", "ip_size": ip_size,
            "family": "ipv6" if v6 else "ipv4", "delivered": output.returncode == 0}


def start_go(options, ns, interface, directory):
    proc = start(ns, directory / "go.log", options.cli, "-f", interface)
    path = Path("/var/run/amneziawg") / f"{interface}.sock"
    try:
        require(wait_for(lambda: path.is_socket(), 6, (proc,)), "stock Go UAPI startup")
        return proc, path
    except Exception:
        stop(proc)
        raise


def stock_pair(options, output, label, mode, state, first_side=0, protected=True):
    with isolated_link() as (names, interfaces), tempfile.TemporaryDirectory(prefix="awg007-") as temp:
        directory = Path(temp)
        first, second = keypair(directory, "rust"), keypair(directory, "go")
        header_key = secrets.token_bytes(32) if protected else None
        rust = start(names[0], directory / "rust.log", options.core, interfaces[0], mode)
        try:
            go, go_socket = start_go(options, names[1], interfaces[1], directory)
            try:
                rust_socket = Path("/var/run/wireguard") / f"{interfaces[0]}.sock"
                require(wait_for(lambda: rust_socket.is_socket(), 6, (rust,)), "Rust UAPI startup")
                for index in range(2):
                    add_tun_addresses(names[index], interfaces[index], index)
                state["tuns"] = [require_tun(names[i], interfaces[i], i) for i in range(2)]
                state["header_protection"] = protected
                with capture(names, output, label):
                    configure(rust_socket, first[0], second[1], 0, header_key)
                    configure(go_socket, second[0], first[1], 1, header_key)
                    if mode == "quic":
                        state["initial_handshake_ns"] = handshake(go_socket)
                        require(state["initial_handshake_ns"] == 0, "fresh Go peer already has a handshake")
                        state["attempts"] = []
                        for side in (first_side, 1 - first_side):
                            attempt = ping(names, interfaces, side)
                            attempt["go_handshake_ns"] = handshake(go_socket)
                            state["attempts"].append(attempt)
                        state["go_handshake"] = handshake(go_socket)
                        if any(row["delivered"] for row in state["attempts"]):
                            state["delivery"] = transfer(names, f"{label}-payload", options.seed, directory)
                        return
                    state["initial"] = transfer(names, f"{label}-initial", options.seed, directory)
                    initial_time = handshake(go_socket)
                    require(initial_time > 0, "stock Go did not record the initial handshake")
                    state["initial_handshake_ns"] = initial_time
                    state["pid_initial"] = [rust.pid, go.pid]
                    if label != "stock-matched":
                        return
                    time.sleep(2.5)
                    after = 0
                    for turn in range(6):
                        ping(names, interfaces, turn % 2)
                        after = handshake(go_socket)
                        if after > initial_time:
                            break
                        time.sleep(0.3)
                    require(after > initial_time, "timed rekey did not advance Go's handshake timestamp")
                    state["timed_rekey"] = {
                        "handshake_ns": after, "pids": [rust.pid, go.pid],
                        "remote_public_key_sha256": hashlib.sha256(second[1]).hexdigest(),
                        "delivery": transfer(names, f"{label}-timed", options.seed, directory),
                    }
                    state["mtu_boundary"] = [ping(names, interfaces, side, MTU, v6)
                                             for v6 in (False, True) for side in range(2)]
                    new_key = keypair(directory, "go-rotated")
                    configure(go_socket, new_key[0], first[1], 1, header_key)
                    stale = ping(names, interfaces, 0)
                    require(not stale["delivered"], "delivery with stale static peer key")
                    require(handshake(go_socket) == 0, "rotated peer accepted stale-key handshake")
                    configure(rust_socket, first[0], new_key[1], 0, header_key)
                    delivery = transfer(names, f"{label}-rotated", options.seed, directory)
                    new_time = handshake(go_socket)
                    require(new_time > after, "static key replacement did not create a new handshake")
                    state["static_rotation"] = {
                        "handshake_ns": new_time, "pids": [rust.pid, go.pid],
                        "remote_public_key_sha256": hashlib.sha256(new_key[1]).hexdigest(),
                        "stale_key": stale, "delivery": delivery,
                    }
            finally:
                stop(go)
        finally:
            stop(rust)


def write_core_config(directory, interface, key, remote, header_key, imitation):
    profile = directory / "awg.toml"
    b64 = lambda data: base64.b64encode(data).decode()
    lines = [f'private_key = "{b64(key)}"', f'peer_public_key = "{b64(remote)}"',
             f'header_protection_key = "{b64(header_key)}"',
             f'protocol_imitation = "{imitation}"']
    for i, (size, magic) in enumerate(zip(S, H, strict=True), 1):
        lines += [f"s{i} = {size}", f"h{i} = [{magic}, {magic + 5}]"]
    profile.write_text("\n".join(lines) + "\n")
    profile.chmod(0o600)
    config = directory / "node.toml"
    config.write_text(f'''instance_name = "awg007"
ipv4 = "{INNER[0]}/24"
listeners = []
stun_servers = []
stun_servers_v6 = []
tcp_stun_servers = []
amneziawg_profile = "{profile}"

[network_identity]
network_name = "awg-linux-interop"
network_secret = "{secrets.token_hex(16)}"

[flags]
dev_name = "{interface}"
no_tun = false
mtu = {MTU}
enable_ipv6 = false
disable_p2p = true
disable_upnp = true
disable_udp_hole_punching = true
disable_tcp_hole_punching = true

[[peer]]
uri = "awg://{OUTER[1]}:{PORT + 1}"
''')
    return config


def overlays(options, ns):
    result = command(options.easytier_cli, "-p", RPC, "-v", "peer", "list",
                     ns=ns, timeout=3, check=False)
    if result.returncode != 0:
        return None
    rows = json.loads(result.stdout)
    return [connection["tunnel"]["tunnel_type"]
            for row in rows for connection in (row.get("peer") or {}).get("conns", [])
            if connection.get("tunnel") and not connection.get("is_closed", False)]


def product_pair(options, output, label, mode, state):
    with isolated_link() as (names, interfaces), tempfile.TemporaryDirectory(prefix="awg007-core-") as temp:
        directory = Path(temp)
        first, second = keypair(directory, "easytier"), keypair(directory, "go")
        header_key = secrets.token_bytes(32)
        go, go_socket = start_go(options, names[1], interfaces[1], directory)
        try:
            add_tun_addresses(names[1], interfaces[1], 1)
            configure(go_socket, second[0], first[1], 1, header_key, endpoint=False, fast=False)
            cfg = write_core_config(directory, interfaces[0], first[0], second[1], header_key, mode)
            with capture(names, output, label):
                core = start(names[0], directory / "core.log", options.easytier_core, "--config-file", cfg,
                             "--state-dir", directory / "state", "--rpc-portal", RPC)
                try:
                    ready = wait_for(lambda: overlays(options, names[0]) is not None, 10, (core,))
                    require(ready, "actual EasyTier status service did not start")
                    if mode == "none":
                        wait_for(lambda: handshake(go_socket) > 0, 8, (core, go))
                    else:
                        time.sleep(3)
                    require(wait_for(lambda: link_state(names[0], interfaces[0]), 5, (core, go)),
                            "actual EasyTier TUN did not appear")
                    state["tun"] = require_tun(names[0], interfaces[0], 0, expected_mtu=None)
                    state["attempts"] = [ping(names, interfaces, side) for side in range(2)]
                    state["go_handshake_ns"] = handshake(go_socket)
                    state["overlay_tunnels"] = overlays(options, names[0])
                    require(state["overlay_tunnels"] is not None, "failed to query EasyTier's overlay peers")
                    if any(row["delivered"] for row in state["attempts"]):
                        state["delivery"] = transfer(names, f"{label}-payload", options.seed, directory)
                finally:
                    stop(core)
        finally:
            stop(go)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", type=Path)
    parser.add_argument("--cli", type=Path)
    parser.add_argument("--easytier-core", type=Path, default=Path("https-edge"))
    parser.add_argument("--easytier-cli", type=Path, default=Path("endpoint-ech"))
    parser.add_argument("--output", type=Path)
    parser.add_argument("--exchange", type=int, choices=(0, 1))
    parser.add_argument("--token")
    parser.add_argument("--seed", type=int, default=20261202)
    parser.add_argument("--trials", type=int, default=1)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--blocked-seconds", type=float)
    options = parser.parse_args()
    if options.exchange is not None:
        exchange(options.exchange, options.token, options.seed)
        return 0
    if options.trials != 1 or options.workers != 1:
        parser.error("this experiment runs once with one worker, replay using a fresh VM")
    if not options.core or not options.cli or options.output is None:
        parser.error("--core, --cli and --output are required")
    if platform.system() != "Linux" or os.geteuid() != 0 or not Path("/dev/net/tun").exists():
        parser.error("requires Linux root, network namespaces and /dev/net/tun")
    for attr in ("core", "cli", "easytier_core", "easytier_cli"):
        setattr(options, attr, getattr(options, attr).resolve(strict=True))
    output = options.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    manifest = {"kernel": platform.release(), "architecture": platform.machine(),
                "seed": options.seed, "size": SIZE, "outer_mtu": MTU, "tun_mtu": MTU,
                "underlay": OUTER, "overlay": INNER, "s": S, "h": H, "jc": 0,
                "binaries": {attr: sha256(getattr(options, attr))
                             for attr in ("core", "cli", "easytier_core", "easytier_cli")}}
    (output / "lab-manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    arms = (
        (stock_pair, "stock-matched", "plain", {}),
        (stock_pair, "stock-matched-nohp", "plain", {"protected": False}),
        (stock_pair, "stock-imit-rust-first", "quic", {"first_side": 0}),
        (stock_pair, "stock-imit-go-first", "quic", {"first_side": 1}),
        (stock_pair, "stock-imit-nohp-rust-first", "quic", {"first_side": 0, "protected": False}),
        (stock_pair, "stock-imit-nohp-go-first", "quic", {"first_side": 1, "protected": False}),
        (product_pair, "easytier-matched", "none", {}),
        (product_pair, "easytier-quic-imitation", "quic", {}),
    )
    summary = {}
    for arm, label, mode, kwargs in arms:
        state = {}
        summary[label] = state
        try:
            arm(options, output, label, mode, state, **kwargs)
            state["status"] = "passed"
        except Exception as error:
            state["status"] = "error"
            state["error"] = str(error)
        print(f"DPI0 awg007 {label} {state['status']} {state.get('error', '')}", flush=True)
        (output / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    return 0 if all(row["status"] == "passed" for row in summary.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
