#!/usr/bin/env python3
"""Measure strict WSS delivery with a fixed two-address DNS service in an offline guest."""

import argparse
import hashlib
import json
from contextlib import contextmanager, ExitStack
from pathlib import Path
import random
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlparse
import uuid

import dpi0_lab as lab
import dpi1_lab as wss
from dns_fixture import ADDRESSES, CLIENT, HOST
from tls_capture import pcap_packets, tcp_packet
from transfer import fixture_chunks


HERE = Path(__file__).resolve().parent
PORT, PATH = wss.PORT, wss.PATH
ROLES = ("main", "candidate")
CONDITIONS = ("clean", "drop-a-first", "drop-b-first", "all-drop")
SIZES = {256 * 1024: "short", 256 * 1024 * 1024: "bulk"}
CAPTURE_FILTER = (
    f"tcp port {PORT} and "
    "(tcp[tcpflags] & (tcp-syn|tcp-rst) != 0 or tcp[((tcp[12]&0xf0)>>2):1] = 22)"
)


def workload_plan(condition, trials, controls, seed, roles):
    generator = random.Random(seed)
    conditions = CONDITIONS if condition == "matrix" else (condition,)
    offsets = {arm: generator.randrange(2) for arm in conditions}
    pairs = [(arm, trial) for arm in conditions
             for trial in range(1, (controls if condition == "matrix" and arm in ("clean", "all-drop") else trials) + 1)]
    generator.shuffle(pairs)
    for arm, trial in pairs:
        order = roles[::-1] if (trial + offsets[arm]) % 2 else roles
        reverse = arm == "drop-b-first" or (arm in ("clean", "all-drop") and trial % 2 == 0)
        for role in order:
            yield arm, trial, role, ADDRESSES[::-1] if reverse else ADDRESSES


def blocked_addresses(condition):
    return {"clean": (), "drop-a-first": ADDRESSES[:1], "drop-b-first": ADDRESSES[1:],
            "all-drop": ADDRESSES}[condition]


@contextmanager
def topology():
    with lab.isolated_link(False) as names:
        for ns, address in zip(names, (CLIENT, ADDRESSES[0]), strict=True):
            lab.command("ip", "-n", ns, "addr", "del", f"{address}/30", "dev", lab.UPLINK)
            lab.command("ip", "-n", ns, "addr", "add", f"{address}/29", "dev", lab.UPLINK)
        lab.command("ip", "-n", names[1], "addr", "add", f"{ADDRESSES[1]}/29", "dev", lab.UPLINK)
        client_routes = []
        server_routes = []
        for address in ADDRESSES:
            client_route, = json.loads(lab.command("ip", "-n", names[0], "-j", "route", "get", address).stdout)
            server_route, = json.loads(lab.command("ip", "-n", names[1], "-j", "route", "get", address).stdout)
            if (client_route.get("type", "unicast") != "unicast" or client_route["dev"] != lab.UPLINK
                    or server_route.get("type") != "local" or server_route["dev"] != "lo"):
                raise RuntimeError(f"two usable unicast addresses required: {address}")
            client_routes.append(client_route)
            server_routes.append(server_route)
        etc = Path("/etc/netns") / names[0]
        etc.mkdir(parents=True, exist_ok=False)
        try:
            (etc / "resolv.conf").write_text(f"nameserver {ADDRESSES[0]}\noptions timeout:1 attempts:1\n")
            (etc / "hosts").write_text("127.0.0.1 localhost\n::1 localhost\n")
            yield names, {"client": client_routes, "server": server_routes}
        finally:
            (etc / "resolv.conf").unlink(missing_ok=True)
            (etc / "hosts").unlink(missing_ok=True)
            etc.rmdir()


def start_dns(stack, names, directory, order):
    log = directory / "dns.log"
    dns = wss.launch(stack, names[1], log, sys.executable, str(HERE / "dns_fixture.py"),
                     "--order", "ab" if order == ADDRESSES else "ba")
    if not lab.wait_for(lambda: log.read_text().startswith("READY\n"), 4, (dns,)):
        raise RuntimeError("synthetic DNS stub did not listen")
    addresses = lab.command("getent", "ahostsv4", HOST, ns=names[0]).stdout.splitlines()
    actual = tuple(dict.fromkeys(line.split()[0] for line in addresses))
    if actual != order:
        raise RuntimeError(f"unexpected getaddrinfo order: {actual} (wanted {order})")
    return log, actual


def install_rule(namespace, address, fault):
    target = ("DROP",) if fault == "drop" else ("REJECT", "--reject-with", "tcp-reset")
    lab.command("iptables", "-w", "4", "-A", "INPUT", "-i", lab.UPLINK, "-d", address,
                "-p", "tcp", "--dport", str(PORT), "--syn", "-j", *target, ns=namespace)


def fault_counters(namespace):
    counters = {}
    rules = lab.command("iptables", "-w", "4", "-nvx", "-L", "INPUT", ns=namespace).stdout
    for line in rules.splitlines():
        values = line.split()
        if len(values) >= 9 and values[0].isdigit() and values[2] in ("REJECT", "DROP") and values[8] in ADDRESSES:
            counters[values[8]] = int(values[0])
    return counters


def start_node(stack, names, directory, side, binary, certs, noise, secret):
    config = wss.config(directory, side, "direct", secret, certs, noise, side)
    if side == 1:
        text = config.read_text()
        exact = f"wss://{ADDRESSES[0]}:{PORT}{PATH}"
        if exact not in text:
            raise RuntimeError("unexpected direct WSS fixture listener")
        config.write_text(text.replace(exact, f"wss://0.0.0.0:{PORT}{PATH}"))
    return wss.launch(stack, names[side], directory / f"peer-{side}.log", binary,
                      "--config-file", str(config), "--state-dir", str(config.with_suffix(".state")),
                      "--rpc-portal", lab.RPC)


def wss_probe(address, ca):
    context = ssl.create_default_context(cafile=str(ca))
    with socket.create_connection((address, PORT), timeout=4) as plain:
        with context.wrap_socket(plain, server_hostname=HOST) as connection:
            request = (f"GET {PATH} HTTP/1.1\r\nHost: {HOST}:{PORT}\r\nUpgrade: websocket\r\n"
                       f"Connection: Upgrade\r\nSec-WebSocket-Key: {wss.WS_KEY}\r\nSec-WebSocket-Version: 13\r\n\r\n")
            connection.sendall(request.encode("ascii"))
            header = b""
            while b"\r\n\r\n" not in header and len(header) < 4096:
                chunk = connection.recv(1024)
                if not chunk:
                    break
                header += chunk
            lines = header.split(b"\r\n\r\n", 1)[0].decode("ascii").split("\r\n")
            fields = {name.lower(): value for name, value in (line.split(": ", 1) for line in lines[1:] if ": " in line)}
            if not lines[0].startswith("HTTP/1.1 101 ") or fields.get("sec-websocket-accept") != wss.WS_ACCEPT:
                raise RuntimeError("strict WSS probe did not receive a valid HTTP 101 Upgrade")
            return {"address": address, "status": 101, "tls": connection.version(),
                    "cert_der_sha256": hashlib.sha256(connection.getpeercert(binary_form=True)).hexdigest()}


def preflight(root, certificates, binaries):
    with topology() as (names, routes), tempfile.TemporaryDirectory(prefix="dpi13-preflight-") as temp, ExitStack() as stack:
        directory = Path(temp)
        server = start_node(stack, names, directory, 1, binaries["main"]["core"], certificates,
                            wss.noise_key(directory), uuid.uuid4().hex)
        if not lab.wait_for(lambda: lab.port_listens(names[1], "wss", PORT), 8, (server,)):
            raise RuntimeError("strict WSS preflight listener not ready")
        probes = [json.loads(lab.command(sys.executable, str(HERE / "run_lab.py"), "--wss-probe", address,
                                         "--probe-ca", str(certificates[0]), ns=names[0], timeout=6).stdout)
                  for address in ADDRESSES]
    (root / "endpoint-preflight.json").write_text(json.dumps({"routes": routes, "probes": probes}, indent=2) + "\n")


def make_bodies(directory, seed, workload, size):
    paths, hashes = {}, {}
    for role in ("client", "server"):
        paths[role] = directory / f"{role}.bin"
        digest = hashlib.sha256()
        with paths[role].open("wb") as stream:
            for block in fixture_chunks(seed, workload, role, size):
                stream.write(block)
                digest.update(block)
        hashes[role] = digest.hexdigest()
    return paths, hashes


def transfer_command(side, bodies, size):
    local, remote = lab.INNER if side == "client" else lab.INNER[::-1]
    return (sys.executable, str(HERE / "transfer.py"), side, local, remote,
            str(lab.APP_PORT), str(bodies[side]), str(size), "35")


def ready_tunnels(names, cli):
    tunnels = [lab.active_tunnels(name, cli) for name in names]
    return tunnels if [[t["tunnel_type"] for t in role] for role in tunnels] == [["wss"], ["wss"]] else None


def tunnel_address(tunnels):
    initiator, responder = [side[0] for side in tunnels]
    client_local = urlparse(initiator["local_addr"]["url"])
    configured = urlparse(initiator["remote_addr"]["url"])
    client_remote = urlparse(initiator["resolved_remote_addr"]["url"])
    server_local = urlparse(responder["local_addr"]["url"])
    server_remote = urlparse(responder["resolved_remote_addr"]["url"])
    if not (all(endpoint.scheme == "wss" for endpoint in (client_local, client_remote, server_local, server_remote))
            and (configured.scheme, configured.hostname, configured.port, configured.path, configured.fragment)
            == ("wss", HOST, PORT, PATH, "easytier-tls=verify")
            and client_local.hostname == server_remote.hostname == CLIENT and client_local.port == server_remote.port
            and client_remote.hostname in ADDRESSES and server_local.hostname in (client_remote.hostname, "0.0.0.0")
            and client_remote.port == server_local.port == PORT):
        raise RuntimeError("direct peer endpoints did not match in both namespaces")
    return client_remote.hostname, client_local.port


def server_socket(namespace, selected, client_port):
    expected = [f"{selected}:{PORT}", f"{CLIENT}:{client_port}"]
    sockets = lab.command("ss", "-Hnt", "state", "established", ns=namespace).stdout.splitlines()
    rows = [line.split()[-2:] for line in sockets]
    if rows.count(expected) != 1:
        raise RuntimeError("responder did not have the selected TCP socket")
    return expected


def syn_attempts(pcap):
    attempts = []
    for frame in pcap_packets(pcap):
        parsed = tcp_packet(frame)
        if parsed is None:
            continue
        source, destination, sequence, flags, _, _ = parsed
        if flags & 0x12 == 0x02 and source[0] == CLIENT and destination[0] in ADDRESSES and destination[1] == PORT:
            key = (destination[0], source[1], sequence)
            if key not in attempts:
                attempts.append(key)
    return [address for address, _, _ in attempts]


def run_trial(opts, root, selection, certificates, binaries, bodies, expected):
    condition, trial, build, order = selection
    size = opts.payload_bytes
    dropped = blocked_addresses(condition)
    identifier = f"{condition}-{trial:03d}-{build}"
    capture = root / "pcap" / identifier if opts.condition == "matrix" else None
    row = {"trial": trial, "build": build, "condition": condition, "workload": SIZES[size],
           "stage": "setup", "timing_class": "error", "ok": False,
           "dns": {"order": list(order)}, "dial": {"selected_address": None}, "blocked_addresses": list(dropped)}
    with topology() as (names, routes), tempfile.TemporaryDirectory(prefix="dpi13-trial-") as temp:
        directory = Path(temp)
        row["underlay_routes"] = routes
        try:
            with ExitStack() as stack:
                dns, actual = start_dns(stack, names, directory, order)
                row["dns"]["resolved_order"] = list(actual)
                noise, secret = wss.noise_key(directory), uuid.uuid4().hex
                server = start_node(stack, names, directory, 1, binaries["core"], certificates, noise, secret)
                if not lab.wait_for(lambda: lab.port_listens(names[1], "wss", PORT), 8, (server,)):
                    raise RuntimeError("strict WSS server not ready")
                def responder_tun_ready():
                    result = lab.command("ip", "-n", names[1], "-4", "addr", "show", "dev", lab.TUN, check=False)
                    return f"inet {lab.INNER[1]}/" in result.stdout

                if not lab.wait_for(responder_tun_ready, 8, (server,)):
                    raise RuntimeError("responder TUN address not ready")
                receiver_log = directory / "transfer.log"
                receiver = wss.launch(stack, names[1], receiver_log, *transfer_command("server", bodies, size))
                if not lab.wait_for(lambda: receiver_log.read_text().startswith("READY\n"), 4, (server, receiver)):
                    raise RuntimeError("TUN payload receiver not ready")
                for address in dropped:
                    install_rule(names[1], address, opts.fault)
                stack.enter_context(lab.capture(names, capture, snaplen=4096, expression=(CAPTURE_FILTER,)))
                before = [lab.uplink_tx_bytes(name) for name in names]
                dns_rows = len(dns.read_text().splitlines())
                row["start_ns"] = time.monotonic_ns()
                client = start_node(stack, names, directory, 0, binaries["core"], certificates, noise, secret)
                row["stage"] = "overlay-admission"
                row["tunnels"] = lab.wait_for(lambda: ready_tunnels(names, binaries["cli"]), opts.late_seconds,
                                               (server, client)) or []
                if row["tunnels"]:
                    selected, client_port = tunnel_address(row["tunnels"])
                    if selected in dropped:
                        raise RuntimeError("direct peer used a blocked address")
                    row["dial"]["selected_address"] = selected
                    row["routes"] = [lab.command("ip", "-n", name, "-4", "route", "get", lab.INNER[1 - side]).stdout.strip()
                                     for side, name in enumerate(names)]
                    if any(not re.search(rf"\bdev {lab.TUN}\b", route) for route in row["routes"]):
                        raise RuntimeError("payload route did not use both TUN interfaces")
                    row["stage"] = "tun-delivery"
                    report = lab.command(*transfer_command("client", bodies, size), ns=names[0], timeout=80)
                    if receiver.wait(8):
                        raise RuntimeError("TUN payload responder failed")
                    row["a_to_b"] = json.loads(receiver_log.read_text().splitlines()[-1])
                    row["b_to_a"] = json.loads(report.stdout)
                    for direction, sender in (("a_to_b", "client"), ("b_to_a", "server")):
                        item = row[direction]
                        if item["bytes"] != size or item["sha256"] != expected[sender]:
                            raise RuntimeError(f"invalid {direction} payload length or SHA-256")
                    row["dial"]["server_socket"] = server_socket(names[1], selected, client_port)
                    first = row["a_to_b"]["first_byte_ns"]
                    row["first_useful_ms"] = (first - row["start_ns"]) / 1e6
                    row["delivery_ms"] = (row["b_to_a"]["last_byte_ns"] - row["start_ns"]) / 1e6
                    if row["delivery_ms"] <= opts.deadline_seconds * 1000:
                        row["timing_class"] = "initial"
                    elif row["delivery_ms"] <= opts.late_seconds * 1000:
                        row["timing_class"] = "late"
                    else:
                        row["timing_class"] = "after-window"
                    row["stage"] = "complete"
                    row["ok"] = True
                else:
                    row["timing_class"] = "unavailable"
                row["wire_tx_bytes"] = [lab.uplink_tx_bytes(name) - start for name, start in zip(names, before, strict=True)]
                row["fault_counters"] = fault_counters(names[1])
                row["dns"]["queries"] = [json.loads(line) for line in dns.read_text().splitlines()[dns_rows:]]
        except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as error:
            row.update(ok=False, timing_class="error", error=type(error).__name__)
            print(f"DPI0 dpi13 {identifier} at {row['stage']}: {error}", flush=True)
    if capture is not None:
        pcaps = [capture.with_name(f"{capture.name}-{side}.pcap") for side in ("a", "b")]
        if all(path.is_file() for path in pcaps):
            row["dial"]["syn_attempts"] = [syn_attempts(path) for path in pcaps]
            row["pcap"] = [{"path": str(path.relative_to(root)), "sha256": lab.sha256(path)} for path in pcaps]
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wss-probe", choices=ADDRESSES)
    parser.add_argument("--probe-ca", type=Path)
    parser.add_argument("--binaries", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--condition", choices=("matrix", *CONDITIONS), default="matrix")
    parser.add_argument("--fault", choices=("drop", "reject"), default="drop")
    parser.add_argument("--trials", type=int, default=20)
    parser.add_argument("--control-trials", type=int, default=5)
    parser.add_argument("--seed", type=int, default=20261213)
    parser.add_argument("--payload-bytes", type=int, choices=SIZES, default=256 * 1024)
    parser.add_argument("--deadline-seconds", type=int, default=4)
    parser.add_argument("--late-seconds", type=int, default=8)
    opts = parser.parse_args()
    if opts.wss_probe:
        print(json.dumps(wss_probe(opts.wss_probe, opts.probe_ca)))
        return
    if not opts.binaries or not opts.output:
        parser.error("--binaries and --output are required for an experiment")
    if min(opts.trials, opts.control_trials, opts.deadline_seconds) < 1 or opts.late_seconds <= opts.deadline_seconds:
        parser.error("use positive counts and a late cutoff after the delivery deadline")
    opts.output.mkdir(parents=True, exist_ok=True)
    if any(opts.output.iterdir()):
        parser.error("the evidence directory must be empty")
    builds = json.loads(opts.binaries.read_text())
    roles = tuple(role for role in ROLES if role in builds)
    binaries = {role: {app: str(opts.binaries.parent / f"{role}-{app}") for app in ("core", "cli")} for role in roles}
    verified = {role: {} for role in roles}
    for role, apps in binaries.items():
        for app, path in apps.items():
            verified[role][f"easytier-{app}"] = lab.sha256(Path(path))
            if verified[role][f"easytier-{app}"] != builds[role]["executables"][f"easytier-{app}"]:
                raise RuntimeError(f"{role} {app} differs from its pinned build")
    manifest = {"schema": 1, "seed": opts.seed, "trials": opts.trials, "control_trials": opts.control_trials,
                "condition": opts.condition, "fault": opts.fault, "roles": list(roles),
                "payload_bytes": opts.payload_bytes, "workload": SIZES[opts.payload_bytes],
                "deadline_seconds": opts.deadline_seconds, "late_seconds": opts.late_seconds,
                "hostname": HOST, "port": PORT, "path": PATH, "addresses": list(ADDRESSES), "client_address": CLIENT,
                "mtu": 1280, "strict": True, "fixture": "dpi11-shake256", "build_sha256": verified}
    with tempfile.TemporaryDirectory(prefix="dpi13-fixtures-") as temp:
        directory = Path(temp)
        certificates = wss.pki(directory)
        manifest["ca_sha256"], manifest["leaf_sha256"] = [lab.sha256(path) for path in certificates[:2]]
        bodies, expected = make_bodies(directory, opts.seed, SIZES[opts.payload_bytes], opts.payload_bytes)
        (opts.output / "lab-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        preflight(opts.output, certificates, binaries)
        if opts.condition == "matrix":
            (opts.output / "pcap").mkdir()
        with (opts.output / "trials.jsonl").open("x") as stream:
            for selection in workload_plan(opts.condition, opts.trials, opts.control_trials, opts.seed, roles):
                row = run_trial(opts, opts.output, selection, certificates, binaries[selection[2]], bodies, expected)
                print(json.dumps(row, sort_keys=True), file=stream, flush=True)
                print(f"DPI0 dpi13 {selection[0]} {selection[1]} {selection[2]} {row['timing_class']}", flush=True)


if __name__ == "__main__":
    main()
