#!/usr/bin/env python3
"""Measure explicit EasyTier transports in disposable Linux network namespaces."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import random
import re
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import uuid


OUTER = ("192.0.2.1", "192.0.2.2")
INNER = ("10.203.42.1", "10.203.42.2")
UPLINK = "dpi-link"
TUN = "dpitun"
TUNNEL_PORT = 31123
APP_PORT = 28301
RPC = "127.0.0.1:25888"
SIZE = 256 * 1024
TRANSPORTS = ("wss", "quic", "awg")
CONDITIONS = ("open", "udp-blocked")


def command(*args, ns=None, timeout=5, check=True):
    argv = ["ip", "netns", "exec", ns, *args] if ns else args
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=check)


def start(ns, logfile, *args):
    with logfile.open("wb") as stream:
        return subprocess.Popen(["ip", "netns", "exec", ns, *args], stdout=stream, stderr=subprocess.STDOUT)


def stop(process, sig=None):
    if process.poll() is None:
        if sig:
            process.send_signal(sig)
        else:
            process.terminate()
        try:
            process.wait(2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def wait_for(predicate, seconds, processes=()):
    deadline = time.monotonic() + seconds
    while True:
        if any(process.poll() is not None for process in processes):
            raise RuntimeError("background process exited before becoming ready")
        result = predicate()
        if result or time.monotonic() >= deadline:
            return result
        time.sleep(0.10)


@contextmanager
def isolated_link(block_udp):
    suffix = uuid.uuid4().hex[:8]
    names = (f"dpi-{suffix}-a", f"dpi-{suffix}-b")
    created = []
    try:
        for ns in names:
            command("ip", "netns", "add", ns)
            created.append(ns)
        command("ip", "-n", names[0], "link", "add", UPLINK, "type", "veth", "peer", "name", UPLINK,
                "netns", names[1])
        for index, ns in enumerate(names):
            command("ip", "-n", ns, "addr", "add", f"{OUTER[index]}/30", "dev", UPLINK)
            command("ip", "-n", ns, "link", "set", UPLINK, "mtu", "1280", "up")
            command("ip", "-n", ns, "link", "set", "lo", "up")
            for family in ("-4", "-6"):
                if command("ip", "-n", ns, family, "route", "show", "default").stdout.strip():
                    raise RuntimeError("namespace has a default route")
            if block_udp:
                command("iptables", "-w", "4", "-A", "OUTPUT", "-o", UPLINK, "-p", "udp", "-j", "DROP", ns=ns)
        yield names
    finally:
        for ns in reversed(created):
            command("ip", "netns", "delete", ns)


def dropped_udp(ns):
    rules = command("iptables", "-w", "4", "-nvx", "-L", "OUTPUT", ns=ns).stdout
    by_rule = re.findall(rf"^[ \t]*(\d+)\s+\d+\s+DROP\b[^\n]*\b{re.escape(UPLINK)}\b", rules, re.MULTILINE)
    if len(by_rule) != 1:
        raise RuntimeError(f"expected exactly one UDP drop rule in {ns}: {rules!r}")
    return int(by_rule[0])


def uplink_tx_bytes(ns):
    interfaces = json.loads(command("ip", "-n", ns, "-s", "-j", "link", "show", "dev", UPLINK).stdout)
    return interfaces[0]["stats64"]["tx"]["bytes"]


def process_sample(process):
    proc = Path(f"/proc/{process.pid}")
    stat = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    cpu_ticks = int(stat[11]) + int(stat[12])
    rss = re.search(r"^VmRSS:\s+(\d+)\s+kB$", (proc / "status").read_text(), re.MULTILINE)
    return {"cpu_ms": cpu_ticks * 1000 / os.sysconf("SC_CLK_TCK"), "rss_kib": int(rss[1]) if rss else None}


def node_config(directory, index, transport, secret):
    uri = f"{transport}://{OUTER[1]}:{TUNNEL_PORT}"
    path = directory / f"node-{index}.toml"
    listener = "[]" if index == 0 else json.dumps([uri])
    peer = f'\n[[peer]]\nuri = "{uri}"\n' if index == 0 else ""
    path.write_text(f'''instance_name = "dpi-node-{index}"
ipv4 = "{INNER[index]}/24"
listeners = {listener}
stun_servers = []
stun_servers_v6 = []
tcp_stun_servers = []

[network_identity]
network_name = "dpi-baseline-lab"
network_secret = "{secret}"

[flags]
dev_name = "{TUN}"
no_tun = false
mtu = 1280
enable_encryption = true
enable_ipv6 = false
disable_p2p = true
disable_upnp = true
disable_udp_hole_punching = true
disable_tcp_hole_punching = true
disable_sym_hole_punching = true
{peer}''')
    return path


def port_listens(ns, transport, port):
    sockets = command("ss", "-Hltn" if transport == "wss" else "-Hlun", ns=ns).stdout
    return re.search(rf":{port}\s", sockets) is not None


def active_tunnels(ns, cli):
    try:
        result = command(cli, "-p", RPC, "-v", "peer", "list", ns=ns, timeout=1.5, check=False)
    except subprocess.TimeoutExpired:
        return []
    if result.returncode:
        return []
    rows = json.loads(result.stdout)
    return [connection["tunnel"] for row in rows for connection in (row.get("peer") or {}).get("conns", [])
            if connection.get("tunnel") and not connection.get("is_closed", False)]


def payload(side, nonce):
    return hashlib.shake_256(f"dpi-baseline/{nonce}/{side}".encode()).digest(SIZE)


def receive_payload(connection, expected):
    first = connection.recv(65536)
    first_byte_at = time.monotonic_ns()
    digest = hashlib.sha256(first)
    length = len(first)
    while length < len(expected):
        chunk = connection.recv(min(65536, len(expected) - length))
        if not chunk:
            break
        digest.update(chunk)
        length += len(chunk)
    if length != len(expected) or digest.digest() != hashlib.sha256(expected).digest():
        raise RuntimeError(f"unexpected payload length or SHA-256, got {length} bytes")
    return {"bytes": length, "sha256": digest.hexdigest(), "first_byte_monotonic_ns": first_byte_at,
            "last_byte_monotonic_ns": time.monotonic_ns()}


def exchange(side, nonce):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.settimeout(8)
        if side == "server":
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((INNER[1], APP_PORT))
            listener.listen(1)
            print("READY", flush=True)
            connection, address = listener.accept()
            with connection:
                if address[0] != INNER[0]:
                    raise RuntimeError(f"unexpected overlay source {address[0]}")
                connection.settimeout(8)
                observation = receive_payload(connection, payload("client", nonce))
                connection.sendall(payload("server", nonce))
        else:
            listener.bind((INNER[0], 0))
            listener.connect((INNER[1], APP_PORT))
            listener.sendall(payload("client", nonce))
            observation = receive_payload(listener, payload("server", nonce))
    print(json.dumps(observation), flush=True)


@contextmanager
def capture(names, prefix, *, snaplen=160, limit=None, expression=(), buffer_kib=4096):
    if prefix is None:
        yield
        return
    instances = []
    try:
        for side, ns in zip(("a", "b"), names, strict=True):
            pcap = prefix.with_name(f"{prefix.name}-{side}.pcap")
            log = pcap.with_suffix(".tcpdump.log")
            count = ("-c", str(limit)) if limit else ()
            process = start(ns, log, "tcpdump", "--immediate-mode", "-nn", "-U", "-i", UPLINK, "-s", str(snaplen),
                            "-B", str(buffer_kib), "-Z", "root", "-w", str(pcap), *count, *expression)
            instances.append((process, log))
            if not wait_for(lambda: "listening on" in log.read_text(), 5, (process,)):
                raise RuntimeError(f"tcpdump did not start in {ns}")
        yield
    finally:
        for process, _ in instances:
            stop(process, signal.SIGINT)
    for process, log in instances:
        if process.returncode or "0 packets dropped by kernel" not in log.read_text().splitlines():
            raise RuntimeError(f"invalid packet capture in {log}")


def probe_transport(options, names, transport, condition, trial, capture_prefix):
    block_udp = condition == "udp-blocked"
    drop_before = [dropped_udp(ns) for ns in names] if block_udp else [0, 0]
    bytes_before = [uplink_tx_bytes(ns) for ns in names]
    row = {"transport": transport, "condition": condition, "trial": trial,
           "utc": datetime.now(timezone.utc).isoformat(), "dns": "numeric-address"}
    processes = []
    with tempfile.TemporaryDirectory(prefix="dpi-trial-") as temp:
        directory = Path(temp)
        secret = uuid.uuid4().hex
        logs = [directory / "server.log", directory / "client.log", directory / "payload.log"]
        try:
            with capture(names, capture_prefix):
                row["stage"] = "responder-listener"
                for index in (1, 0):
                    ns = names[index]
                    config = node_config(directory, index, transport, secret)
                    if index == 0:
                        started_at = time.monotonic_ns()
                    process = start(ns, logs[1 - index], options.core, "--config-file", str(config),
                                    "--state-dir", str(directory / f"state-{index}"), "--rpc-portal", RPC)
                    processes.append(process)
                    if index == 1 and not wait_for(lambda: port_listens(ns, transport, TUNNEL_PORT), 8, (process,)):
                        raise RuntimeError("outer listener did not start")

                row["stage"] = "overlay-admission"
                expect_block = block_udp and transport != "wss"
                seconds = options.blocked_seconds if expect_block else 12
                left = wait_for(lambda: active_tunnels(names[0], options.cli), seconds, processes)
                if not left:
                    row["stage"] = "udp-egress-drop" if expect_block else "overlay-timeout"
                    row["udp_drop_packets"] = [dropped_udp(ns) - previous
                                               for ns, previous in zip(names, drop_before, strict=True)] if block_udp else [0, 0]
                    row["status"] = "blocked" if expect_block and row["udp_drop_packets"][0] > 0 else "error"
                    if row["status"] == "error":
                        row["error"] = "no overlay tunnel and no confirmed expected UDP drop"
                        row["logs"] = {log.name: log.read_text(errors="replace").splitlines()[-12:]
                                       for log in logs if log.exists()}
                    return row

                right = wait_for(lambda: active_tunnels(names[1], options.cli), 3, processes)
                row["overlay_ms"] = (time.monotonic_ns() - started_at) / 1e6
                row["tunnels"] = [left, right]
                for tunnels in (left, right):
                    if [tunnel["tunnel_type"] for tunnel in tunnels] != [transport]:
                        raise RuntimeError(f"expected exactly one {transport} tunnel per node")

                row["stage"] = "tun-route"
                row["routes"] = []
                for index, ns in enumerate(names):
                    route = command("ip", "-n", ns, "-4", "route", "get", INNER[1 - index]).stdout.strip()
                    row["routes"].append(route)
                    if not re.search(rf"\bdev {TUN}\b", route):
                        raise RuntimeError(f"payload does not use {TUN}: {route}")

                row["stage"] = "tun-payload-sha256"
                token = f"{options.seed}/{condition}/{transport}/{trial}"
                child = (sys.executable, __file__)
                receiver = start(names[1], logs[2], *child, "--exchange", "server", "--nonce", token)
                processes.append(receiver)
                if not wait_for(lambda: logs[2].read_text().startswith("READY\n"), 4, (receiver,)):
                    raise RuntimeError("payload receiver did not start")
                received = command(*child, "--exchange", "client", "--nonce", token, ns=names[0], timeout=10)
                if receiver.wait(8):
                    raise RuntimeError("payload receiver exited with an error")
                row["b_to_a"] = json.loads(received.stdout)
                row["a_to_b"] = json.loads(logs[2].read_text().splitlines()[-1])
                row["first_useful_ms"] = (row["a_to_b"]["first_byte_monotonic_ns"] - started_at) / 1e6
                row["round_trip_payload_ms"] = (row["b_to_a"]["last_byte_monotonic_ns"]
                                                - row["a_to_b"]["first_byte_monotonic_ns"]) / 1e6
                row["link_tx_bytes"] = [uplink_tx_bytes(ns) - previous
                                        for ns, previous in zip(names, bytes_before, strict=True)]
                row["process_sample"] = dict(server=process_sample(processes[0]), client=process_sample(processes[1]))
                row["status"] = "connected" if not expect_block else "error"
                if expect_block:
                    row["error"] = "UDP tunnel delivered data under the drop rules"
                return row
        except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as error:
            row.update(status="error", error=str(error))
            if isinstance(error, subprocess.CalledProcessError) and error.stderr:
                row["stderr"] = error.stderr[-3000:]
            row["logs"] = {log.name: log.read_text(errors="replace").splitlines()[-12:]
                           for log in logs if log.exists()}
            return row
        finally:
            for process in reversed(processes):
                stop(process)


def test_arm(options, transport, condition):
    output = options.output
    tag = f"{condition}-{transport}"
    with isolated_link(condition == "udp-blocked") as names, (output / f"{tag}.jsonl").open("x") as report:
        errors = 0
        for trial in range(1, options.trials + 1):
            prefix = output / tag if trial == 1 else None
            row = probe_transport(options, names, transport, condition, trial, prefix)
            print(json.dumps(row, sort_keys=True), file=report, flush=True)
            if trial == 1 or row["status"] == "error" or trial % 20 == 0 or trial == options.trials:
                print(f"DPI0 {tag} {trial}/{options.trials} {row['status']} {row['stage']}", flush=True)
            errors += row["status"] == "error"
            if trial == 3 and errors == 3:
                # Surface persistent setup failures before spending the full run.
                break
    return tag


def test_web(options, condition):
    script = Path(__file__).with_name("web_control.py")
    if not script.is_file():
        raise RuntimeError("web control not staged for this run")
    port = 4433
    with isolated_link(condition == "udp-blocked") as names, tempfile.TemporaryDirectory(prefix="dpi-web-") as temp:
        cert, key = [Path(temp) / name for name in ("cert.pem", "key.pem")]
        openssl_config = Path(temp) / "openssl.cnf"
        openssl_config.write_text("[req]\ndistinguished_name = dn\n[dn]\n")
        command("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
                "-config", str(openssl_config), "-addext", "basicConstraints=critical,CA:FALSE",
                "-subj", f"/CN={OUTER[1]}", "-addext", f"subjectAltName=IP:{OUTER[1]}",
                "-out", str(cert), "-keyout", str(key))
        log = options.output / f"{condition}-web-server.log"
        server = start(names[1], log, sys.executable, str(script), "serve", "--ip", OUTER[1], "--port", str(port),
                       "--cert", str(cert), "--key", str(key))
        try:
            if not wait_for(lambda: port_listens(names[1], "wss", port) and port_listens(names[1], "quic", port),
                            8, (server,)):
                raise RuntimeError("HTTPS/H3 control listeners did not start")
            with (options.output / f"{condition}-web.jsonl").open("x") as output:
                order = ["https", "h3"] * 3
                random.Random(options.seed).shuffle(order)
                for protocol in order:
                    expected = protocol == "https" or condition == "open"
                    before = dropped_udp(names[0]) if condition == "udp-blocked" else 0
                    try:
                        result = command(sys.executable, str(script), "probe", "--ip", OUTER[1], "--port", str(port),
                                         "--cert", str(cert), "--protocol", protocol, ns=names[0], timeout=10,
                                         check=False)
                        stdout, stderr, status = result.stdout, result.stderr, result.returncode
                    except subprocess.TimeoutExpired:
                        stdout, stderr, status = "", "control client timed out", 124
                    drop_delta = (dropped_udp(names[0]) - before) if condition == "udp-blocked" else 0
                    ok = (status == 0) if expected else (status != 0 and drop_delta > 0)
                    row = dict(condition=condition, protocol=protocol, expected_success=expected, verified=ok,
                               exit_code=status, stdout=stdout.strip(), stderr=stderr.strip(), udp_drop_packets=drop_delta)
                    print(json.dumps(row, sort_keys=True), file=output, flush=True)
                    print(f"DPI0 {condition}-{protocol} exit={status} drops={drop_delta} verified={ok}", flush=True)
        finally:
            stop(server)


def sha256(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core")
    parser.add_argument("--cli")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--trials", type=int, default=100)
    parser.add_argument("--seed", type=int, default=20261202)
    parser.add_argument("--workers", type=int, default=6)
    parser.add_argument("--blocked-seconds", type=float, default=4.0)
    parser.add_argument("--exchange", choices=("server", "client"))
    parser.add_argument("--nonce")
    options = parser.parse_args()
    if options.exchange:
        exchange(options.exchange, options.nonce)
        return 0
    if not options.core or not options.cli or options.output is None:
        parser.error("--core, --cli and --output are required")
    if options.trials < 1 or options.workers < 1 or options.blocked_seconds <= 0:
        parser.error("trials, workers and blocked-seconds must be positive")
    if platform.system() != "Linux" or os.geteuid() != 0 or not Path("/dev/net/tun").exists():
        parser.error("requires Linux root, network namespaces and /dev/net/tun")
    for program in ("ip", "iptables", "ss", "tcpdump", "openssl"):
        if shutil.which(program) is None:
            parser.error(f"required Linux tool is missing: {program}")
    options.core = str(Path(options.core).resolve(strict=True))
    options.cli = str(Path(options.cli).resolve(strict=True))
    options.output = options.output.resolve()
    options.output.mkdir(parents=True, exist_ok=True)
    arms = [(transport, condition) for condition in CONDITIONS for transport in TRANSPORTS]
    random.Random(options.seed).shuffle(arms)
    manifest = {"kernel": platform.release(), "architecture": platform.machine(), "core_sha256": sha256(options.core),
                "cli_sha256": sha256(options.cli), "core_version": command(options.core, "--version").stdout.strip(),
                "seed": options.seed, "trials": options.trials, "workers": options.workers,
                "blocked_seconds": options.blocked_seconds, "arms": arms, "underlay": OUTER,
                "overlay": INNER, "payload_bytes_per_direction": SIZE, "underlay_mtu": 1280}
    with (options.output / "lab-manifest.json").open("x") as output:
        json.dump(manifest, output, indent=2, sort_keys=True)
        output.write("\n")

    errors = []
    with ThreadPoolExecutor(max_workers=options.workers) as pool:
        jobs = {f"{condition}/{transport}": pool.submit(test_arm, options, transport, condition)
                for transport, condition in arms}
        jobs.update({f"{condition}/web": pool.submit(test_web, options, condition) for condition in CONDITIONS})
        for name, job in jobs.items():
            try:
                job.result()
            except Exception as error:
                errors.append({"job": name, "error": repr(error)})
    summary = {"arms": {}, "controls": {}, "job_errors": errors}
    for transport, condition in arms:
        tag = f"{condition}-{transport}"
        path = options.output / f"{tag}.jsonl"
        rows = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
        verdict = "blocked" if condition == "udp-blocked" and transport != "wss" else "connected"
        verified = sum(row["status"] == verdict for row in rows)
        minimum = options.trials - int(condition == "open" and options.trials >= 100)
        arm = {"expected": verdict, "verified": verified, "attempted": len(rows),
               "ok": len(rows) == options.trials and verified >= minimum}
        for metric in ("first_useful_ms", "round_trip_payload_ms"):
            values = sorted(row[metric] for row in rows if row["status"] == "connected" and metric in row)
            if values:
                arm[metric] = {"p50": statistics.median(values), "p95": values[math.ceil(0.95 * len(values)) - 1]}
        summary["arms"][tag] = arm
    for condition in CONDITIONS:
        path = options.output / f"{condition}-web.jsonl"
        rows = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
        summary["controls"][condition] = {"verified": sum(row["verified"] for row in rows), "attempted": len(rows),
                                          "ok": len(rows) == 6 and all(row["verified"] for row in rows)}
    summary["ok"] = (not errors and all(row["ok"] for row in summary["arms"].values())
                     and all(row["ok"] for row in summary["controls"].values()))
    (options.output / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(f"DPI0 summary {json.dumps(summary, sort_keys=True)}", flush=True)
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
