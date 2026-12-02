#!/usr/bin/env python3
"""Compare four explicit UDP modes and a real H3 control in offline namespaces."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import random
import re
import statistics
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlparse
import uuid

import dpi0_lab as lab


MODES = {"awg": "awg", "awg-imit": "awg", "quic": "quic", "udp-quic": "udp+quic"}
CONDITIONS = ("open", "netem", "udp-blocked")
IPV6 = ("fd42:d2::1", "fd42:d2::2")
H3_SHA = "5c34f691e37751b6f44d1c66b20fe7e3dc65f70530d6c58535aa58a5e7b1613c"
CAPTURE_SNAPSHOT = 32768
CAPTURE_BUFFER_KIB = 32768


def make_certificate(directory):
    cert, key = directory / "leaf.pem", directory / "leaf.key"
    config = directory / "openssl.cnf"
    config.write_text("[req]\ndistinguished_name = dn\n[dn]\n")
    lab.command("openssl", "req", "-x509", "-new", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-config", str(config), "-subj", "/CN=DPI-2 test endpoint", "-addext",
                "basicConstraints=critical,CA:FALSE", "-addext", f"subjectAltName=IP:{lab.OUTER[1]}",
                "-out", str(cert), "-keyout", str(key), timeout=12)
    return cert, key


@contextmanager
def topology(condition):
    with lab.isolated_link(condition == "udp-blocked") as names:
        if condition == "netem":
            for name in names:
                lab.command("tc", "qdisc", "replace", "dev", lab.UPLINK, "root", "netem",
                            "delay", "15ms", "loss", "random", "2%", ns=name)
        if condition == "ipv6-open":
            for index, name in enumerate(names):
                lab.command("ip", "-n", name, "-6", "addr", "add", f"{IPV6[index]}/64", "dev", lab.UPLINK, "nodad")
        yield names


def write_config(directory, index, mode, condition, secret, certificates):
    scheme = MODES[mode]
    path = lab.node_config(directory, index, scheme, secret)
    content = path.read_text()
    if mode == "awg-imit":
        content = 'amneziawg_protocol_imitation = "quic"\n' + content
    if condition == "ipv6-open":
        content = content.replace(lab.OUTER[1], f"[{IPV6[1]}]").replace("enable_ipv6 = false", "enable_ipv6 = true")
    if mode == "udp-quic":
        cert, key = certificates
        content += "\n[transport_tls]\n"
        content += f'certificate = "{cert}"\nprivate_key = "{key}"\n' if index else f'ca_certificate = "{cert}"\n'
    path.write_text(content)
    return path


def start(stack, name, log, *args):
    process = lab.start(name, log, *args)
    stack.callback(lab.stop, process)
    return process


@contextmanager
def archive_trace(names, path, condition, diagnostics):
    # Capture all IP frames on IPv6 so fragments beyond the first are visible.
    expression = () if condition == "ipv6-open" else ("udp", "port", str(lab.TUNNEL_PORT))
    with ExitStack() as capture_stack:
        capture_stack.enter_context(lab.capture(names, path, snaplen=CAPTURE_SNAPSHOT, expression=expression,
                                               buffer_kib=CAPTURE_BUFFER_KIB))
        try:
            yield
        finally:
            try:
                capture_stack.close()
            except RuntimeError as error:
                diagnostics["capture_error"] = str(error)


def ipv6_counters(name):
    contents = lab.command("cat", "/proc/net/snmp6", ns=name).stdout
    values = dict(line.split() for line in contents.splitlines())
    return {key: int(values[key]) for key in ("Ip6FragCreates", "Ip6ReasmReqds")}


def transfer(stack, names, directory, nonce):
    routes = [lab.command("ip", "-n", name, "-4", "route", "get", lab.INNER[1 - i]).stdout.strip()
              for i, name in enumerate(names)]
    if any(not re.search(rf"\bdev {lab.TUN}\b", route) for route in routes):
        raise RuntimeError(f"TUN route missing: {routes}")
    file = directory / "payload.log"
    probe = (sys.executable, lab.__file__)
    receiver = start(stack, names[1], file, *probe, "--exchange", "server", "--nonce", nonce)
    if not lab.wait_for(lambda: file.read_text().startswith("READY\n"), 4, (receiver,)):
        raise RuntimeError("no synthetic payload receiver")
    result = lab.command(*probe, "--exchange", "client", "--nonce", nonce, ns=names[0], timeout=15)
    if receiver.wait(8):
        raise RuntimeError("payload receiver exited with an error")
    return routes, json.loads(file.read_text().splitlines()[-1]), json.loads(result.stdout)


def run_trial(opts, names, certificates, mode, condition, trial, directory):
    key = f"{mode}-{condition}"
    secret = uuid.uuid4().hex
    row = {"mode": mode, "condition": condition, "trial": trial, "stage": "listener"}
    blocked = condition == "udp-blocked"
    previous_drop = [lab.dropped_udp(name) for name in names] if blocked else []
    before_bytes = [lab.uplink_tx_bytes(name) for name in names]
    before_ipv6 = [ipv6_counters(name) for name in names] if condition == "ipv6-open" else []
    try:
        with ExitStack() as stack:
            if trial == 1:
                stack.enter_context(archive_trace(names, opts.output / key, condition, row))
            workers = []
            for index in (1, 0):
                path = write_config(directory, index, mode, condition, secret, certificates)
                if index == 0:
                    started = time.monotonic_ns()
                process = start(stack, names[index], directory / f"node-{index}.log", opts.core,
                                "--config-file", str(path), "--state-dir", str(directory / f"state-{index}"),
                                "--rpc-portal", lab.RPC)
                workers.append(process)
                if index == 1 and not lab.wait_for(lambda: lab.port_listens(names[1], "udp", lab.TUNNEL_PORT), 8, (process,)):
                    raise RuntimeError("UDP listener did not start")
            row["stage"] = "overlay-admission"
            left = lab.wait_for(lambda: lab.active_tunnels(names[0], opts.cli), opts.blocked_seconds if blocked else 12, workers)
            if blocked:
                row["udp_drop_packets"] = [lab.dropped_udp(name) - previous
                                          for name, previous in zip(names, previous_drop, strict=True)]
                if left or row["udp_drop_packets"][0] <= 0 or lab.active_tunnels(names[1], opts.cli):
                    raise RuntimeError("no conclusive blocked-UDP control")
                row.update(stage="udp-egress-drop", outcome="blocked")
                return row
            right = lab.wait_for(lambda: lab.active_tunnels(names[1], opts.cli), 4, workers) or []
            kinds = [[link["tunnel_type"] for link in node] for node in (left or [], right)]
            if kinds != [[MODES[mode]], [MODES[mode]]]:
                raise RuntimeError(f"unexpected tunnel kinds: {kinds}")
            remote = urlparse(left[0]["resolved_remote_addr"]["url"])
            expected_ip = IPV6[1] if condition == "ipv6-open" else lab.OUTER[1]
            if (remote.hostname, remote.port) != (expected_ip, lab.TUNNEL_PORT):
                raise RuntimeError(f"unexpected peer endpoint: {remote.geturl()}")
            row["tunnels"] = [left, right]
            row["stage"] = "tun-delivery"
            row["routes"], row["a_to_b"], row["b_to_a"] = transfer(stack, names, directory,
                                                                 f"dpi2/{opts.seed}/{key}/{trial}")
            row["first_useful_ms"] = (row["a_to_b"]["first_byte_monotonic_ns"] - started) / 1e6
            interval = row["b_to_a"]["last_byte_monotonic_ns"] - row["a_to_b"]["first_byte_monotonic_ns"]
            row["goodput_mbit_s"] = 16_000 * lab.SIZE / interval
            row["wire_tx_bytes"] = [lab.uplink_tx_bytes(name) - previous
                                    for name, previous in zip(names, before_bytes, strict=True)]
            if before_ipv6:
                row["ipv6_fragment_deltas"] = [{key: value - before[key] for key, value in ipv6_counters(name).items()}
                                               for name, before in zip(names, before_ipv6, strict=True)]
                if any(value for side in row["ipv6_fragment_deltas"] for value in side.values()):
                    raise RuntimeError("outer IPv6 fragmentation observed")
        row["outcome"] = "delivered"
    except (OSError, KeyError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        row.update(outcome="error", error=str(error), logs={
            path.name: [line for line in path.read_text(errors="replace").splitlines()
                        if "private_key" not in line and "network_secret" not in line][-16:]
            for path in directory.glob("*.log")})
        if isinstance(error, subprocess.CalledProcessError) and error.stderr:
            row["stderr"] = error.stderr[-2000:]
    return row


def netem_stats(output, key, names):
    stats = [lab.command("tc", "-s", "qdisc", "show", "dev", lab.UPLINK, ns=name).stdout for name in names]
    (output / f"{key}-netem.json").write_text(json.dumps(stats, indent=2) + "\n")


def run_arm(opts, mode, condition, certificates):
    key = f"{mode}-{condition}"
    records = []
    with topology(condition) as names, (opts.output / f"{key}.jsonl").open("x") as output:
        for trial in range(1, opts.trials + 1):
            with tempfile.TemporaryDirectory(prefix="dpi2-trial-") as temp:
                row = run_trial(opts, names, certificates, mode, condition, trial, Path(temp))
            records.append(row)
            print(json.dumps(row, sort_keys=True), file=output, flush=True)
            if trial == 3 and all(item["outcome"] == "error" for item in records):
                break
        if condition == "netem":
            netem_stats(opts.output, key, names)
    delivered = [row for row in records if row["outcome"] == "delivered"]
    expected = "blocked" if condition == "udp-blocked" else "delivered"
    result = {"attempts": len(records), "expected": expected, "matching": sum(row["outcome"] == expected for row in records)}
    if delivered:
        for key in ("first_useful_ms", "goodput_mbit_s"):
            result[f"{key}_p50"] = statistics.median(row[key] for row in delivered)
    return result


def control(opts, condition, certificates):
    cert, key = certificates
    label = f"h3-{condition}"
    count = 4
    records = []
    with topology(condition) as names, (opts.output / f"{label}.jsonl").open("x") as stream, ExitStack() as stack:
        log = opts.output / f"{label}-server.log"
        server = start(stack, names[1], log, opts.h3, "serve", lab.OUTER[1], str(lab.TUNNEL_PORT), str(cert), str(key))
        if not lab.wait_for(lambda: log.read_text().startswith("ready\n"), 8, (server,)):
            raise RuntimeError("H3 control did not start")
        for trial in range(1, count + 1):
            blocked = condition == "udp-blocked"
            before = lab.dropped_udp(names[0]) if blocked else 0
            capture = {}
            with archive_trace(names, opts.output / label if trial == 1 else None, condition, capture):
                process = lab.command(opts.h3, "probe", lab.OUTER[1], str(lab.TUNNEL_PORT), str(cert),
                                      "3000" if blocked else "7500", ns=names[0], timeout=9, check=False)
            result = json.loads(process.stdout)
            dropped = lab.dropped_udp(names[0]) - before if blocked else 0
            accepted = result.get("ok") is True and result.get("alpn") == "h3" and result.get("http_version") == "HTTP/3"
            if blocked:
                valid = (process.returncode != 0 and result.get("error") == "timeout" and dropped > 0
                         and result.get("alpn") is None and result.get("bytes") == 0)
            else:
                valid = (process.returncode == 0 and accepted and result.get("status") == 200
                         and result.get("bytes") == lab.SIZE and result.get("sha256") == H3_SHA)
            row = {"trial": trial, "condition": condition, "ok": valid, "result": result,
                   "udp_drop_packets": dropped, **capture}
            records.append(row)
            print(json.dumps(row, sort_keys=True), file=stream, flush=True)
        if condition == "netem":
            netem_stats(opts.output, label, names)
    return {"attempts": len(records), "matching": sum(row["ok"] for row in records), "expected": "blocked" if blocked else "http3"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", required=True)
    parser.add_argument("--cli", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--trials", type=int, default=12)
    parser.add_argument("--seed", type=int, default=20261202)
    parser.add_argument("--workers", type=int, default=6)
    parser.add_argument("--blocked-seconds", type=float, default=3)
    parser.add_argument("--h3", default=str(Path(__file__).with_name("h3-control")))
    opts = parser.parse_args()
    if os.geteuid() != 0 or not Path("/dev/net/tun").is_char_device():
        parser.error("requires a disposable Linux guest with root and TUN")
    if min(opts.trials, opts.workers) < 1:
        parser.error("trials and workers must be positive")
    opts.output.mkdir(parents=True, exist_ok=True)
    opts.output = opts.output.resolve()
    arms = [(mode, condition) for condition in CONDITIONS for mode in MODES]
    arms += [(mode, "ipv6-open") for mode in ("awg", "awg-imit")]
    random.Random(opts.seed).shuffle(arms)
    manifest = {"core_sha256": lab.sha256(opts.core), "cli_sha256": lab.sha256(opts.cli), "h3_sha256": lab.sha256(opts.h3),
                "kernel": os.uname().release, "mtu": 1280, "seed": opts.seed, "trials": opts.trials, "arms": arms,
                "port": lab.TUNNEL_PORT, "ipv4_underlay": lab.OUTER, "ipv6_underlay": IPV6,
                "payload_per_direction": lab.SIZE, "netem": {"delay_ms_per_direction": 15, "loss_pct_per_direction": 2},
                "capture": {"snapshot_bytes": CAPTURE_SNAPSHOT, "buffer_kib": CAPTURE_BUFFER_KIB, "packet_cap": None},
                "blocked_seconds": opts.blocked_seconds}
    (opts.output / "lab-manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    errors = []
    summary = {}
    with tempfile.TemporaryDirectory(prefix="dpi2-cert-") as temp:
        certificates = make_certificate(Path(temp))
        with ThreadPoolExecutor(max_workers=opts.workers) as pool:
            jobs = {f"{m}-{c}": pool.submit(run_arm, opts, m, c, certificates) for m, c in arms}
            jobs.update({f"h3-{c}": pool.submit(control, opts, c, certificates) for c in CONDITIONS})
            for name, future in jobs.items():
                try:
                    summary[name] = future.result()
                except Exception as error:
                    failure = {"arm": name, "error": repr(error)}
                    if isinstance(error, subprocess.CalledProcessError) and error.stderr:
                        failure["stderr"] = error.stderr[-2000:]
                    errors.append(failure)
    ok = not errors and all(row["attempts"] == row["matching"] == (4 if name.startswith("h3-") else opts.trials)
                            for name, row in summary.items())
    report = {"ok": ok, "arms": summary, "errors": errors}
    (opts.output / "summary.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(f"DPI0 dpi2 {json.dumps(report, sort_keys=True)}")
    return int(not ok)


if __name__ == "__main__":
    sys.exit(main())
