#!/usr/bin/env python3
"""Capture native TCP and WSS from one pinned EasyTier build in an offline guest."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
import tempfile
import time
import uuid

import dpi0_lab as lab


TRANSPORTS = ("tcp", "wss")


def write_config(directory, side, transport, secret):
    path = lab.node_config(directory, side, transport, secret)
    with path.open("a") as output:
        output.write("\n[secure_mode]\nenabled = true\n")
    return path


def launch(stack, namespace, log, *args):
    process = lab.start(namespace, log, *args)
    stack.callback(lab.stop, process)
    return process


def transfer(stack, names, directory, nonce):
    routes = [lab.command("ip", "-n", name, "-4", "route", "get", lab.INNER[1 - side]).stdout.strip()
              for side, name in enumerate(names)]
    if any(not re.search(rf"\bdev {lab.TUN}\b", route) for route in routes):
        raise RuntimeError(f"expected traffic routed over TUN: {routes}")
    probe = (sys.executable, lab.__file__)
    logfile = directory / "payload.log"
    responder = launch(stack, names[1], logfile, *probe, "--exchange", "server", "--nonce", nonce)
    if not lab.wait_for(lambda: logfile.read_text().startswith("READY\n"), 4, (responder,)):
        raise RuntimeError("no TUN payload listener")
    result = lab.command(*probe, "--exchange", "client", "--nonce", nonce, ns=names[0], timeout=15)
    if responder.wait(8):
        raise RuntimeError("payload responder failed")
    return routes, json.loads(logfile.read_text().splitlines()[-1]), json.loads(result.stdout)


def sample(opts, names, transport, trial, directory):
    row = {"trial": trial, "transport": transport, "stage": "listener"}
    nonce = f"dpi3/{opts.seed}/{transport}/{trial}"
    before = [lab.uplink_tx_bytes(ns) for ns in names]
    secret = uuid.uuid4().hex
    paths = [write_config(directory, side, transport, secret) for side in range(2)]
    logs = [directory / f"node-{side}.log" for side in range(2)]
    target_capture = opts.output / transport if trial == 1 else None
    try:
        with ExitStack() as stack:
            stack.enter_context(lab.capture(names, target_capture, snaplen=0, limit=120,
                                            expression=("tcp", "port", str(lab.TUNNEL_PORT))))
            processes = []
            for side in (1, 0):
                if side == 0:
                    started = time.monotonic_ns()
                process = launch(stack, names[side], logs[side], opts.core, "--config-file", str(paths[side]),
                                 "--state-dir", str(directory / f"state-{side}"), "--rpc-portal", lab.RPC)
                processes.append(process)
                if side == 1 and not lab.wait_for(lambda: lab.port_listens(names[1], "wss", lab.TUNNEL_PORT), 8, (process,)):
                    raise RuntimeError("responder did not start listening")
            row["stage"] = "overlay-admission"
            tunnels = [lab.wait_for(lambda: lab.active_tunnels(ns, opts.cli), 10, processes) or [] for ns in names]
            if [[link["tunnel_type"] for link in node] for node in tunnels] != [[transport], [transport]]:
                raise RuntimeError(f"unexpected tunnel set: {tunnels}")
            row["tunnels"] = tunnels
            row["stage"] = "tun-delivery"
            row["routes"], row["a_to_b"], row["b_to_a"] = transfer(stack, names, directory, nonce)
            row["first_useful_ms"] = (row["a_to_b"]["first_byte_monotonic_ns"] - started) / 1e6
            row["wire_tx_bytes"] = [lab.uplink_tx_bytes(ns) - previous
                                    for ns, previous in zip(names, before, strict=True)]
            row["process_sample"] = dict(server=lab.process_sample(processes[0]), client=lab.process_sample(processes[1]))
        row["ok"] = True
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as error:
        row.update(ok=False, error=str(error), logs={
            path.name: [line for line in path.read_text(errors="replace").splitlines()
                        if "private_key" not in line and "network_secret" not in line][-16:]
            for path in logs if path.is_file()})
    return row


def measure(opts, transport):
    rows = []
    with lab.isolated_link(False) as names, (opts.output / f"{transport}.jsonl").open("x") as output:
        for trial in range(1, opts.trials + 1):
            with tempfile.TemporaryDirectory(prefix="dpi3-trial-") as temp:
                row = sample(opts, names, transport, trial, Path(temp))
            rows.append(row)
            print(json.dumps(row, sort_keys=True), file=output, flush=True)
            if trial == 3 and not any(item["ok"] for item in rows):
                break
    passed = [item for item in rows if item["ok"]]
    result = {"attempts": len(rows), "delivered": len(passed)}
    if passed:
        result["median_first_useful_ms"] = statistics.median(row["first_useful_ms"] for row in passed)
        result["median_wire_tx_bytes_both_directions"] = statistics.median(sum(row["wire_tx_bytes"]) for row in passed)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", required=True)
    parser.add_argument("--cli", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--trials", type=int, default=8)
    parser.add_argument("--seed", type=int, default=20261202)
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--blocked-seconds", type=float, default=3, help=argparse.SUPPRESS)
    opts = parser.parse_args()
    if os.geteuid() != 0 or not Path("/dev/net/tun").is_char_device():
        parser.error("requires a disposable Linux guest with root and TUN")
    if min(opts.trials, opts.workers) < 1:
        parser.error("trials and workers must be positive")
    opts.output.mkdir(parents=True, exist_ok=True)
    opts.output = opts.output.resolve()
    meta = {"kernel": os.uname().release, "core_sha256": lab.sha256(opts.core), "cli_sha256": lab.sha256(opts.cli),
            "seed": opts.seed, "trials": opts.trials, "port": lab.TUNNEL_PORT, "underlay": lab.OUTER,
            "mtu": 1280, "payload_per_direction": lab.SIZE, "secure_mode": True}
    (opts.output / "lab-manifest.json").write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n")
    with ThreadPoolExecutor(max_workers=opts.workers) as pool:
        submitted = {transport: pool.submit(measure, opts, transport) for transport in TRANSPORTS}
        result = {transport: future.result() for transport, future in submitted.items()}
    ok = all(row["delivered"] == row["attempts"] == opts.trials for row in result.values())
    summary = {"ok": ok, "transports": result}
    (opts.output / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(f"DPI0 dpi3 {json.dumps(summary, sort_keys=True)}")
    return int(not ok)


if __name__ == "__main__":
    sys.exit(main())
