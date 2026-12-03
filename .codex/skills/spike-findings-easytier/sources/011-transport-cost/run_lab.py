#!/usr/bin/env python3
"""Interleave pinned EasyTier versions in a single isolated Linux VM."""

import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import random
import re
import subprocess
import sys
import tempfile
import time
import uuid

import dpi0_lab as lab
from transfer import body_chunks, fixture_chunks


BUILDS = ("main", "privacy")
TRANSPORTS = ("tcp", "wss")
SIZES = {"short": 256 * 1024, "bulk": 256 * 1024 * 1024}
SUSTAINED_SIZES = {"short": SIZES["short"], "sustained": 4 * 1024 * 1024 * 1024}


def fixtures(directory, seed, sizes):
    paths, hashes = {}, {}
    for workload, size in sizes.items():
        paths[workload], hashes[workload] = {}, {}
        for sender in ("client", "server"):
            path = directory / f"{workload}-{sender}.bin"
            fixture_size = min(size, SIZES["bulk"])
            digest = hashlib.sha256()
            with path.open("wb") as stream:
                for chunk in fixture_chunks(seed, workload, sender, fixture_size):
                    stream.write(chunk)
            for chunk in body_chunks(path, size):
                digest.update(chunk)
            paths[workload][sender] = path
            hashes[workload][sender] = digest.hexdigest()
    return paths, hashes


def launch(stack, namespace, log, *args):
    process = lab.start(namespace, log, *args)
    stack.callback(lab.stop, process)
    return process


def launch_node(stack, names, directory, side, transport, core, secret):
    config = lab.node_config(directory, side, transport, secret)
    with config.open("a") as output:
        output.write("\n[secure_mode]\nenabled = true\n")
    return launch(stack, names[side], directory / f"node-{side}.log",
                  core, "--config-file", str(config), "--state-dir", str(directory / f"state-{side}"),
                  "--rpc-portal", lab.RPC)


def transfer_command(side, bodies, size):
    local, remote = lab.INNER if side == "client" else tuple(reversed(lab.INNER))
    return (sys.executable, str(Path(__file__).with_name("transfer.py")), side, local, remote,
            str(lab.APP_PORT), str(bodies[side]), str(size), "35")


def sample(opts, names, directory, selection, bodies, expected, capture):
    transport = selection["transport"]
    workload = "short" if selection["workload"] == "preflight" else selection["workload"]
    size = opts.sizes[workload]
    binaries = opts.binaries[selection["build"]]
    secret = uuid.uuid4().hex
    starts = [lab.uplink_tx_bytes(name) for name in names]
    row = {**selection, "stage": "listener"}
    receiver_log = directory / "transfer.log"
    try:
        with ExitStack() as stack:
            stack.enter_context(lab.capture(names, capture, snaplen=4096, limit=48,
                                            expression=("tcp", "port", str(lab.TUNNEL_PORT))))
            server = launch_node(stack, names, directory, 1, transport, binaries["core"], secret)
            if not lab.wait_for(lambda: lab.port_listens(names[1], "wss", lab.TUNNEL_PORT), 8, (server,)):
                raise RuntimeError("responder listener did not start")
            def responder_tun_ready():
                addresses = lab.command("ip", "-n", names[1], "-4", "addr", "show", "dev", lab.TUN,
                                        check=False).stdout
                return f"inet {lab.INNER[1]}/" in addresses

            if not lab.wait_for(responder_tun_ready, 8, (server,)):
                raise RuntimeError("responder overlay address did not appear on TUN")
            receiver = launch(stack, names[1], receiver_log, *transfer_command("server", bodies, size))
            if not lab.wait_for(lambda: receiver_log.read_text().startswith("READY\n"), 4, (server, receiver)):
                raise RuntimeError("TUN application responder did not start")
            row["start_ns"] = time.monotonic_ns()
            client = launch_node(stack, names, directory, 0, transport, binaries["core"], secret)
            row["stage"] = "overlay-admission"
            row["tunnels"] = [lab.wait_for(lambda: lab.active_tunnels(name, binaries["cli"]), 10,
                                           (server, client)) or [] for name in names]
            if [[peer["tunnel_type"] for peer in node] for node in row["tunnels"]] != [[transport], [transport]]:
                raise RuntimeError("the configured direct transport was not established on both peers")
            row["routes"] = [lab.command("ip", "-n", name, "-4", "route", "get", lab.INNER[1 - side]).stdout.strip()
                             for side, name in enumerate(names)]
            if any(not re.search(rf"\bdev {lab.TUN}\b", route) for route in row["routes"]):
                raise RuntimeError("payload route did not use the isolated TUN")
            row["stage"] = "tun-delivery"
            deadline = 160 if workload == "sustained" else 80
            response = lab.command(*transfer_command("client", bodies, size), ns=names[0], timeout=deadline)
            if receiver.wait(8):
                raise RuntimeError("TUN application responder exited with failure")
            row["a_to_b"] = json.loads(receiver_log.read_text().splitlines()[-1])
            row["b_to_a"] = json.loads(response.stdout)
            for direction, sender in (("a_to_b", "client"), ("b_to_a", "server")):
                if row[direction]["bytes"] != size or row[direction]["sha256"] != expected[sender]:
                    raise RuntimeError(f"invalid {direction} payload length or SHA-256")
            row["wire_tx_bytes"] = [lab.uplink_tx_bytes(name) - before for name, before in zip(names, starts)]
            row["stage"] = "complete"
        row["ok"] = True
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as error:
        row.update(ok=False, error=str(error))
        if isinstance(error, subprocess.CalledProcessError) and error.stderr:
            row["stderr"] = error.stderr[-1200:]
        row["logs"] = {
            log.name: [line for line in log.read_text(errors="replace").splitlines()
                       if secret not in line and "private_key" not in line][-8:]
            for log in directory.glob("*.log")
        }
    return row


def schedule(counts, seed):
    generator = random.Random(seed)
    for workload, count in counts.items():
        pairs = [(transport, trial) for transport in TRANSPORTS for trial in range(1, count + 1)]
        generator.shuffle(pairs)
        for transport, trial in pairs:
            variants = list(BUILDS)
            generator.shuffle(variants)
            yield from ({"build": build, "transport": transport, "workload": workload, "trial": trial}
                        for build in variants)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binaries", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--trials", type=int, required=True)
    parser.add_argument("--bulk-trials", type=int, required=True)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--sustained", action="store_true")
    opts = parser.parse_args()
    if opts.trials < 1 or opts.bulk_trials < 1 or os.geteuid() != 0:
        parser.error("trial counts must be positive and the disposable Linux guest must run as root")
    opts.output.mkdir(parents=True)
    opts.sizes = SUSTAINED_SIZES if opts.sustained else SIZES
    counts = {"preflight": 1, "sustained": 1} if opts.sustained else {
        "preflight": 1, "short": opts.trials, "bulk": opts.bulk_trials,
    }
    opts.binaries = json.loads(opts.binaries.read_text())
    binaries = {name: {**{field: value for field, value in source.items() if field not in ("core", "cli")},
                       **{field + "_sha256": lab.sha256(source[field]) for field in ("core", "cli")}}
                for name, source in opts.binaries.items()}
    with tempfile.TemporaryDirectory(prefix="dpi11-bodies-") as payloads, ExitStack() as stack:
        bodies, hashes = fixtures(Path(payloads), opts.seed, opts.sizes)
        manifest = {"schema": 1, "binaries": binaries, "seed": opts.seed, "trials": opts.trials,
                    "bulk_trials": opts.bulk_trials, "payload_sha256": hashes, "sizes": opts.sizes,
                    "architecture": os.uname().machine, "kernel": os.uname().release, "mtu": 1280,
                    "underlay": list(lab.OUTER), "overlay": list(lab.INNER), "port": lab.TUNNEL_PORT,
                    "secure_mode": True, "workers": 1}
        (opts.output / "lab-manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        trials = stack.enter_context((opts.output / "trials.jsonl").open("x"))
        names = {transport: stack.enter_context(lab.isolated_link(False)) for transport in TRANSPORTS}
        bad = 0
        for selection in schedule(counts, opts.seed):
            workload, transport = selection["workload"], selection["transport"]
            payload = "short" if workload == "preflight" else workload
            capture = opts.output / f"{selection['build']}-{transport}" if workload == "preflight" else None
            with tempfile.TemporaryDirectory(prefix="dpi11-trial-") as temporary:
                row = sample(opts, names[transport], Path(temporary), selection, bodies[payload], hashes[payload], capture)
            print(json.dumps(row, sort_keys=True), file=trials, flush=True)
            bad += not row["ok"]
            if workload != "short" or not row["ok"] or selection["trial"] % 20 == 0:
                print(f"DPI0 dpi11 {selection} ok={row['ok']} stage={row['stage']}", flush=True)
    print(f"DPI0 dpi11 seed={opts.seed} recorded_failures={bad}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
