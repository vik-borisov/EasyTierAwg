#!/usr/bin/env python3
"""Compare matched native TCP and WSS peers with one lab-only padding switch."""

import argparse
import base64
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

import dpi0_lab as lab


TRANSPORTS = ("tcp", "wss")
SWITCH = "EASYTIER_DPI010_PADDING"


def fixture(seed, transport, pair, purpose):
    return hashlib.sha256(f"dpi010/{seed}/{transport}/{pair}/{purpose}".encode()).digest()


def config(directory, side, transport, seed, pair):
    secret = fixture(seed, transport, pair, "mesh").hex()
    path = lab.node_config(directory, side, transport, secret)
    key = base64.b64encode(fixture(seed, transport, pair, f"node-{side}")).decode()
    with path.open("a") as stream:
        stream.write(f'\n[secure_mode]\nenabled = true\nlocal_private_key = "{key}"\n')
    return path


def start_peer(namespace, logfile, options, path, side, mode):
    env = dict(os.environ)
    env[SWITCH] = mode
    with logfile.open("wb") as stream:
        return subprocess.Popen(
            ["ip", "netns", "exec", namespace, options.core, "--config-file", str(path),
             "--state-dir", str(path.parent / f"state-{side}"), "--rpc-portal", lab.RPC],
            stdout=stream, stderr=subprocess.STDOUT, env=env,
        )


def counters(names):
    return [lab.uplink_tx_bytes(ns) for ns in names]


def delta(after, before):
    shifts = [end - start for end, start in zip(after, before, strict=True)]
    if any(change <= 0 for change in shifts):
        raise RuntimeError(f"no transmitted bytes in a measured direction: {shifts}")
    return shifts


def payload_proof(stack, names, directory, nonce):
    logfile = directory / "payload.log"
    args = (sys.executable, lab.__file__, "--nonce", nonce)
    responder = lab.start(names[1], logfile, *args, "--exchange", "server")
    stack.callback(lab.stop, responder)
    if not lab.wait_for(lambda: logfile.read_text().startswith("READY\n"), 4, (responder,)):
        raise RuntimeError("no TUN payload listener")
    received = lab.command(*args, "--exchange", "client", ns=names[0], timeout=15)
    if responder.wait(8):
        raise RuntimeError("payload receiver failed")
    rows = (json.loads(logfile.read_text().splitlines()[-1]), json.loads(received.stdout))
    return {direction: {field: row[field] for field in ("bytes", "sha256")}
            for direction, row in zip(("a_to_b", "b_to_a"), rows, strict=True)}


def sample(options, transport, pair, mode, order):
    row = {"transport": transport, "pair": pair, "padding": mode, "order": order}
    nonce = f"dpi010/{options.seed}/{transport}/{pair}"
    with lab.isolated_link(False) as names, tempfile.TemporaryDirectory(prefix="dpi010-") as directory:
        directory = Path(directory)
        logs = [directory / f"node-{side}.log" for side in range(2)]
        configs = [config(directory, side, transport, options.seed, pair) for side in range(2)]
        prefix = options.output / f"{transport}-{mode}" if pair == 1 else None
        try:
            with ExitStack() as stack:
                stack.enter_context(lab.capture(names, prefix, snaplen=8192, limit=96,
                                                expression=("tcp", "port", str(lab.TUNNEL_PORT))))
                before = counters(names)
                peers = []
                for side in (1, 0):
                    process = start_peer(names[side], logs[side], options, configs[side], side, mode)
                    stack.callback(lab.stop, process)
                    peers.append(process)
                    if side == 1 and not lab.wait_for(
                        lambda: lab.port_listens(names[1], "wss", lab.TUNNEL_PORT), 8, (process,)
                    ):
                        raise RuntimeError("native TCP listener did not start")
                tunnels = [lab.wait_for(lambda: lab.active_tunnels(ns, options.cli), 10, peers) or []
                           for ns in names]
                row["tunnel_types"] = [[link["tunnel_type"] for link in node] for node in tunnels]
                if row["tunnel_types"] != [[transport], [transport]]:
                    raise RuntimeError(f"unexpected tunnel set: {row['tunnel_types']}")
                row["codec_logs"] = [[line for line in log.read_text().splitlines()
                                     if line.startswith("DPI010 codec padding=")] for log in logs]
                if row["codec_logs"] != [[f"DPI010 codec padding={mode}"]] * 2:
                    raise RuntimeError("both peers must confirm the same padding setting")
                after_admission = counters(names)
                row["routes"] = [lab.command("ip", "-n", name, "-4", "route", "get", lab.INNER[1 - side]).stdout.strip()
                                 for side, name in enumerate(names)]
                if any(not re.search(rf"\bdev {lab.TUN}\b", route) for route in row["routes"]):
                    raise RuntimeError("an application route bypassed TUN")
                row["delivery"] = payload_proof(stack, names, directory, nonce)
                after_delivery = counters(names)
                row["startup_through_admission_tx_bytes"] = delta(after_admission, before)
                row["delivery_stage_tx_bytes"] = delta(after_delivery, after_admission)
                row["total_tx_bytes"] = delta(after_delivery, before)
            row["ok"] = True
        except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as error:
            row.update(ok=False, error=str(error), logs={
                path.name: [line for line in path.read_text(errors="replace").splitlines()
                            if "private_key" not in line and "network_secret" not in line][-12:]
                for path in logs if path.is_file()
            })
    return row


def orders(seed, transport, count):
    first = ["on"] * (count // 2) + ["off"] * (count - count // 2)
    random.Random(f"{seed}/{transport}").shuffle(first)
    return [(mode, "off" if mode == "on" else "on") for mode in first]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", required=True)
    parser.add_argument("--cli", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--trials", type=int, default=12)
    parser.add_argument("--seed", type=int, default=20261203)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--blocked-seconds", type=float, help=argparse.SUPPRESS)
    options = parser.parse_args()
    if os.geteuid() != 0 or not Path("/dev/net/tun").is_char_device():
        parser.error("requires a disposable Linux guest with root and TUN")
    if options.workers != 1 or options.trials < 2:
        parser.error("one worker and at least two pairs are required")
    options.output = options.output.resolve()
    options.output.mkdir(parents=True, exist_ok=True)
    schedule = {transport: orders(options.seed, transport, options.trials) for transport in TRANSPORTS}
    manifest = {
        "kernel": os.uname().release, "architecture": os.uname().machine,
        "core_sha256": lab.sha256(options.core), "cli_sha256": lab.sha256(options.cli),
        "core_version": lab.command(options.core, "--version").stdout.strip(),
        "trials": options.trials, "seed": options.seed, "pad_switch": SWITCH,
        "schedule": schedule, "port": lab.TUNNEL_PORT, "underlay": lab.OUTER, "veth_mtu": 1280,
        "secure_mode": True, "payload_per_direction": lab.SIZE, "snaplen": 8192, "capture_packet_limit": 96,
    }
    (options.output / "lab-manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    summary = {}
    for transport, pairs in schedule.items():
        passed = 0
        attempted = 0
        with (options.output / f"{transport}.jsonl").open("x") as output:
            for pair, modes in enumerate(pairs, 1):
                for position, mode in enumerate(modes, 1):
                    row = sample(options, transport, pair, mode, position)
                    print(json.dumps(row, sort_keys=True), file=output, flush=True)
                    passed += row["ok"]
                    attempted += 1
                    if pair == 1 or pair == len(pairs) or not row["ok"]:
                        print(f"DPI0 dpi010 {transport} pair={pair} padding={mode} ok={row['ok']} "
                              f"{row.get('error', '')}", flush=True)
                if pair == 2 and not passed:
                    break
        summary[transport] = {"passed": passed, "attempted": attempted, "expected": len(pairs) * 2}
    ok = all(row["passed"] == row["attempted"] == row["expected"] for row in summary.values())
    report = {"ok": ok, "transports": summary}
    (options.output / "summary.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return int(not ok)


if __name__ == "__main__":
    sys.exit(main())
