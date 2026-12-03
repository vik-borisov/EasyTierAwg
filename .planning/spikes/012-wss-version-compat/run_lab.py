#!/usr/bin/env python3
"""Observe mixed-version EasyTier WSS compatibility in isolated Linux namespaces."""

import argparse
from contextlib import ExitStack
import itertools
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import time
import uuid

import dpi0_lab as lab
import dpi1_lab as wss


REVISIONS = {
    "main": "33aa1cecb4b62fd90fee953bc4a23c4bc97b05f4",
    "privacy": "97754601fd4dab63c8f1d338a7a116cbcc266c12",
}
EXPECTED_TUNNELS = [["wss"], ["wss"]]
DIAGNOSTICS = (
    "invalid WSS record padding",
    "invalid protected record padding",
    "expected a binary WebSocket message",
    "recv from websocket error",
    "peer handshake headers must be anonymous",
    "invalid or unexpected peer ID",
    "missing initiator ID",
    "missing responder ID",
    "expected Noise responder handshake",
    "Noise XX handshake payload must be empty",
    "Noise handshake read failed",
    "Noise transport read failed",
    "Noise transport message invalid",
    "invalid network secret proof",
    "pinned remote static pubkey mismatch",
    "InvalidCertificate",
    "UnknownIssuer",
    "NotValidForName",
)


def write_json(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")


def node_config(directory, side, revision, certificates, noise, secret):
    path = wss.config(directory, side, "edge", secret, certificates, noise, side,
                      trust=revision == "main")
    config = path.read_text()
    if side == 1:
        config = config.replace("ws://127.0.0.1:", "wss://127.0.0.1:")
    elif revision == "privacy":
        config = config.replace("#easytier-tls=verify", "")
    path.write_text(config)
    return path


def start_peer(stack, opts, names, directory, side, label, certificates, noise, secret):
    config = node_config(directory, side, label, certificates, noise, secret)
    return wss.launch(
        stack, names[side], directory / f"peer-{side}.log",
        "env", "RUST_LOG=debug", f"SSL_CERT_FILE={certificates[0]}", opts.binaries[label]["core"],
        "--config-file", str(config), "--state-dir", str(config.with_suffix(".state")),
        "--rpc-portal", lab.RPC,
    )


def tunnel_kinds(ns, cli):
    try:
        result = lab.command(cli, "-p", lab.RPC, "-v", "peer", "list",
                             ns=ns, timeout=1.5, check=False)
        if result.returncode:
            return None
        peers = json.loads(result.stdout)
        return [
            connection["tunnel"]["tunnel_type"]
            for peer in peers for connection in (peer.get("peer") or {}).get("conns", [])
            if connection.get("tunnel") and not connection.get("is_closed", False)
        ]
    except (subprocess.TimeoutExpired, ValueError, TypeError, KeyError):
        return None


def observe_overlay(row, opts, names, processes):
    deadline = time.monotonic() + opts.wait_seconds
    labels = (row["client"], row["server"])
    while True:
        current = []
        for side, (name, label) in enumerate(zip(names, labels, strict=True)):
            kinds = tunnel_kinds(name, opts.binaries[label]["cli"])
            row["cli_attempts"][side] += 1
            current.append(kinds)
            if kinds is not None:
                row["cli_observed"][side] = True
                row["tunnels"][side] = kinds
        if current == EXPECTED_TUNNELS and all(p.poll() is None for p in processes):
            return True
        if time.monotonic() >= deadline or any(p.poll() is not None for p in processes):
            return False
        time.sleep(0.15)


def collect_ingress(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def close_client_and_flush_trace(client, edge, trace_path):
    if client:
        lab.stop(client)
    if edge and edge.poll() is None:
        # The shared ingress appends its trace when a WebSocket session closes.
        # Allow enough time for both an active session and retry sessions to flush.
        deadline = time.monotonic() + 1.5
        last_change = time.monotonic()
        prior_size = None
        while time.monotonic() < deadline and edge.poll() is None:
            size = trace_path.stat().st_size if trace_path.exists() else 0
            if size != prior_size:
                last_change = time.monotonic()
                prior_size = size
            if size and time.monotonic() - last_change >= 0.3:
                break
            time.sleep(0.05)


def diagnostic_markers(path):
    if not path.exists():
        return []
    # Export canonical messages only. Raw diagnostic context can contain identities
    # or secret-related state and stays in the disposable trial directory.
    found = set()
    with path.open(errors="replace") as stream:
        for line in stream:
            folded = line.casefold()
            found.update(marker for marker in DIAGNOSTICS if marker.casefold() in folded)
    return [marker for marker in DIAGNOSTICS if marker in found]


def trace_artifact(directory, relative):
    return {"path": str(relative), "sha256": lab.sha256(directory / relative)}


def run_trial(opts, client_label, server_label, trial, certificates):
    trial_id = f"{client_label}-to-{server_label}-{trial:02d}"
    row = {
        "trial_id": trial_id, "trial": trial,
        "client": client_label, "server": server_label,
        "client_revision": REVISIONS[client_label], "server_revision": REVISIONS[server_label],
        "nonce": f"dpi12/{opts.seed}/{trial_id}",
        "stage": "listener", "tls": False, "http_upgrade": False, "overlay": False,
        "tunnels": [[], []], "cli_observed": [False, False], "cli_attempts": [0, 0],
        "ingress_ready": False, "routes": [],
        "a_to_b": None, "b_to_a": None,
    }
    trace_relative = Path("traces", f"{trial_id}.jsonl")
    diagnostic_relative = Path("logs", f"{trial_id}.json")
    phase = "topology"
    with tempfile.TemporaryDirectory(prefix="dpi12-trial-") as temp:
        directory = Path(temp)
        (directory / "current").write_text(trial_id)
        trace_path = directory / "sessions.jsonl"
        try:
            with wss.topology("open") as names, ExitStack() as stack:
                phase = "secure-config"
                secret = uuid.uuid4().hex
                noise = wss.noise_key(directory)
                phase = "backend-readiness"
                server = start_peer(stack, opts, names, directory, 1, server_label,
                                    certificates, noise, secret)
                if not lab.wait_for(lambda: lab.port_listens(names[1], "wss", wss.BACKEND_PORT),
                                    8, (server,)):
                    raise RuntimeError("WSS backend did not listen")
                phase = "backend-loopback-binding"
                sockets = lab.command("ss", "-Hltn", ns=names[1]).stdout.splitlines()
                bound = [line.split()[3] for line in sockets if f":{wss.BACKEND_PORT} " in line]
                if bound not in ([f"127.0.0.1:{wss.BACKEND_PORT}"],
                                 [f"127.0.0.1%lo:{wss.BACKEND_PORT}"]):
                    raise RuntimeError("WSS backend listener was not restricted to loopback")
                phase = "ingress-readiness"
                _, leaf, key = certificates
                edge = wss.launch(stack, names[1], directory / "edge.log",
                                  sys.executable, str(opts.edge), lab.OUTER[1],
                                  str(leaf), str(key), str(directory), "wss")
                row["ingress_ready"] = bool(lab.wait_for(
                    lambda: lab.port_listens(names[1], "wss", wss.PORT), 8, (server, edge)
                ))
                if not row["ingress_ready"]:
                    raise RuntimeError("WSS ingress did not listen")
                client = None
                try:
                    phase = "client-start"
                    client = start_peer(stack, opts, names, directory, 0, client_label,
                                        certificates, noise, secret)
                    phase = "overlay-poll"
                    row["overlay"] = observe_overlay(row, opts, names, (client, server, edge))
                    if row["overlay"]:
                        phase = "tun-transfer"
                        row["routes"], row["a_to_b"], row["b_to_a"] = wss.transfer(
                            stack, names, directory, row["nonce"]
                        )
                finally:
                    close_client_and_flush_trace(client, edge, trace_path)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            row["runner_error"] = type(error).__name__
            if phase == "tun-transfer" and str(error).startswith("expected TUN routes"):
                phase = "tun-route"
            row["runner_error_context"] = phase
        trace_rows = collect_ingress(trace_path)
        trace = [session for session in trace_rows
                 if session.get("kind") == "easytier" and session.get("trial") == trial_id]
        with (opts.output / trace_relative).open("x") as stream:
            for session in trace:
                print(json.dumps(session, sort_keys=True), file=stream)
        write_json(opts.output / diagnostic_relative, {
            "client": diagnostic_markers(directory / "peer-0.log"),
            "server": diagnostic_markers(directory / "peer-1.log"),
            "ingress": diagnostic_markers(directory / "edge.log"),
        })

    row["tls"] = any(item.get("tls") == "TLSv1.3" for item in trace)
    row["http_upgrade"] = any(item.get("tls") == "TLSv1.3" and item.get("upgraded") is True
                              for item in trace)
    if row["a_to_b"] and row["b_to_a"] and row["http_upgrade"]:
        row["stage"] = "delivered"
    elif row["overlay"] and row["http_upgrade"]:
        row["stage"] = "tun"
    elif row["http_upgrade"]:
        row["stage"] = "overlay"
    elif row["tls"]:
        row["stage"] = "http-upgrade"
    elif row["ingress_ready"]:
        row["stage"] = "tls"
    row["artifacts"] = {
        "ingress": trace_artifact(opts.output, trace_relative),
        "diagnostics": trace_artifact(opts.output, diagnostic_relative),
    }
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for role in ("old", "new"):
        for executable in ("core", "cli"):
            parser.add_argument(f"--{role}-{executable}", required=True, type=Path)
    parser.add_argument("--trials", type=int, required=True)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--series", choices=("main", "replay"))
    parser.add_argument("--edge", type=Path, default=Path(__file__).with_name("edge.py"))
    parser.add_argument("--wait-seconds", type=float, default=8)
    opts = parser.parse_args()
    opts.output = opts.output.resolve()
    opts.edge = opts.edge.resolve()
    opts.series = opts.series or opts.output.name
    if opts.trials < 1 or opts.wait_seconds <= 0 or opts.series not in ("main", "replay"):
        parser.error("provide positive trial and wait values and a main or replay series")
    if sys.platform != "linux" or os.geteuid() != 0:
        parser.error("this experiment requires root inside a Linux test guest")
    if not opts.edge.is_file():
        parser.error("the shared 009 edge.py is required beside the runner or via --edge")

    opts.binaries = {
        "main": {"core": str(opts.old_core.resolve()), "cli": str(opts.old_cli.resolve())},
        "privacy": {"core": str(opts.new_core.resolve()), "cli": str(opts.new_cli.resolve())},
    }
    artifacts = {}
    for label, paths in opts.binaries.items():
        artifacts[label] = {"commit": REVISIONS[label]}
        for kind, path in paths.items():
            if not os.access(path, os.X_OK) or not Path(path).is_file():
                parser.error(f"{label} {kind} is not an executable file")
            artifacts[label][f"{kind}_sha256"] = lab.sha256(path)

    opts.output.mkdir(parents=True, exist_ok=True)
    if any(opts.output.iterdir()):
        parser.error("the output directory must be empty")
    (opts.output / "traces").mkdir()
    (opts.output / "logs").mkdir()
    arms = list(itertools.product(REVISIONS, REVISIONS, range(1, opts.trials + 1)))
    random.Random(opts.seed).shuffle(arms)
    with tempfile.TemporaryDirectory(prefix="dpi12-pki-") as temp:
        certificates = wss.pki(Path(temp))
        write_json(opts.output / "manifest.json", {
            "schema_version": 1, "series": opts.series, "seed": opts.seed,
            "trials_per_arm": opts.trials, "revisions": artifacts,
            "hostname": wss.HOST, "port": wss.PORT, "backend": "wss",
            "payload_bytes": lab.SIZE, "wait_seconds": opts.wait_seconds,
            "test_ca_sha256": lab.sha256(certificates[0]),
            "test_leaf_sha256": lab.sha256(certificates[1]),
            "edge_sha256": lab.sha256(opts.edge),
        })
        with (opts.output / "trials.jsonl").open("x") as stream:
            for client, server, trial in arms:
                row = run_trial(opts, client, server, trial, certificates)
                print(json.dumps(row, sort_keys=True), file=stream, flush=True)
                print(f"DPI12 {row['trial_id']} tls={row['tls']} upgrade={row['http_upgrade']} "
                      f"overlay={row['overlay']} stage={row['stage']}", flush=True)


if __name__ == "__main__":
    main()
