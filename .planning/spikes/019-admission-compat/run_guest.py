#!/usr/bin/env python3
"""Compare TCP and WSS admission using the same two offline Linux builds."""

import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import uuid

REVISION = "f3aae41ab55964847e90047597aa58452755aed6"
TCP_PORT = 28419
REUSED_RUNNER = Path("/run/lab-seed/dpi012_lab.py")
spec = importlib.util.spec_from_file_location("dpi012_lab", REUSED_RUNNER)
experiment = importlib.util.module_from_spec(spec)
spec.loader.exec_module(experiment)


def wss_config(directory, side, _revision, certificates, noise, secret):
    return experiment.node_config_stock(directory, side, "main", certificates, noise, secret)


def tcp_config(directory, side, _revision, certificates, noise, secret):
    testing_wss = wss_config(directory, side, "main", certificates, noise, secret)
    contents = testing_wss.read_text()
    if side == 1:
        contents = contents.replace(
            f"wss://127.0.0.1:{experiment.wss.BACKEND_PORT}{experiment.wss.PATH}",
            f"tcp://{experiment.lab.OUTER[1]}:{TCP_PORT}",
        )
    else:
        contents = contents.replace(
            f"wss://{experiment.wss.HOST}:{experiment.wss.PORT}{experiment.wss.PATH}#easytier-tls=verify",
            f"tcp://{experiment.lab.OUTER[1]}:{TCP_PORT}",
        )
    if contents == testing_wss.read_text():
        raise ValueError("the reused WSS configuration did not match the TCP conversion")
    testing_wss.write_text(contents)
    return testing_wss


def tcp_listens(namespace):
    sockets = experiment.lab.command("ss", "-Hltn", ns=namespace).stdout
    return any(f":{TCP_PORT} " in line for line in sockets.splitlines())


def tcp_trial(opts, client, server, trial, certificates):
    trial_id = f"{client}-to-{server}-{trial:02d}"
    nonce = f"dpi12/{opts.seed}/{trial_id}"
    evidence = {
        "trial_id": trial_id,
        "trial": trial,
        "client": client,
        "server": server,
        "nonce": nonce,
        "cli_observed": [False, False],
        "cli_attempts": [0, 0],
        "tunnels": [[], []],
        "routes": [],
        "a_to_b": None,
        "b_to_a": None,
        "overlay": False,
    }
    with tempfile.TemporaryDirectory(prefix="dpi019-tcp-") as scratch:
        directory = Path(scratch)
        with experiment.wss.topology("open") as names, experiment.ExitStack() as stack:
            secret = uuid.uuid4().hex
            noise = experiment.wss.noise_key(directory)
            responder = experiment.start_peer(
                stack, opts, names, directory, 1, server, certificates, noise, secret,
            )
            if not experiment.lab.wait_for(
                lambda: tcp_listens(names[1]), 8, (responder,)
            ):
                raise RuntimeError(f"{trial_id}: TCP responder did not listen")
            initiator = experiment.start_peer(
                stack, opts, names, directory, 0, client, certificates, noise, secret,
            )
            evidence["overlay"] = experiment.observe_overlay(
                evidence, opts, names, (initiator, responder),
            )
            if evidence["overlay"]:
                routes, a_to_b, b_to_a = experiment.wss.transfer(stack, names, directory, nonce)
                evidence.update(routes=routes, a_to_b=a_to_b, b_to_a=b_to_a)
        diagnostics = {
            "client": experiment.diagnostic_markers(directory / "peer-0.log"),
            "server": experiment.diagnostic_markers(directory / "peer-1.log"),
        }
    evidence["diagnostics"] = diagnostics
    print(f"DPI019 TCP {trial_id} overlay={evidence['overlay']}", flush=True)
    # Keep the WSS matrix's output contract. TCP has no TLS/Upgrade phase.
    evidence.update(
        http_upgrade=False,
        tls=False,
        stage="delivered" if evidence["overlay"] else "overlay",
    )
    return evidence


def main() -> None:
    experiment.REVISIONS = {"main": REVISION, "privacy": REVISION}
    experiment.DIAGNOSTICS += ("initiator peer_id mismatch", "peer_id mismatch")
    experiment.node_config_stock = experiment.node_config
    args = list(sys.argv)
    output_index = args.index("--output") + 1
    output_root = Path(args[output_index])
    for scheme in ("wss", "tcp"):
        sys.argv = list(args)
        sys.argv[output_index] = str(output_root / scheme)
        if scheme == "wss":
            experiment.node_config = wss_config
        else:
            experiment.node_config = tcp_config
            experiment.run_trial = tcp_trial
        experiment.EXPECTED_TUNNELS = [[scheme], [scheme]]
        experiment.main()
    manifest_path = output_root / "tcp/manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest.update(backend="tcp", hostname=experiment.lab.OUTER[1], port=TCP_PORT)
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
