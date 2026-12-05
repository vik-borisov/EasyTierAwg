#!/usr/bin/env python3
"""Observe pinned native QUIC peers with the unchanged phase-1 nDPI fixture."""

import json
import os
from pathlib import Path
import secrets
import tempfile
import tomllib
from unittest.mock import patch

from admission_guest import SECRET_FAULT
from interop_guest import PIN_FAILURE, ROLES, hashed, peer_config
import ndpi_guest as ndpi


pilot = ndpi.pilot
SECRET_MODES = ("network-secret", "matching-secret", "wrong-secret")
PIN_MODES = ("valid-pin", "wrong-pin")


def observe_process(process, binary, role, ns, log, root, server_keys, hashes):
    proc = Path("/proc") / str(process.pid)
    argv = [os.fsdecode(arg) for arg in (proc / "cmdline").read_bytes().split(b"\0") if arg]
    with Path(argv[argv.index("--config-file") + 1]).open("rb") as stream:
        cfg = tomllib.load(stream)
    secure = cfg.get("secure_mode", {})
    pin = cfg.get("peer", [{}])[0].get("peer_public_key") if role == "client" else None
    if role == "server" and secure.get("local_private_key"):
        if secure["local_private_key"] != server_keys[0]:
            raise ValueError("running listener used another private key")
        pin = server_keys[1]
    if not (proc / "exe").samefile(binary):
        raise ValueError("running peer differs from staged executable")
    sockets = pilot.CMD("ss", "-Huanp", ns=ns)
    (root / f"sockets-{role}.txt").write_text(sockets.stdout)
    lines = log.read_text(errors="replace").splitlines()
    for prefix, matcher in (("pin", PIN_FAILURE), ("secret", SECRET_FAULT)):
        matches = [hit[0] for line in lines if (hit := matcher.search(line))]
        (root / f"{prefix}-{role}.log").write_text("".join(item + "\n" for item in matches))
    return {
        "pid": process.pid, "exe": os.readlink(proc / "exe"), "binary": binary.name, "samefile": True,
        "sha256": hashes[binary.name], "netns_inode": (proc / "ns/net").stat().st_ino,
        "assigned_namespace": (Path("/var/run/netns") / ns).stat().st_ino,
        "secret_sha256": hashed(cfg["network_identity"]["network_secret"]),
        "peer_pin_sha256": hashed(pin) if pin else None, "secure": secure.get("enabled", False),
        "listeners": cfg["listeners"], "peers": [p["uri"] for p in cfg.get("peer", [])], "flags": cfg["flags"],
    }


def paired_overlay(original, hashes, wrong_key, wrong_secret, names, work, folder, keys, noise, secret, row):
    variant = row["variant"]
    auth = row["authentication"]
    if variant not in ("v1", "v2") or auth not in (*SECRET_MODES, *PIN_MODES):
        raise ValueError("unexpected registered version or authentication")
    if auth != "network-secret" and (row["run"], row["arm"], row["position"]) != ("pilot", "off", "admission"):
        raise ValueError("admission controls require a registered clean pilot slot")
    binary = pilot.HERE / ("candidate-core" if variant == "v2" else "core")
    node_config = pilot.lab.node_config
    launch = pilot.wss.launch
    processes = {}
    runtime = {}

    def config(directory, index, transport, password):
        if auth == "wrong-secret" and index == 0:
            if wrong_secret == password:
                raise ValueError("negative-control secret matched the registered secret")
            password = wrong_secret
        path = node_config(directory, index, transport, password)
        return peer_config(path, index, auth, noise, wrong_key) if auth in PIN_MODES else path

    def scoped_launch(stack, ns, log, *args):
        if args[0] != pilot.CORE:
            return launch(stack, ns, log, *args)
        role = ROLES[names[:2].index(ns)]
        level = "info" if auth == "network-secret" else "debug"
        process = launch(stack, ns, log, str(binary), *args[1:], "--console-log-level", level)
        runtime[role] = process

        def record():
            processes[role] = observe_process(process, binary, role, ns, log, folder, noise, hashes)

        stack.callback(record)
        return process

    with patch.object(pilot.lab, "node_config", config), patch.object(pilot.wss, "launch", scoped_launch):
        result = original(names, work, folder, keys, noise, secret, row)
    for role, record in processes.items():
        record["returncode"] = runtime[role].returncode
    pilot.write_json(folder / "processes.json", processes)
    return result


def main():
    interfaces = sorted(p.name for p in Path("/sys/class/net").iterdir())
    if os.geteuid() or interfaces != ["lo"]:
        raise RuntimeError("paired QUIC trials require the offline, isolated guest")
    inputs = json.loads((pilot.HERE / "inputs.json").read_text())
    hashes = inputs["staged_sha256"]
    pilot.write_json(pilot.OUT / "guest-runtime.json", {
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "initial_interfaces": interfaces,
        "vcpus": os.cpu_count(),
    })
    original = pilot.overlay
    with tempfile.TemporaryDirectory(prefix="quic-admission-negative-") as workdir:
        wrong_key = pilot.wss.noise_key(Path(workdir))
        wrong_secret = secrets.token_hex(16)

        def overlay(*args):
            return paired_overlay(original, hashes, wrong_key, wrong_secret, *args)

        with patch.object(pilot, "overlay", overlay):
            ndpi.main()


if __name__ == "__main__":
    main()
