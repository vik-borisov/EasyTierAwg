#!/usr/bin/env python3
"""Observe explicit QUIC versions in the clean, isolated integration guest."""

import json
import os
from pathlib import Path
from unittest.mock import patch

import interop_guest as native


pilot = native.pilot
BASE_URI = "quic://192.0.2.2:443"


def versioned_measure(original, slot, material, staged):
    original_config = pilot.lab.node_config
    original_launch = pilot.wss.launch
    peers = []
    requested = {
        "v1": (BASE_URI, BASE_URI),
        "v2": (BASE_URI + "?version=2", BASE_URI + "?allow_v2=true"),
    }
    if slot["variant"] not in requested or slot["authentication"] != "valid-pin":
        raise ValueError("unregistered integration version or peer profile")
    client_uri, listener_uri = requested[slot["variant"]]
    if slot["client_uri"] != client_uri or slot["listener_uri"] != listener_uri:
        raise ValueError("URI differs from the registered version selection")

    def config(directory, index, transport, password):
        if transport != "quic":
            raise ValueError("integration smoke requires native QUIC")
        path = original_config(directory, index, transport, password)
        content = path.read_text()
        quoted = json.dumps(BASE_URI)
        if content.count(quoted) != 1:
            raise ValueError("expected exactly one native peer or listener URI")
        uri = client_uri if index == 0 else listener_uri
        path.write_text(content.replace(quoted, json.dumps(uri)))
        return path

    def launch(stack, namespace, log, *args):
        process = original_launch(stack, namespace, log, *args)
        if "--config-file" in args:
            peers.append(process)
        return process

    with patch.object(pilot.lab, "node_config", config), patch.object(pilot.wss, "launch", launch):
        result = original(slot, material, staged)
    folder = pilot.OUT / "trials" / slot["id"]
    records = json.loads((folder / "processes.json").read_text())
    by_pid = {process.pid: process.returncode for process in peers}
    for role, record in records.items():
        if record["pid"] not in by_pid or by_pid[record["pid"]] is None:
            raise RuntimeError(f"{role}: process exit was not observed")
        record["returncode"] = by_pid[record["pid"]]
    pilot.write_json(folder / "processes.json", records)
    return result


def main():
    if os.geteuid() != 0:
        raise RuntimeError("integration smoke requires a disposable Linux guest")
    interfaces = sorted(path.name for path in Path("/sys/class/net").iterdir())
    if interfaces != ["lo"]:
        raise RuntimeError("integration guest must have no external network interface")
    inputs = json.loads((pilot.HERE / "inputs.json").read_text())
    if inputs["core_sha256"] != inputs["staged_sha256"]["core"]:
        raise ValueError("unregistered core")
    if inputs["staged_sha256"]["candidate-core"] != inputs["core_sha256"]:
        raise ValueError("both versions must use the same integrated ELF")
    pilot.OUT.mkdir(exist_ok=True)
    pilot.write_json(pilot.OUT / "guest-runtime.json", {
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "initial_interfaces": interfaces,
        "vcpus": os.cpu_count(),
    })
    original = native.measure

    def measure(slot, material, staged):
        return versioned_measure(original, slot, material, staged)

    with patch.object(native, "measure", measure):
        native.main()


if __name__ == "__main__":
    main()
