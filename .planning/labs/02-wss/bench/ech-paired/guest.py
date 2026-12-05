#!/usr/bin/env python3
"""Use the established WSS guest fixture with the three registered build variants."""

import json
import os
from pathlib import Path
from unittest.mock import patch

import wss_guest as native


pilot = native.pilot
BUFFER = "EASYTIER_LAB_WSS_SERVER_WRITE_BUFFER"
BUFFER_MARKER = "wss_server_write_buffer="


def paired_overlay(measure, original_overlay, material, staged, names, work, folder, keys, noise, secret, row):
    variant_id = row["variant_id"]
    expected_variant = {"R": "baseline", "N": "baseline", "E": "candidate"}[variant_id]
    if row["variant"] != expected_variant:
        raise ValueError(f"{row['id']}: inconsistent build variant")
    processes = {}
    launch = pilot.wss.launch
    process_record = native.process_record
    baseline = str(pilot.HERE / "core")
    same_elf = pilot.HERE / "N/core"

    def scoped_launch(stack, namespace, log, *args):
        if args[0] != "env" or args[-2:] != ("--console-log-level", "info"):
            return launch(stack, namespace, log, *args)
        role = native.ROLES[names[:2].index(namespace)]
        if variant_id == "N":
            args = tuple(str(same_elf) if arg == baseline else arg for arg in args)
        if variant_id == "E" and role == "server":
            binary_index = args.index("--config-file") - 1
            args = (*args[:binary_index], f"{BUFFER}=16384", *args[binary_index:])
        else:
            args = (args[0], "-u", BUFFER, *args[1:])
        if row.get("negative"):
            args = (*args[:-1], "debug")
        proc = launch(stack, namespace, log, *args)
        processes[role] = proc
        return proc

    def record(proc, role, ns, log, output, executable, checksum):
        if variant_id == "N":
            executable, checksum = same_elf, staged["candidate-core"]
        details = process_record(proc, role, ns, log, output, executable, checksum)
        env = (Path("/proc") / str(proc.pid) / "environ").read_bytes().split(b"\0")
        prefix = os.fsencode(BUFFER + "=")
        details["write_buffer_env"] = next(
            (os.fsdecode(item[len(prefix):]) for item in env if item.startswith(prefix)), None
        )
        details["write_buffer_markers"] = []
        with log.open(errors="replace") as raw:
            for line in raw:
                plain = native.ANSI.sub("", line)
                if BUFFER_MARKER in plain:
                    details["write_buffer_markers"].append(plain[plain.index(BUFFER_MARKER):].strip())
        return details

    with patch.object(pilot.wss, "launch", scoped_launch), patch.object(native, "process_record", record):
        result = measure(original_overlay, material, staged, names, work, folder, keys, noise, secret, row)
    evidence_path = folder / "native-wss.json"
    evidence = json.loads(evidence_path.read_text())
    evidence["variant_id"] = variant_id
    evidence["tls_server_backend"] = "boringssl" if variant_id == "E" else "rustls"
    for role, process in processes.items():
        evidence["processes"][role]["returncode"] = process.returncode
    pilot.write_json(evidence_path, evidence)
    return result


def main():
    interfaces = sorted(p.name for p in Path("/sys/class/net").iterdir())
    if os.geteuid() or interfaces != ["lo"]:
        raise RuntimeError("paired WSS trials require the offline, isolated guest")
    if pilot.digest(pilot.HERE / "N/core") != pilot.digest(pilot.HERE / "candidate-core"):
        raise RuntimeError("the candidate ELF changed in the no-ECH arm")
    pilot.write_json(pilot.OUT / "guest-runtime.json", {
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "initial_interfaces": interfaces,
        "vcpus": os.cpu_count(),
    })
    # Keep the original measured_overlay available to the wrapper.
    original = native.measured_overlay

    def measured(overlay, material, staged, names, work, folder, keys, noise, secret, row):
        return paired_overlay(original, overlay, material, staged, names, work, folder, keys, noise, secret, row)

    with patch.object(native, "measured_overlay", measured):
        native.main()


if __name__ == "__main__":
    main()
