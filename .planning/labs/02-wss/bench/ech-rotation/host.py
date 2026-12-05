#!/usr/bin/env python3
"""Preregister and run two independent offline ECH rotation VMs."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import uuid


HERE = Path(__file__).resolve().parent
WSS = HERE.parents[1]
PHASE1 = WSS.parent / "01-dpi"
sys.path.insert(0, str(PHASE1))
import lab
from check import pack, read

BLOCKS = ("block-1", "block-2")
SCENARIOS = (
    "baseline-aa", "stale-live-ab", "stale-fresh-ab", "updated-bb",
    "wrong-ca-bb", "wrong-peer-bb", "restored-bb", "rollback-aa",
)
OBSERVATIONS = {
    "probe_interval_ns": 1_000_000_000,
    "delivery_deadline_ns": 4_000_000_000,
    "recovery_deadline_ns": 30_000_000_000,
    "negative_window_ns": 30_000_000_000,
    "payload_bytes": 262144,
}


def frozen_inputs(args):
    paired = WSS / "evidence/ech-paired"
    result = read(paired / "result.json")
    registered = read(paired / "registration.json")
    build = read(WSS / "bench/socket-profile/control/build.json")
    files = {
        "core": args.core,
        "cli": args.cli,
        "dpi0_lab.py": lab.BASELINE / "run_lab.py",
        "dpi1_lab.py": lab.SPIKES / "002-wss-https-edge/run_lab.py",
        "pilot_guest.py": PHASE1 / "guest/pilot_guest.py",
        "ech_material.py": WSS / "guest/ech_material.py",
        "wss_guest.py": WSS / "guest/wss_guest.py",
        "rotation_guest.py": HERE / "guest.py",
    }
    digests = {name: lab.sha(path) for name, path in files.items()}
    image = lab.sha(args.base)
    if not (
        result["main"]["status"] == "observed_pass"
        and result["registration_sha256"] == lab.sha(paired / "registration.json")
        and digests["core"] == registered["builds"]["E"] == result["builds"]["E"] == build["executables"]["easytier-core"]
        and digests["cli"] == registered["staged_sha256"]["cli"] == build["executables"]["easytier-cli"]
        and image == registered["image_sha256"] == read(PHASE1 / "provision/provision.json")["image_sha256"]
    ):
        raise ValueError("the VM or candidate differs from the accepted paired experiment")
    for name in ("dpi0_lab.py", "dpi1_lab.py", "pilot_guest.py", "ech_material.py", "wss_guest.py"):
        if digests[name] != registered["staged_sha256"][name]:
            raise ValueError(f"fixture differs from the paired experiment: {name}")
    return {
        "schema": 1, "blocks": list(BLOCKS), "scenarios": list(SCENARIOS),
        "observations": OBSERVATIONS, "image_sha256": image,
        "paired_result_sha256": lab.sha(paired / "result.json"), "core_sha256": digests["core"],
        "cli_sha256": digests["cli"], "staged_sha256": digests, "runner_sha256": lab.sha(Path(__file__)),
        "server_procedure": "Restart the listener with the desired ECHConfig/private-key paths and stable TLS/peer identity.",
        "client_procedure": "Retain the existing initiator for the first stale window, then use fresh clients for the remaining controls.",
    }, files


def write_json(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")


def run_guest(args, files):
    vm = lab.load_vm()
    qemu = shutil.which("qemu-system-aarch64")
    if not qemu or not shutil.which("hdiutil"):
        raise RuntimeError("an offline ARM64 QEMU runner and hdiutil are required")
    run_dir = args.logs / args.run
    run_dir.mkdir(parents=True, exist_ok=False)
    serial = run_dir / "serial.log"
    with tempfile.TemporaryDirectory(prefix="gsd-wss-0214-") as directory:
        work = Path(directory)
        seed = work / "seed"
        seed.mkdir()
        for name, source in files.items():
            shutil.copyfile(source, seed / name)
        shutil.copyfile(args.evidence / "registration.json", seed / "inputs.json")
        (seed / "user-data").write_text(vm.USER_DATA)
        (seed / "meta-data").write_text(f"instance-id: wss-rotation-{uuid.uuid4()}\n")
        (seed / "network-config").write_text("version: 2\nethernets: {}\n")
        (seed / "emit-evidence.py").write_text(vm.EMIT_EVIDENCE)
        (seed / "runner.sh").write_text(vm.GUEST_SETUP +
            'cp /run/lab-seed/inputs.json .\n'
            f'exec /usr/bin/python3 -B -u rotation_guest.py {args.run}\n')
        iso = work / "seed.iso"
        subprocess.run(["hdiutil", "makehybrid", "-quiet", "-iso", "-joliet", "-default-volume-name",
                        "CIDATA", "-o", str(iso), str(seed)], check=True)
        code = vm.run_guest(args, work, qemu, Path(qemu).parent.parent / "share/qemu", iso, serial)
        archive = work / "evidence.tar.gz"
        guest_status = vm.decode_archive(serial, archive)
        write_json(run_dir / "exit.json", {"qemu": code, "guest_and_archive": guest_status})
        if code or guest_status != [(0, 0)]:
            shutil.copyfile(archive, run_dir / "partial-evidence.tar.gz")
            raise RuntimeError(f"{args.run}: VM exit {code}, guest/archive {guest_status}. See {run_dir}")
        vm.extract_evidence(archive, work)
        receipt = pack(work / "evidence", args.evidence / args.run)
        print(json.dumps({"block": args.run, **receipt}, sort_keys=True), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--register", action="store_true")
    mode.add_argument("--run", choices=BLOCKS)
    for name in ("base", "core", "cli", "evidence", "logs"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--accelerator", choices=("hvf", "tcg"), default="hvf")
    parser.add_argument("--host-timeout", type=int, default=900)
    args = parser.parse_args()
    args.base = args.base.resolve(strict=True)
    if args.host_timeout < 1:
        parser.error("--host-timeout must be positive")
    registration, files = frozen_inputs(args)
    path = args.evidence / "registration.json"
    if args.register:
        args.evidence.mkdir(parents=True, exist_ok=True)
        write_json(path, registration)
        print(lab.sha(path), flush=True)
        return
    if read(path) != registration:
        raise ValueError("current inputs differ from preregistration")
    run_guest(args, files)


if __name__ == "__main__":
    main()
