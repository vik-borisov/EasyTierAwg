#!/usr/bin/env python3
"""Freeze and run six native QUIC integration observations in an offline VM."""

import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import uuid


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
PHASE1 = HERE.parent / "01-dpi"
NATIVE = HERE.parent / "04-quic/measure"
sys.path.insert(0, str(PHASE1))
import lab
import check

BASE_URI = "quic://192.0.2.2:443"


def schedule():
    slots = []
    for attempt in range(1, 4):
        for variant in ("v1", "v2"):
            explicit = variant == "v2"
            pair = f"smoke-{attempt:02}"
            slots.append({
                "id": f"{pair}-{variant}", "pair": pair, "variant": variant,
                "authentication": "valid-pin", "case": "overlay",
                "protocol": "quic", "condition": "clean",
                "client_uri": BASE_URI + ("?version=2" if explicit else ""),
                "listener_uri": BASE_URI + ("?allow_v2=true" if explicit else ""),
            })
    return slots


def write(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")


def source_files():
    return {
        "dpi0_lab.py": lab.BASELINE / "run_lab.py",
        "dpi1_lab.py": lab.SPIKES / "002-wss-https-edge/run_lab.py",
        "pilot_guest.py": PHASE1 / "guest/pilot_guest.py",
        "interop_guest.py": NATIVE / "interop_guest.py",
        "smoke_guest.py": HERE / "smoke_guest.py",
    }


def inputs(args):
    if not re.fullmatch(r"[a-f0-9]{40}", args.revision):
        raise ValueError("a complete product revision is required")
    files = {"core": args.core, "candidate-core": args.core, "cli": args.cli, **source_files()}
    hashes = {name: lab.sha(path) for name, path in files.items()}
    image = lab.sha(args.base)
    if image != check.read(PHASE1 / "provision/provision.json")["image_sha256"]:
        raise ValueError("the VM differs from the pinned clean image")
    return {
        "schema": 1, "source_revision": args.revision,
        "core_sha256": hashes["core"], "cli_sha256": hashes["cli"],
        "image_sha256": image, "staged_sha256": hashes,
        "runner_sha256": lab.sha(Path(__file__)), "schedule": schedule(),
        "deadline_ns": 4_000_000_000, "size_per_direction": 262144,
        "client_v2_uri": BASE_URI + "?version=2",
        "listener_v2_uri": BASE_URI + "?allow_v2=true",
        "external_nic": False,
    }, files


def run(args):
    recorded, files = inputs(args)
    qemu = shutil.which("qemu-system-aarch64")
    if not qemu or not shutil.which("hdiutil"):
        raise RuntimeError("QEMU and hdiutil are required")
    if args.evidence.exists() or args.output.exists():
        raise ValueError("use fresh evidence and runtime output directories")
    args.base = args.base.resolve(strict=True)
    args.output.mkdir(parents=True)
    args.evidence.mkdir(parents=True)
    write(args.evidence / "registration.json", recorded)
    vm = lab.load_vm()
    with tempfile.TemporaryDirectory(prefix="quic-integration-smoke-") as directory:
        work = Path(directory)
        seed = work / "seed"
        seed.mkdir()
        for name, source in files.items():
            shutil.copyfile(source, seed / name)
        write(seed / "inputs.json", recorded)
        write(seed / "schedule.json", recorded["schedule"])
        (seed / "user-data").write_text(vm.USER_DATA)
        (seed / "meta-data").write_text(f"instance-id: quic-integration-{uuid.uuid4()}\n")
        (seed / "network-config").write_text("version: 2\nethernets: {}\n")
        (seed / "emit-evidence.py").write_text(vm.EMIT_EVIDENCE)
        (seed / "runner.sh").write_text(
            vm.GUEST_SETUP
            + "install -m 755 /run/lab-seed/candidate-core ./candidate-core\n"
            + "cp /run/lab-seed/{schedule,inputs}.json .\n"
            + "exec /usr/bin/python3 -B -u smoke_guest.py\n"
        )
        iso = work / "seed.iso"
        subprocess.run(["hdiutil", "makehybrid", "-quiet", "-iso", "-joliet",
                        "-default-volume-name", "CIDATA", "-o", str(iso), str(seed)], check=True)
        serial = args.output / "serial.log"
        status = vm.run_guest(args, work, qemu, Path(qemu).parent.parent / "share/qemu", iso, serial)
        archive = work / "evidence.tar.gz"
        guest_status = vm.decode_archive(serial, archive)
        write(args.output / "exit.json", {"qemu": status, "guest_and_archive": guest_status})
        vm.extract_evidence(archive, args.output)
        raw = args.output / "evidence"
        if status != 0 or guest_status != [(0, 0)]:
            shutil.copyfile(archive, args.output / "partial-evidence.tar.gz")
            raise RuntimeError("guest failed; runtime log and partial archive retained")
        packed = work / "packed"
        check.pack(raw, packed)
        for name in ("raw.tar.gz", "SHA256SUMS"):
            with (packed / name).open("rb") as source, (args.evidence / name).open("xb") as target:
                shutil.copyfileobj(source, target)
    print(json.dumps({"registration_sha256": lab.sha(args.evidence / "registration.json"),
                      "archive": str(args.evidence / "raw.tar.gz"),
                      "attempts": len(recorded["schedule"])}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("base", "core", "cli", "output", "evidence"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--accelerator", choices=("hvf", "tcg"), default="hvf")
    parser.add_argument("--host-timeout", type=int, default=600)
    run(parser.parse_args())


if __name__ == "__main__":
    main()
