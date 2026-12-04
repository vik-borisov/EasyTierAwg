#!/usr/bin/env python3
"""Verify peer compatibility on a direct veth link inside a disposable no-NIC VM."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import uuid

HERE = Path(__file__).resolve().parent
WSS = HERE.parent
PHASE1 = WSS.parent / "01-dpi"
sys.path.insert(0, str(PHASE1))
import lab as baseline


def run(args, *, guest=HERE / "guest.py"):
    vm = baseline.load_vm()
    files = {
        "core": args.core, "cli": args.cli, "candidate-core": args.candidate_core,
        "dpi0_lab.py": baseline.BASELINE / "run_lab.py",
        "dpi1_lab.py": baseline.SPIKES / "002-wss-https-edge/run_lab.py",
        "pilot_guest.py": PHASE1 / "guest/pilot_guest.py",
        "ech_material.py": WSS / "guest/ech_material.py",
        "wss_guest.py": WSS / "guest/wss_guest.py",
        "interop_guest.py": guest,
    }
    inputs = {
        "staged_sha256": {name: baseline.sha(path) for name, path in files.items()},
        "image_sha256": baseline.sha(args.base),
        "candidate_build_sha256": baseline.sha(WSS / "build.json"),
        "baseline_build_sha256": baseline.sha(baseline.BUILD),
    }
    base = json.loads(baseline.BUILD.read_text())["executables"]
    candidate = json.loads((WSS / "build.json").read_text())["executables"]
    image = json.loads((PHASE1 / "provision/provision.json").read_text())
    hashes = inputs["staged_sha256"]
    if not (hashes["core"] == base["easytier-core"] and hashes["candidate-core"] == candidate["easytier-core"]
            and hashes["cli"] == base["easytier-cli"] == candidate["easytier-cli"]
            and inputs["image_sha256"] == image["image_sha256"]):
        raise ValueError("unexpected binary or VM image")
    args.base = args.base.resolve(strict=True)
    args.output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="gsd-wss-interop-") as temp:
        work = Path(temp)
        seed = work / "seed"
        seed.mkdir()
        for name, file in files.items():
            shutil.copyfile(file, seed / name)
        (seed / "inputs.json").write_text(json.dumps(inputs, indent=2, sort_keys=True) + "\n")
        (seed / "user-data").write_text(vm.USER_DATA)
        (seed / "meta-data").write_text(f"instance-id: wss-interop-{uuid.uuid4()}\n")
        (seed / "network-config").write_text("version: 2\nethernets: {}\n")
        (seed / "emit-evidence.py").write_text(vm.EMIT_EVIDENCE)
        (seed / "runner.sh").write_text(vm.GUEST_SETUP +
            "install -m 755 /run/lab-seed/candidate-core ./candidate-core\n"
            "cp /run/lab-seed/inputs.json ./evidence/inputs.json\n"
            "exec /usr/bin/python3 -B -u interop_guest.py\n")
        iso = work / "seed.iso"
        subprocess.run(["hdiutil", "makehybrid", "-quiet", "-iso", "-joliet", "-default-volume-name", "CIDATA",
                        "-o", str(iso), str(seed)], check=True)
        qemu = shutil.which("qemu-system-aarch64")
        if not qemu:
            raise RuntimeError("qemu-system-aarch64 is required")
        serial = args.output / "serial.log"
        code = vm.run_guest(args, work, qemu, Path(qemu).parent.parent / "share/qemu", iso, serial)
        archive = work / "evidence.tar.gz"
        outcome = vm.decode_archive(serial, archive)
        vm.extract_evidence(archive, work)
        shutil.copytree(work / "evidence", args.output / "evidence")
        if code or outcome != [(0, 0)]:
            raise ValueError(f"VM exit {code}, guest/archive {outcome}")
    raw = args.output / "evidence"
    index = {p.relative_to(raw).as_posix(): baseline.sha(p) for p in raw.rglob("*") if p.is_file()}
    (raw / "manifest.json").write_text(json.dumps({"sha256": index}, sort_keys=True, indent=2) + "\n")


def arguments(description):
    parser = argparse.ArgumentParser(description=description)
    for name in ("base", "core", "cli", "candidate-core", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--accelerator", choices=("hvf", "tcg"), default="hvf")
    parser.add_argument("--host-timeout", type=int, default=300)
    return parser.parse_args()


if __name__ == "__main__":
    run(arguments(__doc__))
