#!/usr/bin/env python3
"""Replay the HTTP/3 version matrix inside a snapshot-based ARM64 VM with no NIC."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import uuid


HERE = Path(__file__).resolve().parent
SPIKE = HERE.parent
sys.path.insert(0, str(SPIKE.parent / "001-dpi-baseline"))
import run_vm as lab


def verify_wheels(directory):
    lock = (HERE / "requirements-linux-arm64-cp312.txt").read_text()
    expected = set(re.findall(r"--hash=sha256:([a-f0-9]{64})", lock))
    wheels = sorted(directory.glob("*.whl"))
    observed = {hashlib.sha256(wheel.read_bytes()).hexdigest() for wheel in wheels}
    if not expected or len(wheels) != len(expected) or observed != expected:
        raise ValueError("the wheel directory must match the pinned Linux ARM64 wheel hashes")
    return wheels


def seed_image(directory, wheels):
    seed = directory / "seed"
    seed.mkdir()
    (seed / "user-data").write_text(lab.USER_DATA)
    (seed / "meta-data").write_text(f"instance-id: dpi008-{uuid.uuid4()}\n")
    (seed / "network-config").write_text("version: 2\nethernets: {}\n")
    (seed / "emit-evidence.py").write_text(lab.EMIT_EVIDENCE)
    shutil.copyfile(SPIKE / "compare.py", seed / "compare.py")
    shutil.copyfile(HERE / "run_guest.sh", seed / "runner.sh")
    with tarfile.open(seed / "wheels.tar", "x", dereference=True) as archive:
        for wheel in wheels:
            archive.add(wheel, arcname=wheel.name, recursive=False)
    iso = directory / "seed.iso"
    subprocess.run(["hdiutil", "makehybrid", "-quiet", "-iso", "-joliet", "-default-volume-name",
                    "CIDATA", "-o", str(iso), str(seed)], check=True)
    return iso


def verify_reports(evidence):
    verified = {}
    for label, trials, seed in (("main", 12, 20261202), ("replay", 6, 20261203)):
        path = evidence / f"{label}.json"
        checks = {}
        if path.is_file():
            result = json.loads(path.read_text())
            checks["trial_count"] = result.get("trials_per_matching_arm") == trials
            checks["seed"] = result.get("seed") == seed
            checks["environment"] = (result.get("platform", "").startswith("Linux-")
                                     and result.get("python", "").startswith("3.12.")
                                     and result.get("aioquic") == "1.3.0")
            checks["independent_protocol_verifier"] = subprocess.run(
                ["jq", "-e", "-f", str(SPIKE / "verify.jq"), str(path)],
                stdout=subprocess.DEVNULL, check=False,
            ).returncode == 0
        verified[label] = checks
    (evidence / "verification.json").write_text(json.dumps(verified, indent=2, sort_keys=True) + "\n")
    return all(checks and all(checks.values()) for checks in verified.values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, required=True, help="Ubuntu ARM64 cloud image in QCOW2 format")
    parser.add_argument("--wheels", type=Path, required=True, help="Linux ARM64 wheel directory")
    parser.add_argument("--output", type=Path, required=True, help="new directory for evidence and private serial log")
    parser.add_argument("--accelerator", choices=("hvf", "tcg"), default="hvf")
    parser.add_argument("--host-timeout", type=int, default=540)
    args = parser.parse_args()
    qemu = shutil.which("qemu-system-aarch64")
    if not all((qemu, shutil.which("hdiutil"), shutil.which("jq"))):
        parser.error("QEMU AArch64, hdiutil and jq are required")
    try:
        args.base = args.base.resolve(strict=True)
        with args.base.open("rb") as source:
            if source.read(4) != b"QFI\xfb":
                raise ValueError("the Ubuntu base must be a QCOW2 image")
        wheels = verify_wheels(args.wheels)
        args.output.mkdir(parents=True)
        log = args.output / "serial.log"
        with tempfile.TemporaryDirectory(prefix="dpi008-vm-") as work:
            work = Path(work)
            image = seed_image(work, wheels)
            firmware = Path(qemu).parent.parent / "share/qemu"
            qemu_code = lab.run_guest(args, work, qemu, firmware, image, log)
            archive = work / "evidence.tar.gz"
            guest_codes = lab.decode_archive(log, archive)
            lab.extract_evidence(archive, args.output)
        verified = verify_reports(args.output / "evidence")
        if qemu_code or guest_codes != [(0, 0)] or not verified:
            raise ValueError(f"QEMU exit {qemu_code}, guest run and archive results {guest_codes}, verified {verified}")
    except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError) as error:
        print(f"VM experiment failed: {error}", file=sys.stderr)
        return 1
    print(f"Verified both Linux matrices. Evidence: {args.output / 'evidence'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
