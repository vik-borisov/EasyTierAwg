#!/usr/bin/env python3
"""Run five fixed native WSS admission cases in a fresh offline ARM64 guest."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import uuid


HERE = Path(__file__).resolve().parent
WSS = HERE.parents[2]
REPO = WSS.parents[2]
PHASE1 = WSS.parent / "01-dpi"
sys.path.insert(0, str(PHASE1))
import lab
import check

CORE = "5bdc9a33d9aabf0bc4670e65a20c1cda23360f8cc81d319fd3cf2e7435690294"
BUILD = WSS / "bench/socket-profile/control/build.json"
CASES = [["baseline", None], ["candidate", None], ["candidate", "wrong-ca"],
         ["candidate", "stale"], ["candidate", "wrong-peer"]]
GUEST_SOURCES = {
    "dpi0_lab.py": lab.BASELINE / "run_lab.py",
    "dpi1_lab.py": lab.SPIKES / "002-wss-https-edge/run_lab.py",
    "pilot_guest.py": PHASE1 / "guest/pilot_guest.py",
    "ech_material.py": WSS / "guest/ech_material.py",
    "wss_guest.py": WSS / "guest/wss_guest.py",
    "native_interop_guest.py": WSS / "interop/guest.py",
    "interop_guest.py": HERE / "guest.py",
}


def write(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")


def run(args):
    vm = lab.load_vm()
    files = {"core": args.core, "cli": args.cli, "candidate-core": args.candidate_core, **GUEST_SOURCES}
    base, candidate = check.read(lab.BUILD), check.read(BUILD)
    hashes = {name: lab.sha(path) for name, path in files.items()}
    image = lab.sha(args.base)
    check.require(hashes["core"] == base["executables"]["easytier-core"]
                  and hashes["candidate-core"] == candidate["executables"]["easytier-core"] == CORE
                  and hashes["cli"] == base["executables"]["easytier-cli"] == candidate["executables"]["easytier-cli"]
                  and image == check.read(PHASE1 / "provision/provision.json")["image_sha256"],
                  "unexpected binaries or guest image")
    qemu = shutil.which("qemu-system-aarch64")
    check.require(qemu and shutil.which("hdiutil"), "ARM64 QEMU and hdiutil are required")
    args.base = args.base.resolve(strict=True)
    args.output.mkdir(parents=True, exist_ok=False)
    args.evidence.mkdir(parents=True, exist_ok=False)
    registration = {
        "schema": 1, "scope": "buffered native WSS admission", "cases": CASES,
        "external_nic": False, "buffer_variable": "EASYTIER_LAB_WSS_SERVER_WRITE_BUFFER",
        "server_buffer": "16384", "candidate_core_sha256": CORE,
        "candidate_build_sha256": lab.sha(BUILD), "baseline_build_sha256": lab.sha(lab.BUILD),
        "image_sha256": image, "staged_sha256": hashes,
        "host_sha256": lab.sha(Path(__file__)),
        "verifier_sha256": lab.sha(HERE / "verify.py"),
        "native_verifier_sha256": lab.sha(WSS / "interop/verify.py"),
        "vm_sha256": lab.sha(Path(vm.__file__)),
    }
    write(args.evidence / "registration.json", registration)
    inputs = {key: registration[key] for key in ("staged_sha256", "image_sha256",
              "candidate_build_sha256", "baseline_build_sha256")}
    inputs["registration_sha256"] = lab.sha(args.evidence / "registration.json")
    with tempfile.TemporaryDirectory(prefix="wss-buffer-admission-") as workdir:
        work = Path(workdir)
        seed = work / "seed"
        seed.mkdir()
        for name, source in files.items():
            shutil.copyfile(source, seed / name)
        write(seed / "inputs.json", inputs)
        shutil.copyfile(args.evidence / "registration.json", seed / "registration.json")
        (seed / "user-data").write_text(vm.USER_DATA)
        (seed / "meta-data").write_text(f"instance-id: buffered-wss-admission-{uuid.uuid4()}\n")
        (seed / "network-config").write_text("version: 2\nethernets: {}\n")
        (seed / "emit-evidence.py").write_text(vm.EMIT_EVIDENCE)
        (seed / "runner.sh").write_text(vm.GUEST_SETUP +
            "install -m 755 /run/lab-seed/candidate-core ./candidate-core\n"
            "cp /run/lab-seed/{inputs,registration}.json ./evidence/\n"
            "exec /usr/bin/python3 -B -u interop_guest.py\n")
        iso = work / "seed.iso"
        subprocess.run(["hdiutil", "makehybrid", "-quiet", "-iso", "-joliet", "-default-volume-name", "CIDATA",
                        "-o", str(iso), str(seed)], check=True)
        serial = args.output / "serial.log"
        code = vm.run_guest(args, work, qemu, Path(qemu).parent.parent / "share/qemu", iso, serial)
        packed = work / "evidence.tar.gz"
        status = vm.decode_archive(serial, packed)
        vm.extract_evidence(packed, args.output)
        check.require(code == 0 and status == [(0, 0)], f"guest exit {code}, archived status {status}")
    raw = args.output / "evidence"
    write(raw / "manifest.json", {"sha256": {p.relative_to(raw).as_posix(): lab.sha(p)
                                          for p in raw.rglob("*") if p.is_file()}})
    check.pack(raw, args.output / "packed")
    for name in ("raw.tar.gz", "SHA256SUMS"):
        with (args.output / "packed" / name).open("rb") as source, (args.evidence / name).open("xb") as target:
            shutil.copyfileobj(source, target)
    from verify import verify_archive
    result = verify_archive(args.evidence)
    write(args.evidence / "result.json", result)
    print(json.dumps(result, indent=2, sort_keys=True))


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("base", "core", "cli", "candidate-core", "output"):
        cli.add_argument("--" + name, type=Path, required=True)
    cli.add_argument("--evidence", type=Path, default=WSS / "evidence/buffered-cost/admission")
    cli.add_argument("--accelerator", choices=("hvf", "tcg"), default="hvf")
    cli.add_argument("--host-timeout", type=int, default=600)
    run(cli.parse_args())


if __name__ == "__main__":
    main()
