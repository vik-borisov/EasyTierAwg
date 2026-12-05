#!/usr/bin/env python3
"""Freeze and run native QUIC version pairs on the existing offline nDPI image."""

import argparse
import json
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
import uuid


HERE = Path(__file__).resolve().parent
QUIC = HERE.parent
PHASE1 = QUIC.parent / "01-dpi"
sys.path.insert(0, str(PHASE1))
import lab as baseline
from check import canonical, pack, read

RUNS = ("pilot", "block-1", "block-2")
SEEDS = {"pilot": 202612050403, "block-1": 202612050431, "block-2": 202612050432}
CONTROLS = ("http-match", "http-pass", *baseline.TARGETS["quic"])
VARIANTS = ("v1", "v2")
ADMISSION = ("valid-pin", "wrong-pin", "matching-secret", "wrong-secret")
CANDIDATE = QUIC / "native/build.json"
NDPI = PHASE1 / "quic-dpi"
H3_SHA256 = "2f3799797c246a3bf96baa7a387b85df27cac0f94cbc7f7be448184ae4664fc2"


def schedule(run):
    rows = []
    rng = random.Random(SEEDS[run])

    def control(arm, position):
        for case in CONTROLS:
            label = f"{run}-{arm}-{position}-{case}"
            rows.append(dict(id=label, pair=label, run=run, protocol="quic",
                             arm=arm, case=case, position=position))

    def pair(arm, label, order, position, auth):
        for variant in order:
            rows.append(dict(id=f"{label}-{variant}", pair=label, run=run,
                             protocol="quic", arm=arm, case="overlay", position=position,
                             variant=variant, authentication=auth))

    modes = ("on", "off") if run == "block-2" else ("off", "on")
    for arm in modes:
        control(arm, "before")
        orders = list(VARIANTS) if run == "pilot" else list(VARIANTS) * 5
        rng.shuffle(orders)
        if run == "pilot":
            orders = orders[:1]
        for index, first in enumerate(orders, start=1):
            order = VARIANTS if first == "v1" else VARIANTS[::-1]
            pair(arm, f"{run}-{arm}-pair-{index:02}", order, "measurement", "network-secret")
        if run == "pilot" and arm == "off":
            for auth in ADMISSION:
                pair(arm, f"{run}-{arm}-{auth}", VARIANTS, "admission", auth)
        control(arm, "after")
    baseline.validate_schedule(rows)
    return rows


def frozen_inputs(args):
    base = read(baseline.BUILD)
    candidate = read(CANDIDATE)
    provision = read(NDPI / "provision.json")
    lock = read(NDPI / "classifier-lock.json")
    if not (all(candidate[k] == base[k] for k in ("source", "target", "profile")) and
            "quic-v2-lab" in candidate["features"] and candidate["locked"]):
        raise ValueError("unexpected historical build provenance")
    for name, digest in candidate["patches_sha256"].items():
        path = (QUIC / name).resolve()
        if not path.is_relative_to(QUIC) or baseline.sha(path) != digest:
            raise ValueError(f"{name}: patch differs from build")

    files = {"core": args.core, "cli": args.cli, "candidate-core": args.candidate_core,
             "h3-control": args.h3_bin, "dpi0_lab.py": baseline.BASELINE / "run_lab.py",
             "dpi1_lab.py": baseline.SPIKES / "002-wss-https-edge/run_lab.py",
             "quic_paired_guest.py": HERE / "guest.py"}
    for path in sorted((PHASE1 / "guest").glob("*.py")):
        files[path.name] = path
    for name in ("interop_guest.py", "admission_guest.py"):
        files[name] = QUIC / "measure" / name
    for name in ("ndpi_guest.py", "marker-only-off.rules", "marker-only-on.rules", "classifier-lock.json"):
        files[name] = NDPI / name
    files["ndpi-provision.json"] = NDPI / "provision.json"

    for protocol in baseline.TARGETS:
        for arm in baseline.ARMS:
            name = f"{protocol}-{arm}.rules"
            source = PHASE1 / "policy" / name
            if source.read_bytes() != canonical(protocol, arm):
                raise ValueError(f"phase-1 policy bytes changed: {name}")
            files[name] = source

    hashes = {name: baseline.sha(path) for name, path in files.items()}
    image = baseline.sha(args.base)
    if (hashes["core"] != base["executables"]["easytier-core"] or
        hashes["cli"] != base["executables"]["easytier-cli"] or
        hashes["candidate-core"] != candidate["executables"]["easytier-core"] or
        hashes["core"] == hashes["candidate-core"] or hashes["h3-control"] != H3_SHA256 or
        image != provision["image_sha256"] or any(
            lock[k] != provision["guest"][k] for k in ("adapter_sha256", "lib_sha256", "policy_sha256")
        )):
        raise ValueError("unexpected binaries, historical control, image or classifier provenance")
    inputs = {"source": baseline.REVISION, "build": base, "candidate_build": candidate,
              "classifier": "ndpi", "image_sha256": image, "ndpi_provision_sha256": hashes["ndpi-provision.json"],
              "staged_sha256": hashes}
    registration = {
        "schema": 1, "image_sha256": image,
        "builds": {"v1": hashes["core"], "v2": hashes["candidate-core"]},
        "staged_sha256": hashes, "deadline_ns": 4_000_000_000,
        "size_per_direction": 262144, "seeds": SEEDS,
        "classifier_lock_sha256": hashes["classifier-lock.json"],
        "runner_sha256": baseline.sha(Path(__file__)),
        "variants": {
            "v1": {"source": base["source"], "features": base["features"], "version": "0x00000001"},
            "v2": {"source": candidate["source"], "features": candidate["features"], "version": "0x6b3343cf",
                   "patches_sha256": candidate["patches_sha256"]},
        },
        "exclusion_policy": "All registered attempts remain in the denominator. Preserve unusable input as inconclusive.",
        "slots": [row for run in RUNS for row in schedule(run)],
    }
    return registration, inputs, files


def write_json(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")


def run_guest(args, provenance, files):
    vm = baseline.load_vm()
    qemu = shutil.which("qemu-system-aarch64")
    if not qemu or not shutil.which("hdiutil"):
        raise ValueError("requires ARM64 QEMU and hdiutil")
    run = args.run
    log_dir = args.logs / run
    log_dir.mkdir(parents=True, exist_ok=False)
    serial = log_dir / "serial.log"
    registered = args.evidence / "registration.json"
    with tempfile.TemporaryDirectory(prefix="gsd-quic-0403-") as workdir:
        work = Path(workdir)
        seed = work / "seed"
        seed.mkdir()
        for name, source in files.items():
            shutil.copyfile(source, seed / name)
        write_json(seed / "inputs.json", {**provenance, "registration_sha256": baseline.sha(registered)})
        write_json(seed / "schedule.json", [row for row in read(registered)["slots"] if row["run"] == run])
        (seed / "user-data").write_text(vm.USER_DATA)
        (seed / "meta-data").write_text(f"instance-id: quic-paired-{uuid.uuid4()}\n")
        (seed / "network-config").write_text("version: 2\nethernets: {}\n")
        (seed / "emit-evidence.py").write_text(vm.EMIT_EVIDENCE)
        (seed / "runner.sh").write_text(vm.GUEST_SETUP +
            'install -m 755 /run/lab-seed/candidate-core ./candidate-core\n'
            'cp /run/lab-seed/*.rules /run/lab-seed/schedule.json /run/lab-seed/inputs.json .\n'
            'cp /run/lab-seed/{ndpi-provision,classifier-lock}.json .\n'
            'exec /usr/bin/python3 -B -u quic_paired_guest.py\n')
        iso = work / "seed.iso"
        subprocess.run(["hdiutil", "makehybrid", "-quiet", "-iso", "-joliet", "-default-volume-name", "CIDATA",
                        "-o", str(iso), str(seed)], check=True)
        code = vm.run_guest(args, work, qemu, Path(qemu).parent.parent / "share/qemu", iso, serial)
        archive = work / "evidence.tar.gz"
        try:
            codes = vm.decode_archive(serial, archive)
        except ValueError as error:
            write_json(log_dir / "exit.json", {"qemu": code, "archive_error": str(error)})
            raise
        write_json(log_dir / "exit.json", {"qemu": code, "guest_and_archive": codes})
        if code or codes != [(0, 0)]:
            shutil.copyfile(archive, log_dir / "partial-evidence.tar.gz")
            raise ValueError(f"{run}: VM exit {code}, guest/archive {codes}; see {log_dir}")
        vm.extract_evidence(archive, work)
        print(json.dumps({"run": run, **pack(work / "evidence", args.evidence / run)}, sort_keys=True), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--register", action="store_true")
    mode.add_argument("--run", choices=RUNS)
    for name in ("base", "core", "cli", "candidate-core", "h3-bin", "evidence", "logs"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--accelerator", choices=("hvf", "tcg"), default="hvf")
    parser.add_argument("--host-timeout", type=int, default=1800)
    args = parser.parse_args()
    if args.host_timeout < 1:
        parser.error("--host-timeout must be positive")
    args.base = args.base.resolve(strict=True)
    registration, provenance, files = frozen_inputs(args)
    registered = args.evidence / "registration.json"
    if args.register:
        args.evidence.mkdir(parents=True, exist_ok=True)
        write_json(registered, registration)
        print(baseline.sha(registered), flush=True)
        return
    if read(registered) != registration:
        raise ValueError("current inputs differ from preregistration")
    if args.run != "pilot":
        subprocess.run([sys.executable, "-B", str(HERE / "verify.py"), "--pilot", str(args.evidence)], check=True)
    run_guest(args, provenance, files)


if __name__ == "__main__":
    main()
