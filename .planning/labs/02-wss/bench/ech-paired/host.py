#!/usr/bin/env python3
"""Register and run the paired native WSS comparison in fresh offline guests."""

import argparse
from itertools import permutations
import json
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
import uuid


HERE = Path(__file__).resolve().parent
WSS = HERE.parents[1]
PHASE1 = WSS.parent / "01-dpi"
sys.path.insert(0, str(PHASE1))
import lab as baseline
from check import canonical, pack, read

RUNS = ("pilot", "block-1", "block-2")
SEEDS = {"pilot": 2026120513, "block-1": 20261205131, "block-2": 20261205132}
CORE_MANIFEST = WSS / "bench/socket-profile/control/build.json"
POLICY_LOCK = PHASE1 / "evidence/matrix/registration-wss-awg/classifier-lock.json"


def schedule(run):
    rows = []
    rng = random.Random(SEEDS[run])

    def add(arm, pair, case, position, variant_id=None, negative=None):
        trial_id = f"{pair}-{variant_id or case}"
        row = dict(id=trial_id, pair=pair, protocol="wss", case=case, arm=arm, run=run, position=position)
        if variant_id:
            row.update(variant_id=variant_id, variant="candidate" if variant_id == "E" else "baseline")
        if negative:
            row["negative"] = negative
        rows.append(row)

    def controls(arm, position):
        for case in ("http-match", "http-pass", *baseline.TARGETS["wss"]):
            add(arm, f"{run}-{arm}-{position}-{case}", case, position)

    for arm in (("on", "off") if run == "block-2" else ("off", "on")):
        controls(arm, "before")
        orders = list(permutations(("R", "N", "E"))) + [
            ("R", "N", "E"), ("N", "E", "R"), ("E", "R", "N"), ("E", "N", "R"),
        ]
        rng.shuffle(orders)
        for index, order in enumerate(orders[:1] if run == "pilot" else orders, 1):
            for variant_id in order:
                add(arm, f"{run}-{arm}-{index:02}", "overlay", "measurement", variant_id)
        if run == "pilot" and arm == "off":
            for negative in ("stale", "wrong-ca", "wrong-peer"):
                add(arm, f"{run}-{arm}-{negative}", "overlay", "negative", "E", negative)
        controls(arm, "after")
    baseline.validate_schedule(rows)
    return rows


def record_inputs(args):
    build = read(baseline.BUILD)
    candidate = read(CORE_MANIFEST)
    provision = read(PHASE1 / "provision/provision.json")
    lock = read(POLICY_LOCK)
    if not (candidate["source"] == baseline.REVISION and
            candidate["target"] == build["target"] and candidate["profile"] == build["profile"] and
            candidate["executables"]["easytier-cli"] == build["executables"]["easytier-cli"]):
        raise ValueError("unexpected historical build provenance")
    for name, digest in candidate["patches_sha256"].items():
        if baseline.sha(WSS / name) != digest:
            raise ValueError(f"registered candidate source changed: {name}")
    files = {"core": args.core, "cli": args.cli, "candidate-core": args.candidate_core,
             "dpi0_lab.py": baseline.BASELINE / "run_lab.py",
             "dpi1_lab.py": baseline.SPIKES / "002-wss-https-edge/run_lab.py",
             "paired_guest.py": HERE / "guest.py"}
    for folder in (PHASE1 / "guest", WSS / "guest"):
        for source in sorted(folder.glob("*.py")):
            if source.name in files:
                raise ValueError(f"duplicate guest input {source.name}")
            files[source.name] = source
    for protocol in baseline.TARGETS:
        for mode in baseline.ARMS:
            name = f"{protocol}-{mode}.rules"
            source = PHASE1 / "policy" / name
            if source.read_bytes() != canonical(protocol, mode):
                raise ValueError(f"phase-1 policy bytes changed: {name}")
            files[name] = source
    hashes = {name: baseline.sha(path) for name, path in files.items()}
    if (hashes["core"] != build["executables"]["easytier-core"] or
        hashes["cli"] != build["executables"]["easytier-cli"] or
        hashes["candidate-core"] != candidate["executables"]["easytier-core"] or
        hashes["core"] == hashes["candidate-core"] or
        baseline.sha(args.base) != provision["image_sha256"] or any(
            hashes[name] != lock["rule_files"][name] for name in lock["rule_files"]
        )):
        raise ValueError("unexpected executable, VM image, or existing lab rule identity")
    registration = {
        "schema": 1, "image_sha256": provision["image_sha256"],
        "builds": {"R": hashes["core"], "N": hashes["candidate-core"], "E": hashes["candidate-core"]},
        "staged_sha256": hashes, "deadline_ns": 4_000_000_000,
        "size_per_direction": 262144, "seeds": SEEDS,
        "classifier_lock_sha256": baseline.sha(POLICY_LOCK),
        "runner_sha256": baseline.sha(Path(__file__)),
        "variants": {
            "R": {"source": build["source"], "server_tls": "rustls", "ech": False, "lab_write_buffer": None},
            "N": {"source": candidate["source"], "server_tls": "rustls", "ech": False, "lab_write_buffer": None},
            "E": {"source": candidate["source"], "server_tls": "boringssl", "ech": True, "lab_write_buffer": 16384},
        },
        "exclusion_policy": "Maintain all registered denominators. Missing or unusable evidence makes the affected block inconclusive. Retry after a failed pilot only in a separately registered run.",
        "slots": [row for run in RUNS for row in schedule(run)],
    }
    inputs = {"source": baseline.REVISION, "build": build, "candidate_build": candidate,
              "image_sha256": provision["image_sha256"], "staged_sha256": hashes}
    return registration, inputs, files


def write_json(path, value):
    data = json.dumps(value, sort_keys=True, indent=2) + "\n"
    with path.open("x") as stream:
        stream.write(data)


def run_guest(args, provenance, files):
    mode = args.run
    registered = args.evidence / "registration.json"
    vm = baseline.load_vm()
    qemu = shutil.which("qemu-system-aarch64")
    if not qemu or not shutil.which("hdiutil"):
        raise ValueError("requires qemu-system-aarch64 and hdiutil")
    log_dir = args.logs / mode
    log_dir.mkdir(parents=True, exist_ok=False)
    serial = log_dir / "serial.log"
    with tempfile.TemporaryDirectory(prefix="gsd-wss-0213-") as workdir:
        work = Path(workdir)
        seed = work / "seed"
        seed.mkdir()
        for name, source in files.items():
            shutil.copyfile(source, seed / name)
        write_json(seed / "inputs.json", provenance)
        write_json(seed / "schedule.json", [row for row in read(registered)["slots"] if row["run"] == mode])
        (seed / "user-data").write_text(vm.USER_DATA)
        (seed / "meta-data").write_text(f"instance-id: wss-paired-{uuid.uuid4()}\n")
        (seed / "network-config").write_text("version: 2\nethernets: {}\n")
        (seed / "emit-evidence.py").write_text(vm.EMIT_EVIDENCE)
        (seed / "runner.sh").write_text(vm.GUEST_SETUP +
            'install -m 755 /run/lab-seed/candidate-core ./candidate-core\n'
            'mkdir N\n'
            'ln ./candidate-core ./N/core\n'
            'cp /run/lab-seed/*.rules /run/lab-seed/schedule.json /run/lab-seed/inputs.json .\n'
            'exec /usr/bin/python3 -B -u paired_guest.py\n')
        iso = work / "seed.iso"
        subprocess.run(["hdiutil", "makehybrid", "-quiet", "-iso", "-joliet", "-default-volume-name", "CIDATA",
                        "-o", str(iso), str(seed)], check=True)
        code = vm.run_guest(args, work, qemu, Path(qemu).parent.parent / "share/qemu", iso, serial)
        archive = work / "evidence.tar.gz"
        codes = vm.decode_archive(serial, archive)
        write_json(log_dir / "exit.json", {"qemu": code, "guest_and_archive": codes})
        if code or codes != [(0, 0)]:
            shutil.copyfile(archive, log_dir / "partial-evidence.tar.gz")
            raise ValueError(f"{mode}: VM exit {code}, guest/archive {codes}; see {log_dir}")
        vm.extract_evidence(archive, work)
        receipt = pack(work / "evidence", args.evidence / mode)
        print(json.dumps({"run": mode, **receipt}, sort_keys=True), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--register", action="store_true")
    mode.add_argument("--run", choices=RUNS)
    for name in ("base", "core", "cli", "candidate-core", "evidence", "logs"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--accelerator", choices=("hvf", "tcg"), default="hvf")
    parser.add_argument("--host-timeout", type=int, default=1800)
    args = parser.parse_args()
    if args.host_timeout < 1:
        parser.error("--host-timeout must be positive")
    args.base = args.base.resolve(strict=True)
    registration, provenance, files = record_inputs(args)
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
