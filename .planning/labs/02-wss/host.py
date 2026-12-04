#!/usr/bin/env python3
"""Reproduce the registered native WSS ECH pilot or one comparison block."""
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
BASE = HERE.parent / "01-dpi"
sys.path.insert(0, str(BASE))
import lab as baseline

MODES = ("pilot", "block-1", "block-2")
SEEDS = {"block-1": 2026120403, "block-2": 2026120404}


def schedule(mode):
    if mode not in MODES:
        raise ValueError(f"unknown schedule {mode}")
    rows = []

    def controls(position):
        for case in ("http-match", "http-pass", *baseline.TARGETS["wss"]):
            key = f"{mode}-{position}-{case}"
            for arm in baseline.ARMS:
                rows.append(dict(id=f"{key}-{arm}", pair=key, protocol="wss", case=case, arm=arm,
                                 position=position))

    def overlay(pair, variant, arm, negative=None):
        row = dict(id=f"{pair}-{variant}-{arm}", pair=pair, protocol="wss", case="overlay", arm=arm, variant=variant)
        if negative:
            row.update(negative=negative)
        rows.append(row)

    controls("before")
    if mode == "pilot":
        for arm in baseline.ARMS:
            for variant in ("baseline", "candidate"):
                overlay("pilot-overlay", variant, arm)
        for negative in ("stale", "wrong-ca", "wrong-peer"):
            overlay("pilot-" + negative, "candidate", "off", negative)
    else:
        candidate_first = [True, False] * 5
        random.Random(SEEDS[mode]).shuffle(candidate_first)
        for index, first in enumerate(candidate_first, 1):
            pair = f"{mode}-pair-{index:02}"
            for variant in (("candidate", "baseline") if first else ("baseline", "candidate")):
                overlay(pair, variant, "on")
        controls("after")
    return rows


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def registration(create=False):
    root = HERE / "registration"
    if create:
        root.mkdir(exist_ok=True)
    for mode in MODES:
        dest = root / f"{mode}.json"
        data = encoded(schedule(mode))
        if create and not dest.exists():
            with dest.open("xb") as file:
                file.write(data)
        if dest.read_bytes() != data:
            raise ValueError(f"registration changed: {mode}")
    return root


def run(args):
    frozen = registration()
    build = json.loads(baseline.BUILD.read_text())
    candidate = json.loads(args.build_manifest.read_text())
    image = json.loads((BASE / "provision/provision.json").read_text())
    args.base = args.base.resolve(strict=True)
    if not (candidate["source"] == baseline.REVISION and candidate["target"] == build["target"] and
            candidate["profile"] == build["profile"] and candidate["patches_sha256"] and
            candidate["executables"]["easytier-cli"] == build["executables"]["easytier-cli"]):
        raise ValueError("unexpected native candidate provenance")
    for name, digest in candidate["patches_sha256"].items():
        if baseline.sha(HERE / name) != digest:
            raise ValueError(f"candidate source changed: {name}")
    sources = {"core": args.core, "cli": args.cli, "candidate-core": args.candidate_core,
               "dpi0_lab.py": baseline.BASELINE / "run_lab.py",
               "dpi1_lab.py": baseline.SPIKES / "002-wss-https-edge/run_lab.py"}
    for folder in (BASE / "guest", HERE / "guest"):
        for source in folder.glob("*.py"):
            if source.name in sources:
                raise ValueError(f"duplicate guest input {source.name}")
            sources[source.name] = source
    sources.update({p.name: p for p in (BASE / "policy").glob("*.rules")})
    hashes = {k: baseline.sha(v) for k, v in sources.items()}
    if (hashes["core"] != build["executables"]["easytier-core"] or hashes["cli"] != build["executables"]["easytier-cli"]
            or hashes["candidate-core"] != candidate["executables"]["easytier-core"] or hashes["core"] == hashes["candidate-core"]
            or baseline.sha(args.base) != image["image_sha256"]):
        raise ValueError("unexpected executable or VM image")
    inputs = dict(source=baseline.REVISION, build=build, candidate_build=candidate,
                  image_sha256=image["image_sha256"], staged_sha256=hashes)
    vm = baseline.load_vm()
    qemu = shutil.which("qemu-system-aarch64")
    if not qemu or not shutil.which("hdiutil"):
        raise ValueError("requires qemu-system-aarch64 and hdiutil")
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="gsd-wss-ech-") as workdir:
        work = Path(workdir)
        seed = work / "seed"
        seed.mkdir()
        for name, source in sources.items():
            shutil.copyfile(source, seed / name)
        (seed / "inputs.json").write_bytes(encoded(inputs))
        shutil.copyfile(frozen / f"{args.mode}.json", seed / "schedule.json")
        (seed / "user-data").write_text(vm.USER_DATA)
        (seed / "meta-data").write_text(f"instance-id: wss-ech-{uuid.uuid4()}\n")
        (seed / "network-config").write_text("version: 2\nethernets: {}\n")
        (seed / "emit-evidence.py").write_text(vm.EMIT_EVIDENCE)
        (seed / "runner.sh").write_text(vm.GUEST_SETUP +
            "install -m 755 /run/lab-seed/candidate-core ./candidate-core\n"
            "cp /run/lab-seed/*.rules /run/lab-seed/schedule.json /run/lab-seed/inputs.json .\n"
            "exec /usr/bin/python3 -B -u wss_guest.py\n")
        iso = work / "seed.iso"
        subprocess.run(["hdiutil", "makehybrid", "-quiet", "-iso", "-joliet", "-default-volume-name", "CIDATA",
                        "-o", str(iso), str(seed)], check=True)
        log = args.output / "serial.log"
        code = vm.run_guest(args, work, qemu, Path(qemu).parent.parent / "share/qemu", iso, log)
        archive = work / "evidence.tar.gz"
        codes = vm.decode_archive(log, archive)
        vm.extract_evidence(archive, work)
        for file in (work / "evidence").iterdir():
            shutil.move(str(file), str(args.output / file.name))
        if code or codes != [(0, 0)]:
            raise ValueError(f"VM exit {code}, guest/archive {codes}; inspect {args.output}")
        log.unlink()


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    group = cli.add_mutually_exclusive_group(required=True)
    group.add_argument("--register", action="store_true")
    group.add_argument("--mode", choices=MODES)
    for param in ("base", "core", "cli", "candidate-core", "output"):
        cli.add_argument("--" + param, type=Path)
    cli.add_argument("--build-manifest", type=Path, default=HERE / "build.json")
    cli.add_argument("--accelerator", choices=("hvf", "tcg"), default="hvf")
    cli.add_argument("--host-timeout", type=int, default=3600)
    opts = cli.parse_args()
    if opts.register:
        print(registration(create=True))
    elif all((opts.base, opts.core, opts.cli, opts.candidate_core, opts.output)):
        run(opts)
    else:
        cli.error("running requires --base, --core, --cli, --candidate-core and --output")
