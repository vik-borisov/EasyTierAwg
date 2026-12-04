#!/usr/bin/env python3
"""Boot the native QUIC version and peer-admission fixture on a clean, offline link."""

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
PHASE1 = HERE.parents[1] / "01-dpi"
sys.path.insert(0, str(PHASE1))
import lab

SEEDS = {"block-1": 2026120405, "block-2": 2026120406}
MODES = ("pilot", *SEEDS, "admission")


def schedule(mode):
    rows = []
    def add(pair, variant, authentication):
        rows.append({"id": f"{pair}-{variant}", "pair": pair, "case": "overlay", "protocol": "quic",
                     "variant": variant, "authentication": authentication, "condition": "clean"})
    if mode == "admission":
        for case in ("valid-pin", "wrong-pin", "matching-secret", "wrong-secret"):
            for variant in ("v1", "v2"):
                add("admission-" + case, variant, case)
    elif mode == "pilot":
        for variant in ("v1", "v2"):
            add("pilot-stock", variant, "network-secret")
        for pin in ("valid-pin", "wrong-pin"):
            add(f"pilot-{pin}", "v2", pin)
    else:
        order = ["v1", "v2"] * 5
        random.Random(SEEDS[mode]).shuffle(order)
        for num, first in enumerate(order, 1):
            pair = f"{mode}-pair-{num:02}"
            for variant in (first, "v1" if first == "v2" else "v2"):
                add(pair, variant, "network-secret")
    return rows


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def register(create=False):
    dest = HERE / "registration"
    if create:
        dest.mkdir(exist_ok=True)
    for mode in MODES:
        path, data = dest / (mode + ".json"), encoded(schedule(mode))
        if create and not path.exists():
            path.write_bytes(data)
        if path.read_bytes() != data:
            raise ValueError(f"{mode}: registration bytes differ")
    return dest


def source_files(admission=False):
    files = {"dpi0_lab.py": lab.BASELINE / "run_lab.py", "dpi1_lab.py": lab.SPIKES / "002-wss-https-edge/run_lab.py",
             "pilot_guest.py": PHASE1 / "guest/pilot_guest.py", "interop_guest.py": HERE / "interop_guest.py"}
    if admission:
        files["admission_guest.py"] = HERE / "admission_guest.py"
    return files


def check_candidate(candidate, base, source=None):
    source = (source or HERE.parent).resolve()
    canonical = json.loads((source / "native/build.json").read_text())
    if (candidate != canonical or candidate["source"] != base["source"] or candidate["target"] != base["target"] or
            "quic-v2-lab" not in candidate["features"] or candidate["profile"] != base["profile"]):
        raise ValueError("unexpected QUICv2 build provenance or missing compile-time opt-in")
    patches = candidate["patches_sha256"]
    if not {"native/easytier-v2.patch", "native/quinn-v2.patch"} <= set(patches):
        raise ValueError("missing EasyTier and Quinn patch identities")
    for name, value in patches.items():
        path = (source / name).resolve()
        if not path.is_relative_to(source) or lab.sha(path) != value:
            raise ValueError(f"{name}: patch differs from build")


def freeze(inputs, destination):
    """Keep enough immutable inputs to verify this exact trial after a later build."""
    candidate = inputs["candidate_build"]
    sources = {"native/build.json": (HERE.parent / "native/build.json", None)}
    for name, value in candidate["patches_sha256"].items():
        sources[name] = (HERE.parent / name, value)
    if "interop_sha256" in candidate:
        sources["native/interop/results.json"] = (HERE.parent / "native/interop/results.json", candidate["interop_sha256"])
    for name, path in source_files("admission_guest.py" in inputs["staged_sha256"]).items():
        sources["guest/" + name] = (path, inputs["staged_sha256"][name])
    for name, (path, expected) in sources.items():
        dest = destination / name
        if not dest.resolve().is_relative_to(destination.resolve()):
            raise ValueError(f"{name}: invalid snapshot location")
        observed = dest if dest.exists() else path
        if ((expected and lab.sha(observed) != expected) or
                (name == "native/build.json" and json.loads(observed.read_text()) != candidate)):
            raise ValueError(f"{name}: original input unavailable or changed")
        if not dest.exists():
            dest.parent.mkdir(parents=True, exist_ok=True)
            with path.open("rb") as src, dest.open("xb") as out:
                shutil.copyfileobj(src, out)
    check_candidate(candidate, inputs["build"], destination)


def run(args):
    registration = register()
    base = json.loads(lab.BUILD.read_text())
    candidate = json.loads(args.candidate_manifest.read_text())
    check_candidate(candidate, base)
    admission = args.mode == "admission"
    files = {**source_files(admission), "core": args.core, "cli": args.cli, "candidate-core": args.candidate_core}
    hashes = {name: lab.sha(path) for name, path in files.items()}
    if (hashes["core"] != base["executables"]["easytier-core"] or hashes["cli"] != base["executables"]["easytier-cli"]
            or hashes["candidate-core"] != candidate["executables"]["easytier-core"] or hashes["candidate-core"] == hashes["core"]):
        raise ValueError("unexpected core or CLI hash")
    image = lab.sha(args.base)
    provision = json.loads((PHASE1 / "provision/provision.json").read_text())
    if image != provision["image_sha256"]:
        raise ValueError("offline image differs from the verified base")
    inputs = {"build": base, "candidate_build": candidate, "image_sha256": image, "staged_sha256": hashes}
    qemu = shutil.which("qemu-system-aarch64")
    if not qemu or not shutil.which("hdiutil"):
        raise ValueError("requires ARM64 QEMU and hdiutil")
    args.base = args.base.resolve()
    args.output.mkdir(parents=True, exist_ok=False)
    vm = lab.load_vm()
    with tempfile.TemporaryDirectory(prefix="native-quic-") as workdir:
        work = Path(workdir)
        seed = work / "seed"
        seed.mkdir()
        for name, path in files.items():
            shutil.copyfile(path, seed / name)
        shutil.copyfile(registration / (args.mode + ".json"), seed / "schedule.json")
        (seed / "inputs.json").write_bytes(encoded(inputs))
        (seed / "user-data").write_text(vm.USER_DATA)
        (seed / "meta-data").write_text(f"instance-id: native-quic-{uuid.uuid4()}\n")
        (seed / "network-config").write_text("version: 2\nethernets: {}\n")
        (seed / "emit-evidence.py").write_text(vm.EMIT_EVIDENCE)
        (seed / "runner.sh").write_text(vm.GUEST_SETUP +
            "install -m 755 /run/lab-seed/candidate-core ./candidate-core\n"
            "cp /run/lab-seed/{schedule,inputs}.json .\nexec /usr/bin/python3 -B -u " +
            ("admission_guest.py" if admission else "interop_guest.py") + "\n")
        iso = work / "seed.iso"
        subprocess.run(["hdiutil", "makehybrid", "-quiet", "-iso", "-joliet", "-default-volume-name", "CIDATA",
                        "-o", str(iso), str(seed)], check=True)
        serial = args.output / "serial.log"
        code = vm.run_guest(args, work, qemu, Path(qemu).parent.parent / "share/qemu", iso, serial)
        archive = work / "evidence.tar.gz"
        status = vm.decode_archive(serial, archive)
        vm.extract_evidence(archive, args.output)
        if status != [(0, 0)] or code:
            raise ValueError(f"guest/archive status {status}, QEMU {code}; observations retained")
        serial.unlink()


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument("--register", action="store_true")
    mode.add_argument("--mode", choices=MODES)
    for key in ("base", "core", "cli", "candidate-core", "candidate-manifest", "output"):
        cli.add_argument("--" + key, type=Path)
    cli.add_argument("--accelerator", choices=("hvf", "tcg"), default="hvf")
    cli.add_argument("--host-timeout", type=int, default=3600)
    options = cli.parse_args()
    if options.register:
        print(register(True))
    elif all((options.base, options.core, options.cli, options.candidate_core, options.candidate_manifest, options.output)):
        run(options)
    else:
        cli.error("--mode requires the guest image, both cores, CLI, candidate manifest and a fresh output directory")
