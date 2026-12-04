#!/usr/bin/env python3
"""Stage and run a fresh offline DPI pilot or a registered block of trials."""

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import uuid

HERE = Path(__file__).resolve().parent
SPIKES = HERE.parents[1] / "spikes"
BASELINE = SPIKES / "001-dpi-baseline"
BUILD = SPIKES / "014-merged-wss/evidence/merged-build.json"
REVISION = "f3aae41ab55964847e90047597aa58452755aed6"
TARGETS = {"wss": ("tls-match", "tls-pass", "tls-near"),
           "quic": ("quic-match", "udp-pass"), "awg": ("wg-match", "udp-pass")}
ARMS = ("off", "on")


def sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def pilot():
    return [{"id": f"pilot-{proto}-{arm}-{case}", "protocol": proto, "arm": arm, "case": case,
             "pair": f"pilot-{proto}-{case}"}
            for proto, controls in TARGETS.items()
            for arm in ARMS
            for case in ("http-match", "http-pass", *controls, *(("overlay",) if proto == "wss" else ()))]


def validate_schedule(rows):
    if not isinstance(rows, list) or not rows:
        raise ValueError("empty schedule")
    ids = set()
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("schedule row is not an object")
        proto = row["protocol"]
        if (proto not in TARGETS or row["arm"] not in ARMS or
                row["case"] not in ("overlay", "http-match", "http-pass", *TARGETS[proto]) or
                not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", row["id"]) or row["id"] in ids or
                not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", row["pair"])):
            raise ValueError(f"invalid or duplicate trial: {row}")
        ids.add(row["id"])


def load_vm():
    spec = importlib.util.spec_from_file_location("dpi0_vm", BASELINE / "run_vm.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def stage(args, vm, work, rows):
    seed = work / "seed"
    seed.mkdir()
    build = json.loads(args.build_manifest.read_text())
    reference = json.loads(BUILD.read_text())
    for key in ("source", "git_tree", "cargo_lock_sha256", "target", "features", "profile", "locked"):
        if build.get(key) != reference[key]:
            raise ValueError(f"unexpected EasyTier provenance: {key}")
    files = {"core": args.core, "cli": args.cli, "h3-control": args.h3_bin,
             "dpi0_lab.py": BASELINE / "run_lab.py",
             "dpi1_lab.py": SPIKES / "002-wss-https-edge/run_lab.py"}
    for path in (HERE / "guest").glob("*.py"):
        files[path.name] = path
    for proto in TARGETS:
        for arm in ARMS:
            name = f"{proto}-{arm}.rules"
            files[name] = HERE / "policy" / name
    for name in ("core", "cli"):
        if sha(files[name]) != build["executables"]["easytier-" + name]:
            raise ValueError(f"SHA-256 mismatch: {name}")
    inputs = {"source": REVISION, "build": build, "image_sha256": sha(args.base),
              "staged_sha256": {name: sha(path) for name, path in files.items()}}
    for name, path in files.items():
        shutil.copyfile(path, seed / name)
    for name, doc in (("schedule.json", rows), ("inputs.json", inputs)):
        (seed / name).write_text(json.dumps(doc, indent=2) + "\n")
    (seed / "user-data").write_text(vm.USER_DATA)
    (seed / "meta-data").write_text(f"instance-id: dpi-phase1-{uuid.uuid4()}\n")
    (seed / "network-config").write_text("version: 2\nethernets: {}\n")
    (seed / "emit-evidence.py").write_text(vm.EMIT_EVIDENCE)
    (seed / "runner.sh").write_text(vm.GUEST_SETUP + """test "$(uname -m)" = aarch64
cp /run/lab-seed/*.rules /run/lab-seed/schedule.json /run/lab-seed/inputs.json .
exec /usr/bin/python3 -B -u pilot_guest.py
""")
    iso = work / "seed.iso"
    subprocess.run(["hdiutil", "makehybrid", "-quiet", "-iso", "-joliet", "-default-volume-name",
                    "CIDATA", "-o", str(iso), str(seed)], check=True)
    return iso


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("base", "core", "cli", "h3-bin", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--schedule", type=Path, help="frozen JSON list of id, pair, protocol, arm and case")
    parser.add_argument("--build-manifest", type=Path, default=BUILD)
    parser.add_argument("--accelerator", choices=("hvf", "tcg"), default="hvf")
    parser.add_argument("--host-timeout", type=int, default=5400)
    args = parser.parse_args()
    rows = json.loads(args.schedule.read_text()) if args.schedule else pilot()
    validate_schedule(rows)
    with args.base.open("rb") as stream:
        if stream.read(4) != b"QFI\xfb":
            parser.error("--base requires an existing QCOW2 image")
    args.base = args.base.resolve(strict=True)
    qemu = shutil.which("qemu-system-aarch64")
    if not qemu or not shutil.which("hdiutil"):
        parser.error("requires qemu-system-aarch64 and hdiutil")
    args.output = args.output.resolve()
    vm = load_vm()
    with tempfile.TemporaryDirectory(prefix="dpi-phase1-") as temp:
        work = Path(temp)
        iso = stage(args, vm, work, rows)
        args.output.mkdir(parents=True, exist_ok=False)
        # Keep serial separate: it also contains a base64 copy of the binary evidence.
        log = args.output / "serial.log"
        code = vm.run_guest(args, work, qemu, Path(qemu).parent.parent / "share/qemu", iso, log)
        archive = work / "evidence.tar.gz"
        codes = vm.decode_archive(log, archive)
        vm.extract_evidence(archive, work)
        for path in (work / "evidence").iterdir():
            shutil.move(str(path), str(args.output / path.name))
        if code or codes != [(0, 0)]:
            raise SystemExit(f"VM exit {code}, guest/archive {codes}, diagnostics {args.output}")
        # Keep diagnostics outside the manifest; archive data are already checked at extraction.
        log.unlink()


if __name__ == "__main__":
    main()
