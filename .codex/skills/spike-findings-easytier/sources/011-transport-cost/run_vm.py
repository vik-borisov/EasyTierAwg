#!/usr/bin/env python3
"""Stage two pinned Linux ARM64 builds into the shared offline benchmark VM."""

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import uuid


HERE = Path(__file__).resolve().parent
BASELINE = HERE.parent / "001-dpi-baseline"
spec = importlib.util.spec_from_file_location("baseline_vm", BASELINE / "run_vm.py")
vm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vm)
REVISIONS = {"main": "dd29164cd92f31c0fdf62c3040a2c27459397327",
             "privacy": "97754601fd4dab63c8f1d338a7a116cbcc266c12"}


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def stage_build(seed, directory, source, role):
    provenance = json.loads(source.read_text())
    if provenance["source"] != REVISIONS[role] or provenance["target"] != "aarch64-unknown-linux-musl":
        raise ValueError(f"{role}: unexpected source revision or target")
    result = {field: value for field, value in provenance.items() if field != "executables"}
    for binary in ("core", "cli"):
        filename = f"easytier-{binary}"
        path = directory / filename
        if sha256(path) != provenance["executables"][filename]:
            raise ValueError(f"{role}: SHA-256 mismatch for {filename}")
        shutil.copyfile(path, seed / f"{role}-{binary}")
        result[binary] = f"./{role}-{binary}"
    return result


def seed_image(directory, opts):
    seed = directory / "seed"
    seed.mkdir()
    binaries = {role: stage_build(seed, getattr(opts, role), getattr(opts, role + "_provenance"), role)
                for role in REVISIONS}
    (seed / "binaries.json").write_text(json.dumps(binaries, sort_keys=True) + "\n")
    (seed / "user-data").write_text(vm.USER_DATA)
    (seed / "meta-data").write_text(f"instance-id: dpi011-{uuid.uuid4()}\n")
    (seed / "network-config").write_text("version: 2\nethernets: {}\n")
    (seed / "emit-evidence.py").write_text(vm.EMIT_EVIDENCE)
    shutil.copyfile(BASELINE / "run_lab.py", seed / "dpi0_lab.py")
    for filename in ("run_lab.py", "transfer.py"):
        shutil.copyfile(HERE / filename, seed / filename)
    runs = []
    if opts.series in ("both", "main"):
        runs.append(("main", opts.trials, opts.bulk_trials, 20261203))
    if opts.series in ("both", "replay"):
        runs.append(("replay", opts.replay_trials, opts.replay_bulk_trials, 20261204))
    if opts.series == "sustained":
        runs.append(("sustained", 1, 1, 20261205))
    setup = """set -eu
test "$(ls /sys/class/net)" = lo
test -z "$(ip -4 route show default)"
test -z "$(ip -6 route show default)"
test -c /dev/net/tun
test "$(uname -m)" = aarch64
for role in main privacy; do
  for app in core cli; do
    install -m 755 "/run/lab-seed/$role-$app" "./$role-$app"
  done
done
cp /run/lab-seed/{run_lab.py,dpi0_lab.py,transfer.py,binaries.json} .
"""
    commands = [
        f"python3 -B -u run_lab.py --binaries binaries.json --output evidence/{name} "
        f"--trials {trials} --bulk-trials {bulk} --seed {seed_value}"
        + (" --sustained" if name == "sustained" else "")
        for name, trials, bulk, seed_value in runs
    ]
    (seed / "runner.sh").write_text(setup + "\n".join(commands) + "\n")
    image = directory / "seed.iso"
    subprocess.run(["hdiutil", "makehybrid", "-quiet", "-iso", "-joliet", "-default-volume-name",
                    "CIDATA", "-o", str(image), str(seed)], check=True)
    return image


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, required=True, help="Ubuntu ARM64 cloud image in QCOW2 format")
    for role in REVISIONS:
        parser.add_argument(f"--{role}", type=Path, required=True, help=f"directory of the {role} core and CLI")
        parser.add_argument(f"--{role}-provenance", type=Path, required=True, help=f"build provenance JSON for {role}")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--series", choices=("both", "main", "replay", "sustained"), default="both")
    parser.add_argument("--trials", type=int, default=100)
    parser.add_argument("--bulk-trials", type=int, default=5)
    parser.add_argument("--replay-trials", type=int, default=20)
    parser.add_argument("--replay-bulk-trials", type=int, default=2)
    parser.add_argument("--host-timeout", type=int, default=1800)
    parser.add_argument("--accelerator", choices=("hvf", "tcg"), default="hvf")
    opts = parser.parse_args()
    if min(opts.trials, opts.bulk_trials, opts.replay_trials, opts.replay_bulk_trials, opts.host_timeout) < 1:
        parser.error("trial counts and timeout must be positive")
    qemu = shutil.which("qemu-system-aarch64")
    if not qemu or not shutil.which("hdiutil"):
        parser.error("QEMU and hdiutil are required")
    try:
        opts.base = opts.base.resolve(strict=True)
        with opts.base.open("rb") as source:
            if source.read(4) != b"QFI\xfb":
                raise ValueError("the Ubuntu base must be a QCOW2 image")
        opts.output.mkdir(parents=True)
        log = opts.output / "serial.log"
        with tempfile.TemporaryDirectory(prefix="dpi011-vm-") as work:
            work = Path(work)
            image = seed_image(work, opts)
            qemu_code = vm.run_guest(opts, work, qemu, Path(qemu).parent.parent / "share/qemu", image, log)
            archive = work / "evidence.tar.gz"
            statuses = vm.decode_archive(log, archive)
            vm.extract_evidence(archive, opts.output)
        if qemu_code or statuses != [(0, 0)]:
            raise ValueError(f"QEMU exit {qemu_code}, guest run and archive results {statuses}")
    except (OSError, ValueError, KeyError, tarfile.TarError, subprocess.SubprocessError) as error:
        print(f"VM experiment failed: {error}", file=sys.stderr)
        return 1
    print(f"Guest evidence: {opts.output / 'evidence'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
