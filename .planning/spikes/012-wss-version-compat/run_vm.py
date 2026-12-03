#!/usr/bin/env python3
"""Run pinned EasyTier WSS compatibility trials in a disposable offline Ubuntu VM."""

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
SPIKES = HERE.parent
BASELINE = SPIKES / "001-dpi-baseline"
EDGE = SPIKES / "002-wss-https-edge"
ROLES = {
    "main": ("33aa1cecb4b62fd90fee953bc4a23c4bc97b05f4", "old"),
    "privacy": ("97754601fd4dab63c8f1d338a7a116cbcc266c12", "new"),
}
SCRIPTS = {
    "run_lab.py": HERE / "run_lab.py",
    "dpi0_lab.py": BASELINE / "run_lab.py",
    "dpi1_lab.py": EDGE / "run_lab.py",
    "tls_capture.py": EDGE / "tls_capture.py",
    "edge.py": SPIKES / "009-browser-wss" / "edge.py",
}
spec = importlib.util.spec_from_file_location("baseline_vm", BASELINE / "run_vm.py")
vm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vm)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def stage_binaries(seed, opts):
    builds = {}
    checksums = []
    for role, (revision, guest_role) in ROLES.items():
        directory = getattr(opts, role)
        provenance = json.loads(getattr(opts, f"{role}_provenance").read_text())
        if provenance["source"] != revision or provenance["target"] != "aarch64-unknown-linux-musl":
            raise ValueError(f"{role}: unexpected source revision or target")
        for app in ("core", "cli"):
            filename = f"easytier-{app}"
            destination = seed / f"{guest_role}-{app}"
            shutil.copyfile(directory / filename, destination)
            digest = sha256(destination)
            if digest != provenance["executables"][filename]:
                raise ValueError(f"{role}: SHA-256 mismatch for {filename}")
            checksums.append(f"{digest}  {destination.name}\n")
        builds[role] = provenance
    (seed / "builds.json").write_text(json.dumps(builds, indent=2, sort_keys=True) + "\n")
    (seed / "staged-binaries.sha256").write_text("".join(checksums))


def create_seed(work, opts):
    seed = work / "seed"
    seed.mkdir()
    stage_binaries(seed, opts)
    for name, source in SCRIPTS.items():
        shutil.copyfile(source, seed / name)
    (seed / "user-data").write_text(vm.USER_DATA)
    (seed / "meta-data").write_text(f"instance-id: dpi012-{uuid.uuid4()}\n")
    (seed / "network-config").write_text("version: 2\nethernets: {}\n")
    (seed / "emit-evidence.py").write_text(vm.EMIT_EVIDENCE)
    setup = """set -eu
test "$(ls /sys/class/net)" = lo
test -z "$(ip -4 route show default)"
test -z "$(ip -6 route show default)"
test -c /dev/net/tun
test "$(uname -m)" = aarch64
for role in old new; do
  for app in core cli; do
    install -m 755 "/run/lab-seed/$role-$app" "./$role-$app"
  done
done
cp /run/lab-seed/{run_lab.py,dpi0_lab.py,dpi1_lab.py,tls_capture.py,edge.py} .
cp /run/lab-seed/{builds.json,staged-binaries.sha256} evidence/
sha256sum --check evidence/staged-binaries.sha256
rc=0

run_series() {
  series=$1
  shift
  series_rc=0
  /usr/bin/python3 -B -u run_lab.py --old-core "$PWD/old-core" --old-cli "$PWD/old-cli" \\
    --new-core "$PWD/new-core" --new-cli "$PWD/new-cli" --series "$series" --output "$PWD/evidence/$series" \\
    "$@" || series_rc=$?
  printf '%s\\t%s\\n' "$series" "$series_rc" >> evidence/series-exit.tsv
  if [ "$series_rc" -ne 0 ]; then
    rc=1
  fi
}
"""
    runs = []
    if opts.series in ("both", "main"):
        runs.append(f"run_series main --trials {opts.trials} --seed {opts.seed}")
    if opts.series in ("both", "replay"):
        runs.append(f"run_series replay --trials {opts.replay_trials} --seed {opts.replay_seed}")
    (seed / "runner.sh").write_text(setup + "\n".join(runs) + '\nexit "$rc"\n')
    image = work / "seed.iso"
    subprocess.run(["hdiutil", "makehybrid", "-quiet", "-iso", "-joliet", "-default-volume-name",
                    "CIDATA", "-o", str(image), str(seed)], check=True)
    return image


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, required=True, help="Ubuntu ARM64 cloud image in QCOW2 format")
    for role in ROLES:
        parser.add_argument(f"--{role}", type=Path, required=True, help=f"directory of the {role} core and CLI")
        parser.add_argument(f"--{role}-provenance", type=Path, required=True, help=f"build provenance JSON for {role}")
    parser.add_argument("--output", type=Path, required=True, help="new directory for evidence and raw serial log")
    parser.add_argument("--series", choices=("both", "main", "replay"), default="both")
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--replay-trials", type=int, default=2)
    parser.add_argument("--seed", type=int, default=20261203)
    parser.add_argument("--replay-seed", type=int, default=20261204)
    parser.add_argument("--host-timeout", type=int, default=1200)
    parser.add_argument("--accelerator", choices=("hvf", "tcg"), default="hvf")
    opts = parser.parse_args()
    if min(opts.trials, opts.replay_trials, opts.host_timeout) < 1:
        parser.error("trial counts and timeout must be positive")
    if opts.series == "both" and opts.seed == opts.replay_seed:
        parser.error("main and replay seeds must be distinct")
    qemu = shutil.which("qemu-system-aarch64")
    if not qemu or not shutil.which("hdiutil"):
        parser.error("QEMU and hdiutil are required")
    try:
        opts.base = opts.base.resolve(strict=True)
        with opts.base.open("rb") as source:
            if source.read(4) != b"QFI\xfb":
                raise ValueError("the Ubuntu base must be a QCOW2 image")
        opts.output.mkdir(parents=True)
        serial = opts.output / "serial.log"
        with tempfile.TemporaryDirectory(prefix="dpi012-vm-") as temporary:
            work = Path(temporary)
            iso = create_seed(work, opts)
            qemu_code = vm.run_guest(opts, work, qemu, Path(qemu).parent.parent / "share/qemu", iso, serial)
            archive = work / "evidence.tar.gz"
            statuses = vm.decode_archive(serial, archive)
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
