#!/usr/bin/env python3
"""Run the frozen WSS address experiment inside the project's offline ARM64 VM."""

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
SCRIPTS = {
    "run_lab.py": HERE / "run_lab.py",
    "dns_fixture.py": HERE / "dns_fixture.py",
    "dpi0_lab.py": BASELINE / "run_lab.py",
    "dpi1_lab.py": EDGE / "run_lab.py",
    "tls_capture.py": EDGE / "tls_capture.py",
    "transfer.py": SPIKES / "011-transport-cost" / "transfer.py",
}
REVISION = "33aa1cecb4b62fd90fee953bc4a23c4bc97b05f4"
spec = importlib.util.spec_from_file_location("baseline_vm", BASELINE / "run_vm.py")
vm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vm)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def check_frozen_build(role, provenance):
    if provenance["source"] != REVISION or provenance["target"] != "aarch64-unknown-linux-musl":
        raise ValueError(f"{role}: unexpected source revision or target")
    expected_patch = sha256(HERE / "candidate.patch") if role == "candidate" else None
    if provenance.get("patch_sha256") != expected_patch:
        raise ValueError(f"{role}: candidate patch does not match the pinned build")


def stage_binaries(seed, opts, check_build=check_frozen_build):
    builds = {}
    checksums = []
    for role in ("main",) if opts.main_only else ("main", "candidate"):
        directory = getattr(opts, role)
        provenance = json.loads(getattr(opts, f"{role}_provenance").read_text())
        check_build(role, provenance)
        for app in ("core", "cli"):
            filename = f"easytier-{app}"
            destination = seed / f"{role}-{app}"
            shutil.copyfile(directory / filename, destination)
            digest = sha256(destination)
            if digest != provenance["executables"][filename]:
                raise ValueError(f"{role}: SHA-256 mismatch for {filename}")
            checksums.append(f"{digest}  {destination.name}\n")
        builds[role] = provenance
    (seed / "builds.json").write_text(json.dumps(builds, indent=2, sort_keys=True) + "\n")
    (seed / "staged-binaries.sha256").write_text("".join(checksums))


def create_seed(work, opts, check_build=check_frozen_build, admission_controls=None):
    seed = work / "seed"
    seed.mkdir()
    stage_binaries(seed, opts, check_build)
    for name, source in SCRIPTS.items():
        shutil.copyfile(source, seed / name)
    (seed / "user-data").write_text(vm.USER_DATA)
    (seed / "meta-data").write_text(f"instance-id: dpi013-{uuid.uuid4()}\n")
    (seed / "network-config").write_text("version: 2\nethernets: {}\n")
    (seed / "emit-evidence.py").write_text(vm.EMIT_EVIDENCE)
    setup = """set -eu
test "$(ls /sys/class/net)" = lo
test -z "$(ip -4 route show default)"
test -z "$(ip -6 route show default)"
test -c /dev/net/tun
test "$(uname -m)" = aarch64
for binary in /run/lab-seed/{main,candidate}-{core,cli}; do
  if [ -f "$binary" ]; then
    install -m 755 "$binary" .
  fi
done
cp /run/lab-seed/{run_lab.py,dns_fixture.py,dpi0_lab.py,dpi1_lab.py,tls_capture.py,transfer.py,builds.json} .
cp /run/lab-seed/{builds.json,staged-binaries.sha256} evidence/
sha256sum --check evidence/staged-binaries.sha256
rc=0

run_series() {
  series=$1
  shift
  series_rc=0
  echo "DPI013_SERIES_BEGIN $series" > /dev/ttyAMA0
  /usr/bin/python3 -B -u run_lab.py --binaries "$PWD/builds.json" --output "$PWD/evidence/$series" \\
    "$@" || series_rc=$?
  printf '%s\\t%s\\n' "$series" "$series_rc" >> evidence/series-exit.tsv
  echo "DPI013_SERIES_END $series $series_rc" > /dev/ttyAMA0
  if [ "$series_rc" -ne 0 ]; then
    rc=1
  fi
}
"""
    settings = f"--condition {opts.condition} --payload-bytes {opts.payload_bytes} --fault {opts.fault}"
    if opts.condition == "admission":
        runs = []
    elif opts.condition == "cost":
        runs = []
        for series, seed_value, short, bulk in (("main", opts.seed, 100, 5), ("replay", opts.replay_seed, 20, 2)):
            if opts.series not in ("both", series):
                continue
            for name, size, count in (("short", 262144, short), ("bulk", 268435456, bulk)):
                runs.append(f"run_series {series}-{name} --condition clean --payload-bytes {size} "
                            f"--trials {count} --seed {seed_value}")
    elif opts.condition == "matrix":
        runs = []
        if opts.series in ("both", "main"):
            runs.append(f"run_series main {settings} --trials {opts.trials} --seed {opts.seed} "
                        f"--control-trials {opts.control_trials}")
        if opts.series in ("both", "replay"):
            runs.append(f"run_series replay {settings} --trials {opts.replay_trials} --seed {opts.replay_seed} "
                        f"--control-trials {opts.replay_control_trials}")
    else:
        runs = [f"run_series {opts.condition} {settings} --trials {opts.trials} --seed {opts.seed}"]
    if admission_controls and opts.condition in ("matrix", "admission"):
        shutil.copyfile(admission_controls, seed / "admission_controls.py")
        runs.append('cp /run/lab-seed/admission_controls.py . && /usr/bin/python3 -B admission_controls.py || rc=1')
    (seed / "runner.sh").write_text(setup + "\n".join(runs) + '\nexit "$rc"\n')
    image = work / "seed.iso"
    subprocess.run(["hdiutil", "makehybrid", "-quiet", "-iso", "-joliet", "-default-volume-name",
                    "CIDATA", "-o", str(image), str(seed)], check=True)
    return image


def main(check_build=check_frozen_build, admission_controls=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, required=True, help="Ubuntu ARM64 QCOW2 cloud image")
    parser.add_argument("--main", type=Path, required=True)
    parser.add_argument("--main-provenance", type=Path, required=True)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--candidate-provenance", type=Path)
    parser.add_argument("--main-only", action="store_true", help="run the baseline smoke without a candidate")
    parser.add_argument("--output", type=Path, required=True)
    modes = ("matrix", "cost", "clean", "drop-a-first", "drop-b-first", "all-drop")
    parser.add_argument("--condition", choices=modes + (("admission",) if admission_controls else ()), default="matrix",
                        help="cost runs the paired short and bulk clean-path workloads from GSD 011")
    parser.add_argument("--fault", choices=("drop", "reject"), default="drop")
    parser.add_argument("--payload-bytes", type=int, choices=(262144, 268435456), default=262144)
    parser.add_argument("--series", choices=("both", "main", "replay"), default="both")
    parser.add_argument("--trials", type=int, default=20)
    parser.add_argument("--control-trials", type=int, default=5)
    parser.add_argument("--replay-trials", type=int, default=10)
    parser.add_argument("--replay-control-trials", type=int, default=3)
    parser.add_argument("--seed", type=int, default=20261213)
    parser.add_argument("--replay-seed", type=int, default=20261214)
    parser.add_argument("--host-timeout", type=int, default=1800)
    parser.add_argument("--accelerator", choices=("hvf", "tcg"), default="hvf")
    opts = parser.parse_args()
    if not opts.main_only and (opts.candidate is None or opts.candidate_provenance is None):
        parser.error("--candidate and --candidate-provenance are required unless --main-only is set")
    if min(opts.trials, opts.control_trials, opts.replay_trials, opts.replay_control_trials, opts.host_timeout) < 1:
        parser.error("trial counts and timeout must be positive")
    if opts.condition == "matrix" and (opts.payload_bytes != 262144 or opts.seed == opts.replay_seed):
        parser.error("address matrix uses 256 KiB and distinct seeds")
    if opts.condition == "cost" and (opts.main_only or opts.seed == opts.replay_seed):
        parser.error("the clean cost comparison requires both builds and distinct series seeds")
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
        with tempfile.TemporaryDirectory(prefix="dpi013-vm-") as temporary:
            work = Path(temporary)
            iso = create_seed(work, opts, check_build, admission_controls)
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
