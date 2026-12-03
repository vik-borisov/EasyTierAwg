#!/usr/bin/env python3
"""Run a DPI Linux lab in a disposable, offline ARM64 VM on macOS."""

import argparse
import base64
import hashlib
import math
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
import tarfile
import tempfile
import uuid


USER_DATA = """#cloud-config
hostname: dpi-lab
manage_etc_hosts: false
ssh_genkeytypes: []
package_update: false
package_upgrade: false
bootcmd:
  - [systemctl, stop, systemd-networkd-wait-online.service]
runcmd:
  - |
    mkdir -p /run/lab-seed
    lab_rc=95
    archive_rc=95
    if mount -o ro /dev/disk/by-label/CIDATA /run/lab-seed; then
      mkdir -p /tmp/dpi-lab/evidence
      cd /tmp/dpi-lab
      systemctl stop serial-getty@ttyAMA0.service || true
      /bin/bash /run/lab-seed/runner.sh >evidence/lab.log 2>&1
      lab_rc=$?
      cat evidence/lab.log >/dev/ttyAMA0 || true
      tar -czf evidence.tar.gz evidence &&
        python3 -u /run/lab-seed/emit-evidence.py evidence.tar.gz >/dev/ttyAMA0 2>&1
      archive_rc=$?
    fi
    echo "DPI0_VM_EXIT $lab_rc $archive_rc" >/dev/ttyAMA0
    sync
    systemctl --no-block poweroff
"""

EMIT_EVIDENCE = """import base64
import hashlib
from pathlib import Path
import sys

archive = Path(sys.argv[1])
with archive.open('rb') as stream:
    digest = hashlib.file_digest(stream, 'sha256').hexdigest()
print('DPI0_ARCHIVE_BEGIN', archive.stat().st_size, digest)
count = 0
with archive.open('rb') as stream:
    for chunk in iter(lambda: stream.read(1536), b''):
        print('DPI0_ARCHIVE_CHUNK', count, base64.b64encode(chunk).decode('ascii'))
        count += 1
print('DPI0_ARCHIVE_END', count)
"""

GUEST_SETUP = """set -eu
test "$(ls /sys/class/net)" = lo
test -z "$(ip -4 route show default)"
test -z "$(ip -6 route show default)"
test -c /dev/net/tun
install -m 755 /run/lab-seed/core ./core
install -m 755 /run/lab-seed/cli ./cli
cp /run/lab-seed/*.py .
for helper in h3-control https-edge endpoint-ech; do
  if [ -f "/run/lab-seed/$helper" ]; then
    install -m 755 "/run/lab-seed/$helper" "./$helper"
  fi
done
"""


def build_seed(work, args):
    seed = work / "seed"
    seed.mkdir()
    (seed / "user-data").write_text(USER_DATA)
    (seed / "meta-data").write_text(f"instance-id: dpi-{uuid.uuid4()}\n")
    (seed / "network-config").write_text("version: 2\nethernets: {}\n")
    (seed / "emit-evidence.py").write_text(EMIT_EVIDENCE)
    for script in args.lab_dir.glob("*.py"):
        if script.name != Path(__file__).name:
            shutil.copyfile(script, seed / script.name)
    for source, name in (
        (args.core, "core"), (args.cli, "cli"), (args.base_lab, "dpi0_lab.py"),
        (args.h3_bin, "h3-control"), (args.edge_bin, "https-edge"), (args.ech_bin, "endpoint-ech"),
    ):
        if source is not None:
            shutil.copyfile(source, seed / name)

    lab = ('python3 -u ./run_lab.py --core "$PWD/core" --cli "$PWD/cli" --output "$PWD/evidence"'
           f" --trials {args.trials} --seed {args.seed} --workers {args.workers}"
           f" --blocked-seconds {args.blocked_seconds}")
    (seed / "runner.sh").write_text(GUEST_SETUP + f"exec timeout -k 15 {args.guest_timeout} {lab}\n")
    image = work / "seed.iso"
    subprocess.run(["hdiutil", "makehybrid", "-quiet", "-iso", "-joliet", "-default-volume-name",
                    "CIDATA", "-o", str(image), str(seed)], check=True)
    return image


def decode_archive(serial_log, archive_path):
    expected_size = expected_digest = None
    digest = hashlib.sha256()
    written = chunk_count = 0
    finished = False
    statuses = []
    with serial_log.open("rb") as serial, archive_path.open("xb") as archive:
        for raw in serial:
            line = raw.strip()
            # getty writes the login prompt without a trailing newline.
            line = line.removeprefix(b"dpi-lab login: ")
            fields = line.split(maxsplit=2)
            if not fields:
                continue
            marker = fields[0]
            if marker == b"DPI0_ARCHIVE_BEGIN":
                if len(fields) != 3 or expected_size is not None:
                    raise ValueError("unexpected evidence archive header")
                expected_size = int(fields[1])
                expected_digest = fields[2].decode("ascii")
            elif marker == b"DPI0_ARCHIVE_CHUNK":
                if (len(fields) != 3 or expected_size is None or finished
                        or int(fields[1]) != chunk_count):
                    raise ValueError("unexpected evidence archive chunk")
                chunk = base64.b64decode(fields[2], validate=True)
                digest.update(chunk)
                archive.write(chunk)
                written += len(chunk)
                chunk_count += 1
            elif marker == b"DPI0_ARCHIVE_END":
                if (len(fields) != 2 or finished or int(fields[1]) != chunk_count
                        or written != expected_size or digest.hexdigest() != expected_digest):
                    raise ValueError("incomplete evidence archive or SHA-256 mismatch")
                finished = True
            elif marker == b"DPI0_VM_EXIT" and len(fields) == 3:
                statuses.append((int(fields[1]), int(fields[2])))
            elif marker == b"DPI0":
                print(raw.decode(errors="replace").rstrip(), flush=True)
    if not finished:
        raise ValueError("guest did not send a complete evidence archive")
    return statuses


def extract_evidence(archive_path, destination):
    with tempfile.TemporaryDirectory(prefix="extract-", dir=destination) as source:
        staging = Path(source)
        with tarfile.open(archive_path, "r:gz") as archive:
            for entry in archive:
                relative = PurePosixPath(entry.name)
                if not relative.parts or relative.parts[0] != "evidence" or ".." in relative.parts:
                    raise ValueError(f"unexpected evidence path {entry.name!r}")
                target = staging.joinpath(*relative.parts)
                if entry.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                elif entry.isfile() and len(relative.parts) > 1:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with archive.extractfile(entry) as incoming, target.open("xb") as outgoing:
                        shutil.copyfileobj(incoming, outgoing)
                else:
                    raise ValueError(f"unexpected evidence member {entry.name!r}")
        (staging / "evidence").rename(destination / "evidence")


def run_guest(args, work, qemu, firmware, iso, serial_log):
    nvram = work / "vars.fd"
    shutil.copyfile(firmware / "edk2-arm-vars.fd", nvram)
    base = str(args.base).replace(",", ",,")
    cpu = "host" if args.accelerator == "hvf" else "max"
    command = [
        qemu, "-machine", f"virt,accel={args.accelerator}", "-cpu", cpu, "-smp", "4", "-m", "4096",
        "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={firmware / 'edk2-aarch64-code.fd'}",
        "-drive", f"if=pflash,unit=1,format=raw,file={nvram}",
        "-drive", f"if=virtio,format=qcow2,snapshot=on,file={base}",
        "-drive", f"if=virtio,format=raw,readonly=on,file={iso}",
        "-nic", "none", "-display", "none", "-monitor", "none", "-serial", "stdio", "-no-reboot",
    ]
    print(f"Booting the offline guest. Serial log: {serial_log}", file=sys.stderr, flush=True)
    with serial_log.open("xb") as log:
        try:
            return subprocess.run(command, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                  timeout=args.host_timeout).returncode
        except subprocess.TimeoutExpired:
            print(f"QEMU exceeded its {args.host_timeout}s host timeout.", file=sys.stderr)
            return 124


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, required=True, help="Ubuntu ARM64 cloud image in QCOW2 format")
    parser.add_argument("--core", type=Path, required=True, help="Linux ARM64 easytier-core")
    parser.add_argument("--cli", type=Path, required=True, help="Linux ARM64 easytier-cli")
    parser.add_argument("--output", type=Path, required=True, help="new directory for evidence and raw serial log")
    parser.add_argument("--lab-dir", type=Path, default=Path(__file__).resolve().parent,
                        help="directory with run_lab.py and its sibling scripts (default: DPI-0)")
    parser.add_argument("--base-lab", type=Path, help="DPI-0 script to stage as dpi0_lab.py")
    parser.add_argument("--h3-bin", type=Path, help="Linux ARM64 h3-control executable")
    parser.add_argument("--edge-bin", type=Path, help="Linux ARM64 https-edge executable")
    parser.add_argument("--ech-bin", type=Path, help="Linux ARM64 endpoint-ech executable")
    parser.add_argument("--accelerator", choices=("hvf", "tcg"), default="hvf")
    parser.add_argument("--trials", type=int, default=100)
    parser.add_argument("--seed", type=int, default=20261202)
    parser.add_argument("--workers", type=int, default=6)
    parser.add_argument("--blocked-seconds", type=float, default=3.0, help="per-attempt blocked UDP observation window")
    parser.add_argument("--guest-timeout", type=int, default=1200, help="lab process deadline, in seconds")
    parser.add_argument("--host-timeout", type=int, default=1800, help="QEMU deadline including boot, in seconds")
    args = parser.parse_args()
    if min(args.trials, args.workers, args.guest_timeout, args.host_timeout) < 1:
        parser.error("trials, workers and timeouts must be positive")
    if not math.isfinite(args.blocked_seconds) or args.blocked_seconds <= 0:
        parser.error("blocked-seconds must be positive and finite")
    if args.host_timeout <= args.guest_timeout:
        parser.error("the host timeout must exceed the guest timeout to allow VM boot and evidence transfer")
    args.lab_dir = args.lab_dir.resolve()
    if not (args.lab_dir / "run_lab.py").is_file():
        parser.error(f"--lab-dir does not contain run_lab.py: {args.lab_dir}")
    for name in ("base", "core", "cli", "base_lab", "h3_bin", "edge_bin", "ech_bin"):
        source = getattr(args, name)
        if source is None:
            continue
        source = source.resolve()
        if not source.is_file():
            parser.error(f"--{name.replace('_', '-')} does not name a file: {source}")
        setattr(args, name, source)
    with args.base.open("rb") as source:
        if source.read(4) != b"QFI\xfb":
            parser.error("--base requires a QCOW2 image")
    qemu = shutil.which("qemu-system-aarch64")
    if qemu is None or shutil.which("hdiutil") is None:
        parser.error("QEMU for AArch64 and macOS hdiutil are required")
    firmware = Path(qemu).parent.parent / "share/qemu"
    if args.output.exists():
        parser.error(f"output directory already exists: {args.output}")
    args.output.mkdir(parents=True)
    serial_log = args.output / "serial.log"
    try:
        with tempfile.TemporaryDirectory(prefix="dpi0-vm-") as temp:
            work = Path(temp)
            iso = build_seed(work, args)
            qemu_status = run_guest(args, work, qemu, firmware, iso, serial_log)
            archive = work / "evidence.tar.gz"
            guest_statuses = decode_archive(serial_log, archive)
            extract_evidence(archive, args.output)
    except (OSError, ValueError, subprocess.SubprocessError, tarfile.TarError) as error:
        print(f"VM run failed: {error}. Serial log: {serial_log}", file=sys.stderr)
        return 1
    print(f"Evidence: {args.output / 'evidence'}")
    if qemu_status or guest_statuses != [(0, 0)]:
        print(f"QEMU exit {qemu_status}, guest lab/archive codes {guest_statuses}.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
