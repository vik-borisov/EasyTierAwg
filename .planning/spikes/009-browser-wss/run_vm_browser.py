#!/usr/bin/env python3
"""Host side of spike 009. Only a loopback-only browser forward enters the guest."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

HERE = Path(__file__).resolve().parent
DPI0 = HERE.parent / "001-dpi-baseline"
DPI1 = HERE.parent / "002-wss-https-edge"
sys.path.insert(0, str(DPI0))
import run_vm as vm
import run_lab as lab

sys.modules["dpi0_lab"] = lab
sys.path.insert(0, str(DPI1))
import importlib.util

spec = importlib.util.spec_from_file_location("wss", DPI1 / "run_lab.py")
wss = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wss)
wss.HOST = "dpi-edge.localhost"


def launch_browser(binary, pin, group, count, work):
    profile = work / f"profile-{group}"
    log = work / f"{group}.log"
    with log.open("wb") as output:
        return subprocess.Popen([
            binary, "--headless", "--no-first-run", "--disable-background-networking", "--enable-logging=stderr",
            "--disable-component-update", "--disable-sync", "--disable-default-apps",
            "--disable-extensions", "--disable-gpu", "--no-proxy-server", "--disable-quic",
            f"--user-data-dir={profile}", f"--ignore-certificate-errors-spki-list={pin}",
            "--host-resolver-rules=MAP dpi-edge.localhost 127.0.0.1",
            f"https://{wss.HOST}:4433/{group}/{count}",
        ], stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT)


def serve_browser(args, work, pin, completed):
    versions = {}
    groups = [("train", args.train), ("test", args.test)]
    if args.matched:
        groups.append(("matched", args.test))
    for group, binary in groups:
        versions[group] = {"sha256": lab.sha256(binary), "build": binary.parents[1].name,
                           "sessions": args.browser_sessions}
        process = launch_browser(binary, pin, group, args.browser_sessions, work)
        try:
            if not lab.wait_for(lambda: completed(group), 16 + args.browser_sessions, (process,)):
                print((work / f"{group}.log").read_text(errors="replace")[-1800:], file=sys.stderr)
                raise RuntimeError(f"browser {group} failed or did not acknowledge its echoes")
        finally:
            lab.stop(process)
    (args.output / "browsers.json").write_text(json.dumps(versions, indent=2) + "\n")


def seed_image(work, args, credentials):
    seed = work / "seed"
    seed.mkdir()
    (seed / "user-data").write_text(vm.USER_DATA)
    (seed / "meta-data").write_text(f"instance-id: dpi9-{uuid.uuid4()}\n")
    (seed / "network-config").write_text("version: 2\nethernets: {}\n")
    (seed / "emit-evidence.py").write_text(vm.EMIT_EVIDENCE)
    for path in credentials:
        shutil.copyfile(path, seed / path.name)
    for source, name in ((DPI0 / "run_lab.py", "dpi0_lab.py"), (DPI1 / "run_lab.py", "dpi1_lab.py"),
                         (DPI1 / "tls_capture.py", "tls_capture.py"), (HERE / "edge.py", "edge.py"),
                         (HERE / "guest.py", "guest.py"), (args.core, "core"), (args.cli, "cli")):
        shutil.copyfile(source, seed / name)
    (seed / "runner.sh").write_text(
        "set -eu\ncp /run/lab-seed/*.py /run/lab-seed/*.pem /run/lab-seed/leaf.key .\n"
        "install -m755 /run/lab-seed/core ./core\ninstall -m755 /run/lab-seed/cli ./cli\n"
        f"exec timeout 600 python3 -u guest.py {args.trials} {args.browser_sessions} {int(args.matched)} {args.backend}\n")
    image = work / "seed.iso"
    subprocess.run(["hdiutil", "makehybrid", "-quiet", "-iso", "-joliet", "-default-volume-name",
                    "CIDATA", "-o", image, seed], check=True)
    return image


def run(args, work, credentials, pin):
    iso = seed_image(work, args, credentials)
    qemu = Path(shutil.which("qemu-system-aarch64"))
    firmware = qemu.parent.parent / "share/qemu"
    nvram = work / "vars.fd"
    shutil.copyfile(firmware / "edk2-arm-vars.fd", nvram)
    serial = args.output / "serial.log"
    cmd = [
        qemu, "-machine", "virt,accel=hvf", "-cpu", "host", "-smp", "4", "-m", "3072",
        "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={firmware / 'edk2-aarch64-code.fd'}",
        "-drive", f"if=pflash,unit=1,format=raw,file={nvram}",
        "-drive", f"if=virtio,format=qcow2,snapshot=on,file={str(args.base).replace(',', ',,')}",
        "-drive", f"if=virtio,format=raw,readonly=on,file={iso}",
        "-nic", "user,model=virtio-net-pci,restrict=on,ipv6=off,hostfwd=tcp:127.0.0.1:4433-10.0.2.15:4433",
        "-display", "none", "-monitor", "none", "-serial", "stdio", "-no-reboot",
    ]
    with serial.open("xb") as log:
        guest = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        try:
            if lab.wait_for(lambda: b"DPI9_READY" in serial.read_bytes(), 260, (guest,)):
                serve_browser(args, work, pin, lambda group: f"DPI9_DONE {group}".encode() in serial.read_bytes())
            guest.wait(650)
        finally:
            lab.stop(guest)
    archive = work / "results.tar.gz"
    status = vm.decode_archive(serial, archive)
    vm.extract_evidence(archive, args.output)
    if guest.returncode or status != [(0, 0)]:
        raise RuntimeError(f"QEMU {guest.returncode}, guest {status}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("base", "core", "cli", "train", "test", "output"):
        parser.add_argument("--" + field, type=Path, required=True)
    parser.add_argument("--trials", type=int, default=20)
    parser.add_argument("--browser-sessions", type=int, default=100)
    parser.add_argument("--smoke-browser", action="store_true")
    parser.add_argument("--matched", action="store_true", help="add an independent fixed-size echo control")
    parser.add_argument("--backend", choices=("ws", "wss"), default="ws")
    args = parser.parse_args()
    if min(args.trials, args.browser_sessions) < 1:
        parser.error("counts must be positive")
    args.output.mkdir(parents=True)
    with tempfile.TemporaryDirectory(prefix="dpi9-browser-") as temp:
        work = Path(temp)
        ca, cert, key = wss.pki(work)
        public = subprocess.check_output(["openssl", "x509", "-in", cert, "-pubkey", "-noout"])
        spki = subprocess.check_output(["openssl", "pkey", "-pubin", "-outform", "DER"], input=public)
        pin = base64.b64encode(hashlib.sha256(spki).digest()).decode()
        if args.smoke_browser:
            edge = subprocess.Popen([sys.executable, "-B", HERE / "edge.py", "127.0.0.1", cert, key, args.output],
                                    env={**os.environ, "PYTHONPATH": str(DPI1)})
            try:
                time.sleep(1)
                serve_browser(args, work, pin, lambda group: (args.output / f"done-{group}").exists())
            finally:
                lab.stop(edge)
        else:
            run(args, work, (ca, cert, key), pin)


if __name__ == "__main__":
    main()
