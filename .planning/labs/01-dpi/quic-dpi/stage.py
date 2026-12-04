#!/usr/bin/env python3
"""Build a separate nDPI guest from the verified Suricata stock image."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import uuid

HERE = Path(__file__).resolve().parent


def sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", required=True, choices=["packages", "build"])
    parser.add_argument("--base", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--source-index", type=Path, help="Noble Release, Release.gpg, universe Sources.xz and ndpi.dsc (build stage)")
    args = parser.parse_args()
    base = args.base.resolve(strict=True)
    old = ((HERE.parent / "provision/provision.json") if args.stage == "packages"
           else base.with_name("provision.json"))
    previous = json.loads(old.read_text())
    if sha(base) != previous["image_sha256"] or (args.stage == "build" and previous.get("stage") != "packages"):
        raise ValueError("base image does not match the previous stage")
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    seed = out / "seed"
    seed.mkdir()
    guest = HERE / (args.stage + ".sh")
    shutil.copyfile(guest, seed / "stage.sh")
    if args.stage == "build":
        if not args.source_index:
            parser.error("--source-index is required for build")
        for name in ("Release", "Release.gpg", "Sources.xz", "ndpi.dsc"):
            shutil.copyfile(args.source_index / name, seed / name.lower())
        for name in ("adapter.c", "policy.json", "source-proof.py"):
            shutil.copyfile(HERE / name, seed / name)
        spike = HERE.parents[2] / "spikes/005-udp-http3-controls"
        sys.path.insert(0, str(spike))
        from inspect_udp import ethernet_ip, pcap_packets, quic_headers
        captured = out / "archived-h3.pcap"
        with tarfile.open(spike / "evidence/full-capture.tar.gz", "r:gz") as archive:
            captured.write_bytes(archive.extractfile("evidence/h3-open-a.pcap").read())
        for frame, truncated in pcap_packets(captured):
            ip = ethernet_ip(frame)
            if truncated or not ip or ip.fragment or ip.protocol != 17 or ip.source != "192.0.2.1":
                continue
            payload = ip.body[8:]
            if any(h.kind == "initial" for h in quic_headers(payload, True)):
                (seed / "h3-initial.bin").write_bytes(payload)
                break
        else:
            raise ValueError("archive lacks a complete client Initial")
    (seed / "user-data").write_text("""#cloud-config
package_update: false
package_upgrade: false
runcmd:
  - [mkdir, -p, /mnt/dpi-stage]
  - [mount, -o, ro, /dev/disk/by-label/CIDATA, /mnt/dpi-stage]
  - [bash, -c, 'bash /mnt/dpi-stage/stage.sh >/var/tmp/dpi-stage.log 2>&1 || echo DPI_STAGE_FAILED >>/var/tmp/dpi-stage.log; cat /var/tmp/dpi-stage.log >/dev/ttyAMA0']
power_state:
  mode: poweroff
  delay: now
  timeout: 30
""")
    (seed / "meta-data").write_text(f"instance-id: dpi-ndpi-{uuid.uuid4()}\n")
    net = "version: 2\nethernets: {}\n"
    if args.stage == "packages":
        net = "version: 2\nethernets:\n  uplink:\n    match:\n      macaddress: '52:54:00:12:34:56'\n    dhcp4: true\n"
    (seed / "network-config").write_text(net)
    iso = out / "seed.iso"
    subprocess.run(["hdiutil", "makehybrid", "-quiet", "-iso", "-joliet", "-default-volume-name", "CIDATA", "-o", iso, seed], check=True)
    image = out / "guest.qcow2"
    shutil.copyfile(base, image)
    qemu = Path(shutil.which("qemu-system-aarch64"))
    firmware = qemu.parent.parent / "share/qemu"
    nvram = out / "vars.fd"
    shutil.copyfile(firmware / "edk2-arm-vars.fd", nvram)
    network = "user,model=virtio-net-pci,mac=52:54:00:12:34:56" if args.stage == "packages" else "none"
    cmd = [qemu, "-machine", "virt,accel=hvf", "-cpu", "host", "-smp", "4", "-m", "4096",
           "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={firmware / 'edk2-aarch64-code.fd'}",
           "-drive", f"if=pflash,unit=1,format=raw,file={nvram}", "-drive", f"if=virtio,format=qcow2,file={image}",
           "-drive", f"if=virtio,format=raw,readonly=on,file={iso}", "-nic", network, "-display", "none", "-monitor", "none", "-no-reboot", "-serial", "stdio"]
    log = out / "serial.log"
    with log.open("xb") as stream:
        subprocess.run(cmd, check=True, stdout=stream, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, timeout=1200)
    serial = log.read_text(errors="replace")
    matches = re.findall(r"^DPI_STAGE_OK (\{[^\r\n]+\})\r?$", serial, re.MULTILINE)
    if len(matches) != 1 or "DPI_STAGE_FAILED" in serial:
        raise ValueError(f"{args.stage} incomplete: {log}")
    result = dict(previous)
    result.update(json.loads(matches[0]), stage=args.stage, parent_image_sha256=previous["image_sha256"], image_sha256=sha(image))
    result["base_sha256"] = previous["image_sha256"] if args.stage == "packages" else previous["base_sha256"]
    (out / "provision.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    if args.stage == "build":
        lock = json.loads((HERE / "policy.json").read_text())
        lock.update(engine="nDPI", engine_version=result["engine_version"],
                    adapter_sha256=result["guest"]["adapter_sha256"], lib_sha256=result["guest"]["lib_sha256"],
                    policy_sha256=result["guest"]["policy_sha256"])
        (out / "classifier-lock.json").write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n")
    print(image)


if __name__ == "__main__":
    main()
