#!/usr/bin/env python3
"""Build a disposable ARM64 lab image. Provisioning alone uses a guest network."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import uuid

CLOUD_KEY = "D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81"
OISF_KEY = "B36FDAF2607E10E8FFA89E5E2BA9C98CCDF1E93A"
PPA_KEY = "121504ADE276E141AD704A75AC10378CF205C960"
SOURCE = "suricata-8.0.8.tar.gz"


def sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify(key, fingerprint, data, signature, args):
    if args.verifier:
        subprocess.run([args.verifier, key, fingerprint, data, signature], check=True)
        return
    with tempfile.TemporaryDirectory() as home:
        gpg = ["gpg", "--homedir", home, "--batch"]
        subprocess.run([*gpg, "--import", key], check=True)
        result = subprocess.check_output([*gpg, "--status-fd", "1", "--verify", signature, data], text=True)
        if not any(fingerprint in line.split() for line in result.splitlines() if "[GNUPG:] VALIDSIG" in line):
            raise ValueError(f"signature by unexpected key for {data}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="Fresh or empty run directory")
    parser.add_argument("--verifier", type=Path, help="Alternate detached-signature verifier taking key file, pinned fingerprint, data, signature")
    args = parser.parse_args()
    src = args.inputs.resolve()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=True)
    if any(out.iterdir()):
        raise ValueError("use a new empty run directory")
    if args.verifier:
        args.verifier = args.verifier.resolve(strict=True)
    verify(src / "ubuntu.asc", CLOUD_KEY, src / "SHA256SUMS", src / "SHA256SUMS.gpg", args)
    sums = (src / "SHA256SUMS").read_text().splitlines()
    expected = [line.split()[0] for line in sums if line.split()[-1].lstrip("*") == "noble-server-cloudimg-arm64.img"]
    if expected != [sha(src / "noble.img")]:
        raise ValueError("Ubuntu image disagrees with signed checksum list")
    verify(src / "oisf.asc", OISF_KEY, src / SOURCE, src / (SOURCE + ".sig"), args)
    seed = out / "seed"
    seed.mkdir()
    shutil.copyfile(src / "ppa.asc", seed / "ppa.asc")
    shutil.copyfile(Path(__file__).with_name("guest.sh"), seed / "guest.sh")
    (seed / "user-data").write_text("""#cloud-config
package_update: false
package_upgrade: false
runcmd:
  - [mkdir, -p, /mnt/provision]
  - [mount, -o, ro, /dev/disk/by-label/CIDATA, /mnt/provision]
  - [bash, -c, 'bash /mnt/provision/guest.sh >/var/tmp/dpi-provision.log 2>&1 || echo PROVISION_FAILED >>/var/tmp/dpi-provision.log; cat /var/tmp/dpi-provision.log >/dev/ttyAMA0']
power_state:
  mode: poweroff
  delay: now
  timeout: 30
""")
    (seed / "meta-data").write_text(f"instance-id: provision-{uuid.uuid4()}\n")
    (seed / "network-config").write_text("version: 2\nethernets:\n  enp0s1:\n    match:\n      macaddress: '52:54:00:12:34:56'\n    dhcp4: true\n")
    iso = out / "seed.iso"
    subprocess.run(["hdiutil", "makehybrid", "-quiet", "-iso", "-joliet", "-default-volume-name", "CIDATA", "-o", iso, seed], check=True)
    image = out / "guest.qcow2"
    shutil.copyfile(src / "noble.img", image)
    qemu = Path(shutil.which("qemu-system-aarch64"))
    firmware = qemu.parent.parent / "share/qemu"
    nvram = out / "vars.fd"
    shutil.copyfile(firmware / "edk2-arm-vars.fd", nvram)
    cmd = [qemu, "-machine", "virt,accel=hvf", "-cpu", "host", "-smp", "4", "-m", "4096",
           "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={firmware / 'edk2-aarch64-code.fd'}",
           "-drive", f"if=pflash,unit=1,format=raw,file={nvram}",
           "-drive", f"if=virtio,format=qcow2,file={image}",
           "-drive", f"if=virtio,format=raw,readonly=on,file={iso}",
           "-nic", "user,model=virtio-net-pci,mac=52:54:00:12:34:56", "-display", "none", "-monitor", "none", "-no-reboot", "-serial", "stdio"]
    log = out / "serial.log"
    with log.open("xb") as stream:
        subprocess.run(cmd, check=True, stdout=stream, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, timeout=1500)
    match = re.search(r"^DPI_PROVISIONED (\{[^\r\n]+\})\r?$", log.read_text(errors="replace"), re.MULTILINE)
    if not match:
        raise ValueError(f"provisioning did not complete, inspect {log}")
    info = {"guest": json.loads(match[1]), "base_sha256": expected[0], "image_sha256": sha(image),
            "cloud_signer": CLOUD_KEY, "oisf_signer": OISF_KEY, "ppa_signer": PPA_KEY,
            "source_commit": "89d2ac5e371873c32c8acbd7a02170a99c39bb0c", "source_sha256": sha(src / SOURCE),
            "apt_origin": "https://ppa.launchpadcontent.net/oisf/suricata-stable/ubuntu", "image": str(image)}
    (out / "provision.json").write_text(json.dumps(info, indent=2, sort_keys=True) + "\n")
    print(image, flush=True)


if __name__ == "__main__":
    main()
