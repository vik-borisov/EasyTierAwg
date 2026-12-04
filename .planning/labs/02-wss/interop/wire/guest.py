"""Passively record two positive open-link TLS interoperability checks."""
import json
import os
from pathlib import Path
import secrets
import tempfile

import wss_guest as native

p = native.pilot
if sorted(x.name for x in Path("/sys/class/net").iterdir()) != ["lo"]:
    raise RuntimeError("expected an offline VM")
os.umask(0o077)
p.lab.OUTER = ("198.51.100.1", "198.51.100.2")
p.wss.HOST = p.HOST
inputs = json.loads((p.OUT / "inputs.json").read_text())
staged = inputs["staged_sha256"]
if any(p.digest(p.HERE / name) != checksum for name, checksum in staged.items()):
    raise ValueError("VM inputs do not match host checksums")
with tempfile.TemporaryDirectory() as root:
    directory = Path(root)
    keys, material = native.public_material(directory, p.certs, set())
    noise = p.wss.noise_key(directory)
    secret = secrets.token_hex(16)
    for variant in ("baseline", "candidate"):
        name = f"interop-{variant}-valid"
        row = dict(id=name, pair=name, protocol="wss", case="overlay", arm="off", variant=variant)
        folder = p.OUT / name
        folder.mkdir()
        with p.wss.topology("open") as names, tempfile.TemporaryDirectory() as work:
            with p.lab.capture(names, folder / "underlay", snaplen=65535, buffer_kib=131072):
                result = native.measured_overlay(p.overlay, material, staged, names, Path(work),
                                                 folder, keys, noise, secret, row)
                p.write_json(folder / "delivery.json", result)
