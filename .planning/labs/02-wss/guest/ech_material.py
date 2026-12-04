"""Fresh, guest-local ECH test inputs, in the same standard format as GSD 004."""

import os
from pathlib import Path
import struct

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519


PUBLIC_NAME = "public.dpi.test"


def create(folder):
    """Write one ECHConfigList and the matching server key in a private directory."""
    folder = Path(folder)
    folder.mkdir(mode=0o700, exist_ok=False)
    key = x25519.X25519PrivateKey.generate()
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    private = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                serialization.NoEncryption())
    name = PUBLIC_NAME.encode("ascii")
    # RFC 9849 ECHConfig, for X25519/HKDF-SHA256 with HKDF-SHA256/AES-128-GCM.
    body = (struct.pack("!BHH", 7, 0x20, len(public)) + public +
            struct.pack("!HHHBB", 4, 1, 1, 64, len(name)) + name + b"\0\0")
    config = struct.pack("!HH", 0xfe0d, len(body)) + body
    inputs = {"ech-config-list.bin": struct.pack("!H", len(config)) + config,
              "ech-config.bin": config, "ech-private.bin": private}
    for filename, data in inputs.items():
        with os.fdopen(os.open(folder / filename, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
            stream.write(data)
    return folder
