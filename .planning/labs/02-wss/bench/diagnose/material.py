#!/usr/bin/env python3
"""Generate isolated credentials once per diagnostic block before registering public identities."""
import base64
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, x25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "guest"))
import ech_material


def create(root):
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    os.umask(0o077)
    now = datetime.now(timezone.utc)
    ca = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "WSS diagnostic laboratory CA")])
    hostname = "dpi-edge.test"
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])

    def builder(name, key):
        return (x509.CertificateBuilder().subject_name(name).issuer_name(ca_name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=3)))

    certs = {
        "ca.pem": builder(ca_name, ca).add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
                    .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True),
        "leaf.pem": builder(subject, leaf).add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
                    .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
                    .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), False),
    }
    for name, value in certs.items():
        (root / name).write_bytes(value.sign(ca, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
    (root / "leaf.key").write_bytes(leaf.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    pin = x25519.X25519PrivateKey.generate()
    (root / "noise-private").write_bytes(base64.b64encode(pin.private_bytes(serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw, serialization.NoEncryption())))
    (root / "noise-public").write_bytes(base64.b64encode(pin.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)))
    (root / "network-secret").write_text(os.urandom(24).hex())
    ech_material.create(root / "ech")


if __name__ == "__main__":
    create(Path(sys.argv[1]))
