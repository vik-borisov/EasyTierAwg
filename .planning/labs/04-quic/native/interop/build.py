#!/usr/bin/env python3
"""Build a local interop peer against the exact prepared quinn-proto and EasyTier settings."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
GSD018 = HERE.parents[3] / "spikes/018-h3-capability/quinn-probe"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prepared", type=Path)
    parser.add_argument("--target-dir", type=Path)
    args = parser.parse_args()
    root = args.prepared.resolve()
    dst = root / "interop"
    (dst / "src").mkdir(parents=True, exist_ok=True)
    candidate = (root / "src/easytier/src/tunnel/quic.rs").read_text()
    settings = ""
    for beginning, end in (("pub fn transport_config()", "pub fn server_config()"),
                           ("pub(crate) fn endpoint_config_with_versions(", "/// Endpoint config accepting"),
                           ("const NATIVE_TUNNEL_VERSION:", "fn tunnel_client_config(")):
        settings += candidate[candidate.index(beginning):candidate.index(end, candidate.index(beginning))]
    (dst / "settings.rs").write_text(settings)
    shutil.copyfile(HERE / "probe.rs", dst / "src/main.rs")
    shutil.copyfile(HERE / "rfc9369-client-initial.hex", dst / "src/rfc9369-client-initial.hex")
    manifest = (GSD018 / "Cargo.toml").read_text()
    (dst / "Cargo.toml").write_text(manifest + '\n[features]\nquic-v2-lab = []\n'
                                    '\n[patch.crates-io]\nquinn-proto = { path = "../quinn-proto-0.11.18" }\n')
    lock = (GSD018 / "Cargo.lock").read_text()
    package = 'name = "quinn-proto"\nversion = "0.11.18"\n'
    source = ('source = "registry+https://github.com/rust-lang/crates.io-index"\n'
              'checksum = "a9746dbde176634f4f2f1faf2404e30a31b2bc1e9cafb5329c95d8177a18c9fc"\n')
    if lock.count(package + source) != 1:
        raise ValueError("unrecognized GSD 018 lock")
    (dst / "Cargo.lock").write_text(lock.replace(package + source, package))
    target = (args.target_dir or (root / "interop-target")).resolve()
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--offline", "--jobs", "2",
                    "--features", "quic-v2-lab", "--manifest-path", str(dst / "Cargo.toml"),
                    "--target-dir", str(target)], env={**os.environ, "NATIVE_QUIC_SETTINGS": str(dst / "settings.rs")},
                   check=True)
    print(target / "debug/easytier-quinn-version-probe")


if __name__ == "__main__":
    main()
