#!/usr/bin/env python3
"""Prepare private sources for the fixed RFC 9369 native transport experiment."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
COMMIT = "f3aae41ab55964847e90047597aa58452755aed6"
CRATE = "quinn-proto-0.11.18"
CHECKSUM = "a9746dbde176634f4f2f1faf2404e30a31b2bc1e9cafb5329c95d8177a18c9fc"


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--crate", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    if sha(args.crate) != CHECKSUM:
        p.error("quinn-proto crate SHA-256 differs from f3aae41a Cargo.lock")
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=False)
    src = root / "src"
    subprocess.run(["git", "clone", "--shared", "--no-checkout", "--quiet", str(ROOT), str(src)], check=True)
    subprocess.run(["git", "checkout", "--quiet", "--detach", COMMIT], cwd=src, check=True)
    proto = root / CRATE
    with tarfile.open(args.crate, "r:gz") as archive:
        for item in archive:
            parts = Path(item.name).parts
            if not parts or parts[0] != CRATE or ".." in parts or not (item.isdir() or item.isfile()):
                raise ValueError(f"unexpected crate entry {item.name}")
            target = root.joinpath(*parts)
            if item.isdir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.extractfile(item) as source, target.open("xb") as dest:
                    shutil.copyfileobj(source, dest)
    for path, target in ((HERE / "quinn-v2.patch", proto), (HERE / "easytier-v2.patch", src)):
        subprocess.run(["git", "apply", "--verbose", str(path)], cwd=target,
                       env={**os.environ, "GIT_CEILING_DIRECTORIES": str(root)}, check=True)
    inputs = {"source": COMMIT, "crate": CRATE, "crate_sha256": CHECKSUM,
              "rustls": "0.23.46", "features": ["default", "mimalloc", "amneziawg", "quic-v2-lab"],
              "patch_sha256": {p.name: sha(p) for p in (HERE/"quinn-v2.patch", HERE/"easytier-v2.patch")},
              "cargo_lock_sha256": sha(src / "Cargo.lock")}
    (root / "inputs.json").write_text(json.dumps(inputs, indent=2, sort_keys=True) + "\n")
    print(src)


if __name__ == "__main__":
    main()
