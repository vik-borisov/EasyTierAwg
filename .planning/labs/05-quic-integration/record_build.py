#!/usr/bin/env python3
"""Attest a completed release build and the recorded targeted checks."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

from verify import HERE, REQUIREMENTS, git, read, require, sha


def version(*command):
    return subprocess.check_output(command, text=True).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("binaries", "cargo-config", "build-log", "regressions", "zig"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    design = read(HERE / "design.json")
    checkout = Path(design["product_checkout"])
    revision = git(checkout, "rev-parse", "HEAD")
    base = design["base_revision"]
    require(not git(checkout, "status", "--porcelain") and git(checkout, "merge-base", "HEAD", base) == base,
            "attestation requires a clean product checkout from the recorded main")
    lock = checkout / "Cargo.lock"
    dependencies = dict(re.findall(
        r'\[\[package\]\]\nname = "(quinn|quinn-proto|rustls)"\nversion = "([^"]+)"', lock.read_text()
    ))
    require(dependencies["quinn-proto"] == design["quinn_proto"]["version"], "unexpected QUIC implementation")
    require("Finished `release` profile" in args.build_log.read_text(), "no successful release build log")
    regressions = read(args.regressions)
    require({item["name"] for item in regressions if item["exit"] == 0} >= REQUIREMENTS and
            all(item["exit"] == 0 for item in regressions), "missing or failing regression")
    vectors = HERE / "evidence/rfc9369.json"
    rfc = read(vectors)
    provenance = rfc["provenance"]
    vendor = checkout / design["quinn_proto"]["path"]
    vendor_files = {path.relative_to(vendor).as_posix(): sha(path) for path in vendor.rglob("*") if path.is_file()}
    vendor_digest = hashlib.sha256(json.dumps(vendor_files, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    require(any(item["name"] == "rfc9369" and item["sha256"] == sha(vectors) for item in regressions) and
            rfc["quinn_proto"] == dependencies["quinn-proto"] and provenance["product_revision"] == revision and
            provenance["vendor_tree_sha256"] == vendor_digest and
            provenance["product_quic_rs_sha256"] == sha(checkout / "easytier/src/tunnel/quic.rs"),
            "RFC 9369 control evidence differs from the attested source")
    files = ("easytier-core", "easytier-cli")
    for name in files:
        description = version("file", "-b", str(args.binaries / name))
        require(description.startswith("ELF 64-bit LSB") and "ARM aarch64" in description,
                f"{name}: expected an ARM64 ELF")
    print(json.dumps({
        "base_revision": base, "product_revision": revision, "product_branch": design["product_branch"],
        "product_tree": git(checkout, "rev-parse", "HEAD^{tree}"),
        "cargo_lock_sha256": sha(lock), "cargo_config_sha256": sha(args.cargo_config),
        "design_sha256": sha(HERE / "design.json"), "build_log_sha256": sha(args.build_log),
        "dependency": dependencies, "target": "aarch64-unknown-linux-musl",
        "release_features": ["default", "mimalloc", "amneziawg", "quic"],
        "cargo": version("cargo", "+1.95.0", "--version"), "rustc": version("rustc", "+1.95.0", "--version"),
        "zig": version(str(args.zig), "version"), "regressions": regressions,
        "executables": {name: sha(args.binaries / name) for name in files},
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
