#!/usr/bin/env python3
"""Verify the ARM64 candidate produced by the isolated build and record its provenance."""

import argparse
import json
import subprocess
from pathlib import Path

from prepare import CHECKSUM, COMMIT, CRATE, HERE, sha


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prepared", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cargo-config", type=Path, required=True)
    parser.add_argument("--zig", type=Path, required=True)
    args = parser.parse_args()
    root = args.prepared.resolve()
    src = root / "src"
    inputs = json.loads((root / "inputs.json").read_text())
    target = "aarch64-unknown-linux-musl"
    elf = root / "target" / target / "release/easytier-core"
    logs = (root / "build.log").read_text()
    expected_names = {"Cargo.lock", "Cargo.toml", "easytier/Cargo.toml", "easytier/src/tunnel/quic.rs",
                      "easytier-core/src/socket/udp/packet.rs"}
    def git(*argv):
        return subprocess.check_output(["git", "-C", str(src), *argv], text=True).strip()

    if git("rev-parse", "HEAD") != COMMIT or set(git("diff", "--name-only").splitlines()) != expected_names:
        raise ValueError("unexpected EasyTier commit or changed files")
    if (inputs["crate_sha256"] != CHECKSUM or inputs["source"] != COMMIT or
            inputs["cargo_lock_sha256"] != sha(src / "Cargo.lock")):
        raise ValueError("source binding differs")
    if any(sha(HERE / name) != checksum for name, checksum in inputs["patch_sha256"].items()):
        raise ValueError("patch digest differs from the prepared source")
    if ("Finished `release` profile" not in logs
            or "Compiling quinn-proto v0.11.18 (" not in logs or "Compiling easytier v2.7.1 (" not in logs):
        raise ValueError("missing successful build of EasyTier and private quinn-proto")
    data = elf.read_bytes()
    baseline = json.loads((HERE.parents[2] / "spikes/014-merged-wss/evidence/merged-build.json").read_text())
    digest = sha(elf)
    if (data[:6] != b"\x7fELF\x02\x01" or int.from_bytes(data[18:20], "little") != 183 or
            b"2.7.1-f3aae41a" not in data or digest == baseline["executables"]["easytier-core"]):
        raise ValueError("artifact is not a distinct aarch64 ELF built from f3aae41a")
    manifest = {
        "source": COMMIT, "git_tree": git("rev-parse", "HEAD^{tree}"), "target": target,
        "profile": "release", "features": inputs["features"], "executables": {"easytier-core": digest},
        "locked": True, "offline": True, "features_default_enabled": True, "wire_version": "0x6b3343cf",
        "rustls": inputs["rustls"], "quinn_proto": CRATE, "quinn_crate_sha256": CHECKSUM,
        "patches_sha256": {"native/" + n: h for n,h in inputs["patch_sha256"].items()},
        "cargo_lock_sha256": inputs["cargo_lock_sha256"], "build_log_sha256": sha(root / "build.log"),
        "patched_files_sha256": {name: sha(src / name) for name in sorted(expected_names)},
        "quinn_patched_files_sha256": {name: sha(root / CRATE / name)
                         for name in ("src/lib.rs", "src/packet.rs", "src/crypto/rustls.rs")},
        "interop_sha256": sha(HERE / "interop/results.json"),
        "udp_receiver_regression_sha256": sha(HERE / "interop/demux.json"),
        "cargo_config_sha256": sha(args.cargo_config),
        "zig": subprocess.check_output([str(args.zig), "version"], text=True).strip(),
        "rustc": subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
        "cargo": subprocess.check_output(["cargo", "+1.95.0", "--version"], text=True).strip(),
    }
    with args.output.open("x") as stream:
        json.dump(manifest, stream, sort_keys=True, indent=2)
        stream.write("\n")
    print(digest, elf)


if __name__ == "__main__":
    main()
