#!/usr/bin/env python3
"""Record an offline build after checking the source tree and embedded revision."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess

from bench import MERGE


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "binaries", "build_log", "cargo", "rustc", "zig"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    def git(*args_):
        return subprocess.check_output(["git", "-C", args.source, *args_], text=True).strip()

    if git("rev-parse", "HEAD") != MERGE or git("status", "--porcelain", "--untracked-files=normal"):
        raise ValueError("expected a clean checkout of the merge commit")
    log = args.build_log.read_bytes()
    if b"Finished `release` profile" not in log:
        raise ValueError("no successful release build in provided log")
    binaries = {}
    for name in ("easytier-core", "easytier-cli"):
        elf = (args.binaries / name).read_bytes()
        if elf[:4] != b"\x7fELF" or int.from_bytes(elf[18:20], "little") != 183 or b"2.7.1-f3aae41a" not in elf:
            raise ValueError(f"{name}: wrong architecture or missing embedded merge revision")
        binaries[name] = hashlib.sha256(elf).hexdigest()
    info = {"source": MERGE, "git_tree": git("rev-parse", "HEAD^{tree}"),
            "cargo_lock_sha256": hashlib.sha256((args.source / "Cargo.lock").read_bytes()).hexdigest(),
            "executables": binaries, "build_log_sha256": hashlib.sha256(log).hexdigest(),
            "target": "aarch64-unknown-linux-musl", "profile": "release", "features": ["default", "mimalloc", "amneziawg"],
            "locked": True, "offline": True}
    for name in ("rustc", "cargo", "zig"):
        output = subprocess.check_output([getattr(args, name), "version" if name == "zig" else "--version"], text=True).strip()
        info[name] = "zig " + output if name == "zig" else output
    print(json.dumps(info, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
