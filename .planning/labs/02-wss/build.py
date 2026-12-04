#!/usr/bin/env python3
"""Build the native WSS ECH lab candidate from an exact, freshly exported baseline."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
BASE = json.loads((HERE.parents[1] / "spikes/014-merged-wss/evidence/merged-build.json").read_text())
PATCHES = ("client/native-client.patch", "server/integration.patch", "dependencies.patch")
MODULE = "server/wss_ech_server.rs"
FLAGS = ["mimalloc", "amneziawg", "wss-ech-lab", "wss-ech-server-lab"]


def digest(path):
    with path.open("rb") as stream:
        h = hashlib.sha256()
        for data in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(data)
        return h.hexdigest()


def command(*args, **kwargs):
    return subprocess.check_output(args, text=True, **kwargs).strip()


def build(opts):
    source = opts.work.resolve() / "src"
    source.mkdir(parents=True, exist_ok=False)
    if digest(opts.cli) != BASE["executables"]["easytier-cli"]:
        raise ValueError("the RPC comparison requires the original CLI")
    archive = source.parent / "source.tar"
    subprocess.run(["git", "archive", "-o", archive, BASE["source"]], cwd=REPO, check=True)
    subprocess.run(["tar", "-xf", archive, "-C", source], check=True)
    archive.unlink()
    if digest(source / "Cargo.lock") != BASE["cargo_lock_sha256"]:
        raise ValueError("baseline lockfile is inconsistent with GSD 014")
    for path in PATCHES:
        subprocess.run(["patch", "-p1", "-i", HERE / path], cwd=source, check=True)
    shutil.copyfile(HERE / MODULE, source / "easytier/src/tunnel/wss_ech_server.rs")
    target_dir = opts.target_dir.resolve()
    args = ["cargo", "build", "--locked", "--offline", "--release", "--jobs", str(opts.jobs),
            "--target", BASE["target"], "--target-dir", str(target_dir), "-p", "easytier",
            "--bin", "easytier-core", "--features", ",".join(FLAGS)]
    for cfg in opts.cargo_config:
        args.extend(["--config", str(cfg.resolve(strict=True))])
    env = os.environ.copy()
    bssl = opts.boringssl.resolve(strict=True)
    env.update(BORING_BSSL_PATH=str(bssl), BORING_BSSL_INCLUDE_PATH=str(bssl / "include"),
               BORING_BSSL_RUST_CPPLIB="c++")
    log = source.parent / "build.log"
    with log.open("xb") as out:
        subprocess.run(args, cwd=source, stdout=out, stderr=subprocess.STDOUT, env=env, check=True)
    binary = target_dir / BASE["target"] / "release/easytier-core"
    destination = source.parent / "easytier-core"
    shutil.copy2(binary, destination)
    info = {"source": BASE["source"], "git_tree": BASE["git_tree"], "cargo_lock_sha256": digest(source / "Cargo.lock"),
            "target": BASE["target"], "profile": "release", "features": ["default", *FLAGS], "locked": True,
            "offline": True, "rustc": command("rustc", "--version"), "cargo": command("cargo", "--version"),
            "patches_sha256": {name: digest(HERE / name) for name in (*PATCHES, MODULE)},
            "build_log_sha256": digest(log), "executables": {"easytier-core": digest(destination),
            "easytier-cli": digest(opts.cli)}}
    info["boringssl"] = {name + "_sha256": digest(bssl / "lib" / f"lib{name}.a") for name in ("crypto", "ssl")}
    (source.parent / "build.json").write_text(json.dumps(info, indent=2, sort_keys=True) + "\n")
    print(destination, info["executables"]["easytier-core"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("work", "target-dir", "cli", "boringssl"):
        parser.add_argument("--" + arg, type=Path, required=True)
    parser.add_argument("--cargo-config", type=Path, action="append", default=[])
    parser.add_argument("--jobs", type=int, default=4)
    build(parser.parse_args())
