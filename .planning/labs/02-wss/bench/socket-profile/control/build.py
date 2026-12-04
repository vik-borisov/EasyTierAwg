#!/usr/bin/env python3
"""Build one offline ECH lab ELF with an optional server-side plaintext write buffer."""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import time


HERE = Path(__file__).resolve().parent
WSS = HERE.parents[2]
REPO = WSS.parents[2]
PATCH = HERE / "server-buffer.patch"
ENVIRONMENT = "EASYTIER_LAB_WSS_SERVER_WRITE_BUFFER"
RUST_TOOLCHAIN = "1.95.0"
ZIG = Path("/private/tmp/wsslabbld-1201-0909/zig-aarch64-macos-0.14.1/zig")
DEFAULT_CONFIGS = (
    REPO / "target/gsd02-backend/offline.toml",
    REPO / "target/dpi-phase2-build/arm64.toml",
    REPO / "target/dpi-phase2-build/bindgen.toml",
)
CONFIG_DIGESTS = {
    "6a8d93fe5494d841f62b7677411da2df8b61ca93e21ebb3be17003dcbdf86fb2",
    "b9c1ae29eb47569e44d0ee52a5584f9881519fd51063fd0a514f733e95fd0f49",
    "4a732a1d8c2fef676ef7934757af3f3512e7c1601c4ae36b87a9ab7f93c943e4",
}


def original_builder():
    spec = importlib.util.spec_from_file_location("native_wss_lab_build", WSS / "build.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def validate_inputs(args, builder):
    accepted = json.loads((WSS / "build.json").read_text())
    paths = (*builder.PATCHES, builder.MODULE)
    for name in paths:
        if builder.digest(WSS / name) != accepted["patches_sha256"][name]:
            raise ValueError(f"accepted native ECH input changed: {name}")
    if builder.digest(args.cli) != accepted["executables"]["easytier-cli"]:
        raise ValueError("the control requires the historical CLI")
    if {builder.digest(path) for path in args.cargo_config} != CONFIG_DIGESTS:
        raise ValueError("the pinned offline, ARM64 and bindgen configurations are required")
    for name in ("crypto", "ssl"):
        observed = builder.digest(args.boringssl / "lib" / f"lib{name}.a")
        if observed != accepted["boringssl"][name + "_sha256"]:
            raise ValueError(f"the accepted BoringSSL {name} library changed")
    prerequisites = (
        args.boringssl / "include/openssl/ssl.h",
        Path("/Library/Developer/CommandLineTools/usr/lib/libclang.dylib"),
        ZIG,
    )
    if any(not path.is_file() for path in prerequisites):
        raise ValueError("the pinned ARM64 headers, libclang and Zig are required")
    if not PATCH.is_file() or args.jobs < 1:
        raise ValueError("missing control patch or invalid job count")
    return accepted


def self_test(args, builder):
    accepted = validate_inputs(args, builder)
    source = REPO / "target/dpi-phase2-build/paired01/src"
    if builder.digest(source / "Cargo.lock") != accepted["cargo_lock_sha256"]:
        raise ValueError("the accepted prepared source has a different Cargo.lock")
    subprocess.run(
        ["patch", "--dry-run", "--batch", "-p1", "-i", str(PATCH)],
        cwd=source,
        check=True,
    )
    print("Imported the accepted builder and validated pinned inputs; the control patch applies.")


def build(args, builder):
    accepted = validate_inputs(args, builder)
    if args.work.exists():
        raise ValueError("use a new control build directory")
    os.environ["RUSTUP_TOOLCHAIN"] = RUST_TOOLCHAIN
    for executable in ("rustc", "cargo"):
        observed = builder.command(executable, "--version")
        if observed != accepted[executable]:
            raise ValueError(f"the accepted {executable} toolchain is required")
    zig_version = subprocess.check_output([str(ZIG), "version"], text=True).strip()
    if zig_version != "0.14.1":
        raise ValueError("Zig 0.14.1 is required")
    builder.PATCHES = (*builder.PATCHES, PATCH.relative_to(WSS).as_posix())
    started = time.monotonic()
    builder.build(args)
    elapsed = time.monotonic() - started
    manifest_path = args.work / "build.json"
    manifest = json.loads(manifest_path.read_text())
    if manifest["cargo_lock_sha256"] != accepted["cargo_lock_sha256"]:
        raise ValueError("the causal control unexpectedly changed Cargo.lock")
    shutil.copy2(args.cli, args.work / "easytier-cli")
    manifest.update(
        causal_control={
            "scope": "accepted native ECH server plaintext writes",
            "environment": ENVIRONMENT,
            "disabled": {"environment": ["absent", "off"], "logged_capacity": 0},
            "enabled": {"environment": "16384", "logged_capacity": 16384},
            "invalid_value": "reject after ECH acceptance and before WebSocket Upgrade",
            "marker": "wss_server_write_buffer=<0|16384> role=server local_addr=... peer_addr=...",
            "accepted_input_core_sha256": accepted["executables"]["easytier-core"],
        },
        builder_sha256=builder.digest(Path(__file__)),
        native_builder_sha256=builder.digest(WSS / "build.py"),
        cargo_configs_sha256={
            str(path.resolve()): builder.digest(path) for path in args.cargo_config
        },
        patched_websocket_sha256=builder.digest(args.work / "src/easytier/src/tunnel/websocket.rs"),
        zig=zig_version,
        build_elapsed_seconds=elapsed,
    )
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print(manifest_path)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--self-test", action="store_true", help="read-only import, input and patch checks")
    cli.add_argument("--work", type=Path,
                     default=REPO / "target/dpi-phase2-build/socket-write-buffer-control01")
    cli.add_argument("--target-dir", type=Path, default=REPO / "target/dpi-phase2-build/target")
    cli.add_argument("--cli", type=Path, default=REPO / "target/dpi-phase2-build/paired01/easytier-cli")
    cli.add_argument("--boringssl", type=Path, default=REPO / "target/gsd02-backend/arm64-sdk")
    cli.add_argument("--cargo-config", type=Path, action="append")
    cli.add_argument("--jobs", type=int, default=2)
    args = cli.parse_args()
    args.cargo_config = args.cargo_config or list(DEFAULT_CONFIGS)
    builder = original_builder()
    if args.self_test:
        self_test(args, builder)
    else:
        build(args, builder)


if __name__ == "__main__":
    main()
