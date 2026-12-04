#!/usr/bin/env python3
"""Reproduce the admitted buffered native ELF with optional client setup observations."""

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
CONTROL = WSS / "bench/socket-profile/control"
PATCH = HERE / "client-setup.patch"
PARENT_CORE = "5bdc9a33d9aabf0bc4670e65a20c1cda23360f8cc81d319fd3cf2e7435690294"
SWITCH = "EASYTIER_LAB_WSS_CLIENT_SETUP_PROBE"


def load_builder():
    spec = importlib.util.spec_from_file_location("buffered_native_builder", CONTROL / "build.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def validate_parent(args, control, native):
    control.validate_inputs(args, native)
    parent = json.loads((CONTROL / "build.json").read_text())
    if parent["executables"]["easytier-core"] != PARENT_CORE:
        raise ValueError("the admitted buffered parent ELF changed")
    for name, expected in parent["patches_sha256"].items():
        if native.digest(WSS / name) != expected:
            raise ValueError(f"the parent patch changed: {name}")
    return parent


def main():
    control = load_builder()
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--self-test", action="store_true", help="read-only import, provenance and patch checks")
    cli.add_argument("--work", type=Path, default=REPO / "target/dpi-phase2-build/client-setup-probe01")
    cli.add_argument("--target-dir", type=Path, default=REPO / "target/dpi-phase2-build/target")
    cli.add_argument("--cli", type=Path, default=REPO / "target/dpi-phase2-build/paired01/easytier-cli")
    cli.add_argument("--boringssl", type=Path, default=REPO / "target/gsd02-backend/arm64-sdk")
    cli.add_argument("--cargo-config", type=Path, action="append")
    cli.add_argument("--jobs", type=int, default=4)
    args = cli.parse_args()
    args.cargo_config = args.cargo_config or list(control.DEFAULT_CONFIGS)
    native = control.original_builder()
    parent = validate_parent(args, control, native)
    if args.self_test:
        source = REPO / "target/dpi-phase2-build/socket-write-buffer-control02/src"
        subprocess.run(["patch", "--dry-run", "--batch", "-p1", "-i", str(PATCH)], cwd=source, check=True)
        print("Pinned parent inputs and client-only probe patch validated.")
        return
    if args.work.exists():
        raise ValueError("use a new client-probe build directory")
    os.environ["RUSTUP_TOOLCHAIN"] = control.RUST_TOOLCHAIN
    for executable in ("rustc", "cargo"):
        if native.command(executable, "--version") != parent[executable]:
            raise ValueError(f"the accepted {executable} toolchain is required")
    zig_version = subprocess.check_output([str(control.ZIG), "version"], text=True).strip()
    if zig_version != "0.14.1":
        raise ValueError("Zig 0.14.1 is required")
    native.PATCHES = (*native.PATCHES, (CONTROL / "server-buffer.patch").relative_to(WSS).as_posix(),
                      PATCH.relative_to(WSS).as_posix())
    started = time.monotonic()
    native.build(args)
    elapsed = time.monotonic() - started
    manifest_path = args.work / "build.json"
    manifest = json.loads(manifest_path.read_text())
    if manifest["cargo_lock_sha256"] != parent["cargo_lock_sha256"]:
        raise ValueError("the measurement-only probe changed Cargo.lock")
    shutil.copy2(args.cli, args.work / "easytier-cli")
    manifest.update(
        causal_control=parent["causal_control"],
        builder_sha256=native.digest(Path(__file__)),
        buffer_builder_sha256=native.digest(CONTROL / "build.py"),
        native_builder_sha256=native.digest(WSS / "build.py"),
        cargo_configs_sha256={str(path.resolve()): native.digest(path) for path in args.cargo_config},
        zig=zig_version,
        build_elapsed_seconds=elapsed,
        patched_websocket_sha256=native.digest(args.work / "src/easytier/src/tunnel/websocket.rs"),
        client_probe={
            "environment": SWITCH,
            "disabled": ["absent", "off"],
            "enabled": "on",
            "invalid_value": "reject before TLS",
            "prefix": "wss_client_probe=stage",
            "emission": "after successful TLS and required ECH acceptance",
            "parent_core_sha256": parent["executables"]["easytier-core"],
            "parent_manifest_sha256": native.digest(CONTROL / "build.json"),
            "duration_clock": "std::time::Instant",
            "alignment_clock": "Linux CLOCK_MONOTONIC",
            "span_fields": ["role", "local_addr", "peer_addr", "ech", "stage", "clock",
                            "start_ns", "end_ns", "elapsed_ns", "clock_valid"],
            "stages": ["ca_load", "ech_file_read", "ech_config_new", "config_build",
                       "config_total", "connect_constructor", "tls_await"],
            "nested_stages": {"config_total": ["ca_load", "ech_file_read", "ech_config_new", "config_build"]},
            "ech_off_stages": ["config_total", "connect_constructor", "tls_await"],
        },
        probe_builder_sha256=native.digest(Path(__file__)),
        patched_tls_transport_sha256=native.digest(args.work / "src/easytier/src/tunnel/tls_transport.rs"),
        patched_websocket_adapter_sha256=native.digest(args.work / "src/easytier/src/tunnel/protocol/adapters/websocket.rs"),
    )
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print(manifest_path)


if __name__ == "__main__":
    main()
