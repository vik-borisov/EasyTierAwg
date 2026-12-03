#!/usr/bin/env python3
"""Extend GSD 007's real Linux TUN fixture across outer IPv4 and IPv6."""

import argparse
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import platform
import secrets
import signal
import tempfile
import uuid

import dpi0_lab as lab


ORIGINAL_UAPI = lab.uapi
ORIGINAL_CONFIG = lab.write_core_config
PROFILE = "matched"
FAMILY = "ipv4"
OUTERS = {"ipv4": ("192.0.2.1", "192.0.2.2"),
          "ipv6": ("2001:db8:16::1", "2001:db8:16::2")}


@contextmanager
def isolated_link():
    token = uuid.uuid4().hex[:8]
    names = (f"awg016-{token}-a", f"awg016-{token}-b")
    interfaces = (f"awgr{token}", f"awgg{token}")
    created = []
    try:
        for ns in names:
            lab.command("ip", "netns", "add", ns)
            created.append(ns)
        lab.command("ip", "-n", names[0], "link", "add", "underlay", "type", "veth",
                    "peer", "name", "underlay", "netns", names[1])
        for index, ns in enumerate(names):
            lab.command("ip", "-n", ns, "link", "set", "underlay", "mtu", "1280", "up")
            if FAMILY == "ipv6":
                lab.command("ip", "-n", ns, "-6", "addr", "add", f"{lab.OUTER[index]}/64",
                            "dev", "underlay", "nodad")
            else:
                lab.command("ip", "-n", ns, "addr", "add", f"{lab.OUTER[index]}/30", "dev", "underlay")
            lab.command("ip", "-n", ns, "link", "set", "lo", "up")
            for flag in ("-4", "-6"):
                lab.require(not lab.command("ip", "-n", ns, flag, "route", "show", "default").stdout.strip(),
                            "unexpected default route")
        yield names, interfaces
    finally:
        for ns in reversed(created):
            lab.command("ip", "netns", "delete", ns)


@contextmanager
def capture(names, output, label):
    processes = []
    try:
        for side, ns in zip(("a", "b"), names, strict=True):
            pcap = output / f"{label}-{side}.pcap"
            log = pcap.with_suffix(".tcpdump.log")
            protocol = "ip6" if FAMILY == "ipv6" else "ip"
            process = lab.start(ns, log, "tcpdump", "--immediate-mode", "-nn", "-U", "-i", "underlay",
                                "-s", "8192", "-c", "128", "-Z", "root", "-w", pcap,
                                f"{protocol} and host {lab.OUTER[0]} and host {lab.OUTER[1]}")
            processes.append((process, log))
            lab.require(lab.wait_for(lambda: b"listening on" in log.read_bytes(), 5, (process,)),
                        "capture did not start")
        yield
    finally:
        for process, _ in processes:
            lab.stop(process, signal.SIGINT)
    for process, log in processes:
        lab.require(process.returncode == 0 and b"0 packets dropped by kernel" in log.read_bytes(),
                    f"capture failure {log.name}")


def uapi(path, action, settings=()):
    entries = list(settings)
    if action == "set":
        if FAMILY == "ipv6":
            entries = [line.replace("endpoint=2001:db8:16::1:", "endpoint=[2001:db8:16::1]:")
                       .replace("endpoint=2001:db8:16::2:", "endpoint=[2001:db8:16::2]:")
                       for line in entries]
        if PROFILE == "junk":
            entries = [{"jc=0": "jc=3", "jmin=0": "jmin=32", "jmax=0": "jmax=64"}.get(line, line)
                       for line in entries]
        if PROFILE == "wrong-h1" and "awgr" in path.name:
            entries = ["h1=12345-12350" if line.startswith("h1=") else line for line in entries]
    return ORIGINAL_UAPI(path, action, entries)


def write_core_config(*args):
    path = ORIGINAL_CONFIG(*args)
    if FAMILY == "ipv6":
        path.write_text(path.read_text().replace("awg://2001:db8:16::2:", "awg://[2001:db8:16::2]:"))
    return path


def negative_pair(options, output, label, mode, state):
    global PROFILE
    with isolated_link() as (names, interfaces), tempfile.TemporaryDirectory(prefix="awg016-negative-") as temp:
        directory = Path(temp)
        first, second = lab.keypair(directory, "rust"), lab.keypair(directory, "go")
        header_key = secrets.token_bytes(32)
        rust = lab.start(names[0], directory / "rust.log", options.core, interfaces[0], "plain")
        try:
            go, go_socket = lab.start_go(options, names[1], interfaces[1], directory)
            try:
                rust_socket = Path("/var/run/wireguard") / f"{interfaces[0]}.sock"
                lab.require(lab.wait_for(lambda: rust_socket.is_socket(), 6, (rust,)), "Rust UAPI startup")
                for index in range(2):
                    lab.add_tun_addresses(names[index], interfaces[index], index)
                state["tuns"] = [lab.require_tun(names[i], interfaces[i], i) for i in range(2)]
                with capture(names, output, label):
                    remote = lab.keypair(directory, "wrong-peer")[1] if mode == "wrong-key" else second[1]
                    lab.configure(rust_socket, first[0], remote, 0, header_key, fast=False)
                    lab.configure(go_socket, second[0], first[1], 1, header_key, fast=False)
                    state["failed_probes"] = [lab.ping(names, interfaces, side) for side in range(2)]
                    state["failed_handshake_ns"] = lab.handshake(go_socket)
                    lab.require(not any(row["delivered"] for row in state["failed_probes"]),
                                "mismatched profile delivered traffic")
                    lab.require(state["failed_handshake_ns"] == 0, "mismatch completed handshake")
                    PROFILE = "matched"
                    lab.configure(rust_socket, first[0], second[1], 0, header_key, fast=False)
                    lab.configure(go_socket, second[0], first[1], 1, header_key, fast=False)
                    state["recovery"] = lab.transfer(names, f"{label}-recovery", options.seed, directory)
                    state["recovered_handshake_ns"] = lab.handshake(go_socket)
                    lab.require(state["recovered_handshake_ns"] > 0, "correct profile did not recover")
            finally:
                lab.stop(go)
        finally:
            lab.stop(rust)


def main():
    global FAMILY, PROFILE
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--easytier-core", type=Path, default=Path("https-edge"))
    parser.add_argument("--easytier-cli", type=Path, default=Path("endpoint-ech"))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=20261203)
    parser.add_argument("--trials", type=int, default=1)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--blocked-seconds", type=float)
    options = parser.parse_args()
    lab.require(platform.system() == "Linux" and Path("/dev/net/tun").exists(), "requires Linux TUN")
    lab.require(options.trials == options.workers == 1, "functional sequential matrix")
    for name in ("core", "cli", "easytier_core", "easytier_cli"):
        setattr(options, name, getattr(options, name).resolve(strict=True))
    output = options.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    lab.isolated_link, lab.capture, lab.uapi, lab.write_core_config = isolated_link, capture, uapi, write_core_config
    manifest = {"schema": 1, "kernel": platform.release(), "architecture": platform.machine(),
                "seed": options.seed, "outer_mtu": lab.MTU, "tun_mtu": lab.MTU, "size": lab.SIZE,
                "outer_families": OUTERS, "binaries": {name: lab.sha256(getattr(options, name))
                for name in ("core", "cli", "easytier_core", "easytier_cli")},
                "fixture_sha256": lab.sha256(Path(lab.__file__)), "runner_sha256": lab.sha256(Path(__file__)),
                "capture_limit_packets_per_side": 128, "capture_snaplen": 8192}
    (output / "lab-manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    arms = [(lab.stock_pair, "stock-matched", "plain", {}, "matched"),
            (lab.stock_pair, "stock-matched-nohp", "plain", {"protected": False}, "matched"),
            (lab.stock_pair, "stock-imit-rust-first", "quic", {"first_side": 0}, "matched"),
            (lab.stock_pair, "stock-imit-go-first", "quic", {"first_side": 1}, "matched"),
            (lab.stock_pair, "stock-imit-nohp-rust-first", "quic", {"first_side": 0, "protected": False}, "matched"),
            (lab.stock_pair, "stock-imit-nohp-go-first", "quic", {"first_side": 1, "protected": False}, "matched"),
            (lab.product_pair, "easytier-matched", "none", {}, "matched"),
            (lab.product_pair, "easytier-quic-imitation", "quic", {}, "matched"),
            (lab.stock_pair, "stock-junk", "plain", {}, "junk"),
            (negative_pair, "wrong-key", "wrong-key", {}, "matched"),
            (negative_pair, "wrong-h1", "wrong-h1", {}, "wrong-h1")]
    summary = {}
    for family in OUTERS:
        FAMILY, lab.OUTER = family, OUTERS[family]
        for arm, name, mode, kwargs, profile in arms:
            PROFILE = profile
            label = f"{family}-{name}"
            state = {"family": family, "profile": profile, "scenario": name}
            summary[label] = state
            # Keep the original label inside stock_pair so its rekey/MTU path executes.
            directory = output / label
            directory.mkdir()
            try:
                arm(options, directory, name, mode, state, **kwargs)
                state["status"] = "passed"
            except Exception as error:
                state["status"], state["error"] = "error", str(error)
            print(f"DPI0 awg016 {label} {state['status']} {state.get('error', '')}", flush=True)
            (output / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    return 0 if all(row["status"] == "passed" for row in summary.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
