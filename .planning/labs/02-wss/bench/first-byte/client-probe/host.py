#!/usr/bin/env python3
"""Register two NIC-less WSS blocks comparing ordinary strict TLS and required ECH on one ELF."""
import importlib.util
from pathlib import Path
import random
import shutil

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("original_first_byte_driver", HERE.parent / "host.py")
original = importlib.util.module_from_spec(spec)
spec.loader.exec_module(original)
vm, cost, check = original.vm, original.cost, original.check
PREVIOUS = original.CANON
CANON = PREVIOUS / "client-probe"
SEEDS = {"block1": 2026120413, "block2": 2026120414}
SOURCES = {**original.SOURCES, "original_first_byte_guest.py": HERE.parent / "guest.py",
           "run_lab.py": HERE / "guest.py"}
HOST = {**original.HOST, "original_first_byte_host.py": HERE.parent / "host.py", "host.py": HERE / "host.py"}
MODES = {"A": {"client_ech": False, "server_ech": False, "build": "candidate", "server_write_buffer": None},
         "D": {"client_ech": True, "server_ech": True, "build": "candidate", "server_write_buffer": "16384"}}
RULES = {"groups_per_block": 4, "min_untraced_paired_gap_ms_exclusive": 50,
         "max_absolute_trace_interaction_ms_exclusive": 10, "min_stage_excess_ms": 50,
         "min_explained_share": 0.75, "max_disjoint_competitor_share_exclusive": 0.25,
         "primary": "Within each block, median across adjacent four-condition groups of D minus A, "
                    "from the final TCP ACK to the first complete ClientHello on the delivered socket. "
                    "Compute separately with the client trace enabled and disabled.",
         "attribution": "Require reproducible excess without tracing and small change of that paired excess with "
                        "tracing in both VMs. Attribute to the narrowest measured pre-ClientHello operation whose "
                        "paired excess reaches both thresholds in both VMs; each disjoint competitor must "
                        "remain below its share cutoff. Do not double count nested stages or infer finer causes."}


def schedule(block):
    cells = [("A", False), ("D", False), ("A", True), ("D", True)]
    # This balanced Latin square contains every ordered adjacency exactly once.
    indices = ((0, 1, 3, 2), (1, 2, 0, 3), (2, 3, 1, 0), (3, 0, 2, 1))
    orders = [[cells[i] for i in row] for row in indices]
    random.Random(SEEDS[block]).shuffle(orders)
    slots = []
    for group, order in enumerate(orders, 1):
        desc = ",".join(mode + ("-on" if traced else "-off") for mode, traced in order)
        for position, (mode, traced) in enumerate(order, 1):
            slot_id = f"{block}-probe-{group:02d}-{position}-{mode}-{'on' if traced else 'off'}"
            slots.append(dict(id=slot_id, block=block, kind="probe", workload="short", group=group,
                              order=desc, mode=mode, position=position, probe=traced,
                              readiness="fast", instrumented=True))
    return slots


def inputs(args):
    previous = cost.read(PREVIOUS / "registration.json")
    expected_previous = {"raw.tar.gz": "8682e37ded32ae3d07cf91aef75e7a58a72acc5a34f3008e565609420ed0a786",
                         "result.json": "c9e7fdeeaf956e4a3cb86e154c6cde9d6cc8a8575b5bbc5c181c4b3537a5c04d"}
    for name, digest in expected_previous.items():
        check.require(cost.digest(PREVIOUS / name) == digest, f"source observation changed: {name}")
    check.require(cost.digest(args.base) == previous["base_sha256"], "base guest differs")
    receipt = args.candidate / "build.json"
    build = cost.read(receipt)
    check.require(cost.digest(receipt) == cost.digest(HERE / "build.json"), "published and local build receipts differ")
    check.require(build["source"] == previous["builds"]["candidate"]["source"] and
                  build["target"] == "aarch64-unknown-linux-musl" and build["profile"] == "release" and
                  build["executables"]["easytier-cli"] == previous["builds"]["candidate"]["executables"]["easytier-cli"],
                  "probe source revision, target, profile or CLI differs")
    check.require(set(build["patches_sha256"].items()) > set(previous["builds"]["candidate"]["patches_sha256"].items()),
                  "probe does not extend the recorded buffered candidate")
    for name, digest in build["patches_sha256"].items():
        check.require(cost.digest(original.WSS / name) == digest, f"recorded patch changed: {name}")
    for directory in (args.main, args.candidate):
        for name, digest in build["executables"].items():
            check.require(cost.digest(directory / name) == digest, "both packaged roles must use the same probe ELF/CLI")
    materials = {b: {Path(n).name: cost.digest(args.output / "private" / b / n) for n in vm.PUBLIC} for b in SEEDS}
    check.require(materials == previous["materials"], "laboratory identity changed")
    return {**{k: previous[k] for k in ("base_sha256", "vcpus", "ram_mib", "external_nic", "mtu", "tun",
            "inner_name", "outer_name", "minimum_scratch_bytes", "strict", "peer_pin", "sizes", "poll_interval_ms")},
            "schema": 1, "materials": materials, "prior_first_byte_sha256": expected_previous,
            "builds": {"main": build, "candidate": build}, "build_receipt_sha256": cost.digest(receipt),
            "seeds": SEEDS, "modes": MODES, "analysis_rules": RULES,
            "probe": {"environment": "EASYTIER_LAB_WSS_CLIENT_SETUP_PROBE", "enabled": "on", "disabled": None,
                      "scope": "client only", "marker": "wss_client_probe=stage", "clock": "CLOCK_MONOTONIC",
                      "elapsed_clock": "std::time::Instant", "outer_stages": ["config_total", "connect_constructor", "tls_await"],
                      "ech_config_substages": ["ca_load", "ech_file_read", "ech_config_new", "config_build"]},
            "guest_scripts_sha256": {n: cost.digest(p) for n, p in SOURCES.items()},
            "host_scripts_sha256": {n: cost.digest(p) for n, p in HOST.items()},
            "schedule": {b: schedule(b) for b in SEEDS}}


def register(args):
    reg = vm.CANON / "registration.json"
    check.require(not reg.exists() and not args.preflight, "use a fresh directory for the two-block registration")
    args.output.mkdir(mode=0o700, parents=True, exist_ok=True)
    vm.CANON.mkdir(parents=True, exist_ok=True)
    if not (args.output / "private").exists():
        shutil.copytree(args.reuse_private, args.output / "private")
    cost.write(reg, inputs(args))
    shutil.copyfile(reg, args.output / "registration.json")
    print(cost.digest(reg), flush=True)


vm.GUEST, vm.HOST, vm.BLOCKS, vm.CANON = SOURCES, HOST, SEEDS, CANON
vm.inputs, vm.register = inputs, register
if __name__ == "__main__":
    vm.main()
