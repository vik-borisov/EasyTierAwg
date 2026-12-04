#!/usr/bin/env python3
"""Register, collect and archive the TLS constructor pilot and two isolated ARM64 blocks."""
import importlib.util
import json
from pathlib import Path
import random
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
PRIOR_DRIVER = HERE.parent / "first-byte/client-probe"
spec = importlib.util.spec_from_file_location("outer_client_probe_driver", PRIOR_DRIVER / "host.py")
previous = importlib.util.module_from_spec(spec)
spec.loader.exec_module(previous)
vm, cost, check = previous.vm, previous.cost, previous.check
WSS = previous.original.WSS
REFERENCE = previous.CANON
CANON = WSS / "evidence/tls-constructor"
SEEDS = {"block1": 2026120415, "block2": 2026120416}
PILOT_SEED = 2026120417
SOURCES = {**previous.SOURCES, "client_probe_guest.py": PRIOR_DRIVER / "guest.py", "run_lab.py": HERE / "guest.py"}
HOST = {**previous.HOST, "client_probe_host.py": PRIOR_DRIVER / "host.py", "host.py": HERE / "host.py"}
MODES = previous.MODES
REFERENCE_DIGESTS = {"registration.json": "e505e4be06fb87d220ec75fdcdf7c198ef365d0a59b657102066debef8e11ec2",
                     "raw.tar.gz": "3e90aca9dc0e9aeda9b6586ea934c09d09d0640a1b7f8ff68164c73cf58a7f7e",
                     "result.json": "c3e90457f902953fcf17c1f70355bad48872cf7fc5c7729677c6afd58557bd77"}
CLOCK_RULES = {"samples_per_phase": 128, "phases": ["before", "after"], "resolution_multiplier": 10,
               "bracket_percentile": 0.99, "tolerance_formula": "max(10*max(both resolutions), nearest-rank "
               "p99 of pooled monotonic brackets end_ns-start_ns on a single TID)",
               "max_tolerance_ns_exclusive": 1000000, "main_tolerance": "max(pilot_tolerance_ns, block_tolerance_ns)",
               "max_absolute_trace_interaction_ms_exclusive": 10}
RULES = {**previous.RULES, "groups_per_block": 8, "timing": "Report elapsed monotonic time and thread CPU separately, "
         "including the parent outside its children. Treat their difference as outside-CPU time without assigning "
         "a cause. All 64 slots, both blocks and the same qualifying operation are required for identification."}
TREE = {"constructor": "root", "hello_input": "constructor", "initial_key_share": "constructor",
        "ech_state": "constructor", "hpke_setup": "ech_state", "emit_client_hello": "constructor",
        "ech_hello": "emit_client_hello", "hpke_seal": "ech_hello"}


def schedule(block, pilot=False):
    cells = [("A", False), ("D", False), ("A", True), ("D", True)]
    indices = ((0, 1, 3, 2), (1, 2, 0, 3), (2, 3, 1, 0), (3, 0, 2, 1))
    orders = list(indices) * (1 if pilot else 2)
    random.Random(PILOT_SEED if pilot else SEEDS[block]).shuffle(orders)
    slots = []
    for group, order in enumerate(orders[:1] if pilot else orders, 1):
        desc = ",".join(cells[i][0] + ("-on" if cells[i][1] else "-off") for i in order)
        for position, i in enumerate(order, 1):
            mode, probe = cells[i]
            slot_id = f"{block}-constructor-{group:02d}-{position}-{mode}-{'on' if probe else 'off'}"
            slots.append(dict(id=slot_id, block=block, kind="probe", workload="short", group=group, order=desc,
                              mode=mode, position=position, probe=probe, readiness="fast", instrumented=True))
    return slots


def pilot_receipt():
    folder = CANON / "pilot"
    result = cost.read(folder / "result.json")
    receipt = {key: cost.digest(folder / name) for key, name in (("registration_sha256", "registration.json"),
               ("archive_sha256", "raw.tar.gz"), ("result_sha256", "result.json"))}
    check.require(result["eligible"] is True and result["decision"] == "eligible" and result["registered_slots"] == 4,
                  "the published pilot did not qualify")
    check.require(all(result[key] == receipt[key] for key in ("registration_sha256", "archive_sha256"))
                  and 0 < result["tolerance_ns"] < CLOCK_RULES["max_tolerance_ns_exclusive"], "invalid pilot receipt")
    return {**receipt, "tolerance_ns": result["tolerance_ns"]}


def inputs(args):
    prior = cost.read(REFERENCE / "registration.json")
    for name, digest in REFERENCE_DIGESTS.items():
        check.require(cost.digest(REFERENCE / name) == digest, f"source observation changed: {name}")
    check.require(cost.digest(args.base) == prior["base_sha256"], "base guest differs")
    receipt = args.candidate / "build.json"
    build = cost.read(receipt)
    parent = prior["builds"]["candidate"]
    check.require(cost.digest(receipt) == cost.digest(HERE / "instrument/build.json") and
                  all(build[k] == parent[k] for k in ("source", "profile", "target")) and
                  build["executables"]["easytier-cli"] == parent["executables"]["easytier-cli"] and
                  build["executables"]["easytier-core"] != parent["executables"]["easytier-core"],
                  "inner probe build receipt, source or executables differ")
    check.require(build["parent_core_sha256"] == parent["executables"]["easytier-core"] and
                  build["parent_manifest_sha256"] == prior["build_receipt_sha256"] and
                  build["cargo_lock_parent_sha256"] == parent["cargo_lock_sha256"] and
                  build["rustls_override"]["version"] == "0.23.46" and
                  {name: desc["parent"] for name, desc in build["tls_constructor_probe"]["stages"].items()} == TREE,
                  "pinned parent, Rustls or instrumented stage tree differs")
    for name, digest in build["instrument_sources_sha256"].items():
        check.require(cost.digest(HERE / "instrument" / name) == digest, f"instrumentation source differs: {name}")
    for directory in (args.main, args.candidate):
        for name, digest in build["executables"].items():
            check.require(cost.digest(directory / name) == digest, "all roles require the same registered ELF and CLI")
    materials = {b: {Path(n).name: cost.digest(args.output / "private" / b / n) for n in vm.PUBLIC} for b in SEEDS}
    check.require(materials == prior["materials"] and materials["block1"] != materials["block2"],
                  "lab identities must match the pinned independent blocks")
    pilot = args.preflight
    blocks = {"block1": PILOT_SEED} if pilot else SEEDS
    return {**{k: prior[k] for k in ("base_sha256", "vcpus", "ram_mib", "external_nic", "mtu", "tun",
            "inner_name", "outer_name", "minimum_scratch_bytes", "strict", "peer_pin", "sizes", "poll_interval_ms")},
            "schema": 1, "preflight": pilot, "pilot": None if pilot else pilot_receipt(),
            "materials": materials, "prior_client_probe_sha256": REFERENCE_DIGESTS, "seeds": blocks,
            "builds": {"main": build, "candidate": build}, "build_receipt_sha256": cost.digest(receipt),
            "modes": MODES, "analysis_rules": RULES, "clock_rules": CLOCK_RULES, "probe": prior["probe"],
            "constructor_probe": {"environment": "EASYTIER_LAB_WSS_TLS_CONSTRUCTOR_PROBE", "enabled": "on",
                "disabled": None, "scope": "client only; switched together with the original client setup probe",
                "marker": "wss_tls_constructor_probe=stage", "clock": "CLOCK_MONOTONIC",
                "cpu_clock": "CLOCK_THREAD_CPUTIME_ID", "stage_parents": TREE},
            "guest_scripts_sha256": {n: cost.digest(p) for n, p in SOURCES.items()},
            "host_scripts_sha256": {n: cost.digest(p) for n, p in HOST.items()},
            "schedule": {b: schedule(b, pilot) for b in blocks}}


def register(args):
    reg = vm.CANON / "registration.json"
    check.require(not reg.exists(), "registration already exists")
    check.require(vm.CANON.resolve() == (CANON / "pilot" if args.preflight else CANON).resolve(),
                  "use the canonical pilot or main evidence directory")
    if args.preflight:
        computed = json.loads(subprocess.check_output([sys.executable, "-B", str(PRIOR_DRIVER / "verify.py"),
                                                       str(REFERENCE)], text=True))
        check.require(computed == cost.read(REFERENCE / "result.json") and computed["stage"] == "connect_constructor"
                      and computed["slots_verified"] == 32, "previous diagnosis could not be reproduced")
    args.output.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not (args.output / "private").exists():
        shutil.copytree(args.reuse_private, args.output / "private")
    new = inputs(args)
    vm.CANON.mkdir(parents=True, exist_ok=True)
    cost.write(reg, new)
    shutil.copyfile(reg, args.output / "registration.json")
    print(cost.digest(reg), flush=True)


vm.GUEST, vm.HOST, vm.BLOCKS, vm.CANON = SOURCES, HOST, SEEDS, CANON
vm.inputs, vm.register = inputs, register
if __name__ == "__main__":
    vm.main()
