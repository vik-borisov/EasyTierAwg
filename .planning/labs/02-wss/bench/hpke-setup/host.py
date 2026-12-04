#!/usr/bin/env python3
"""Register the native clock pilot and two independent HPKE setup blocks on clean ARM64 guests."""
import importlib.util
import json
from pathlib import Path
import random
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
PRIOR_DRIVER = HERE.parent / "tls-constructor"
spec = importlib.util.spec_from_file_location("prior_constructor_driver", PRIOR_DRIVER / "host.py")
previous = importlib.util.module_from_spec(spec)
spec.loader.exec_module(previous)
vm, cost, check = previous.vm, previous.cost, previous.check
REFERENCE = previous.CANON
CANON = previous.WSS / "evidence/hpke-setup"
SEEDS = {"block1": 2026120418, "block2": 2026120419}
PILOT_SEED = 2026120420
SOURCES = {**previous.SOURCES, "constructor_guest.py": PRIOR_DRIVER / "guest.py", "run_lab.py": HERE / "guest.py"}
HOST = {**previous.HOST, "constructor_host.py": PRIOR_DRIVER / "host.py", "host.py": HERE / "host.py"}
MODES = previous.MODES
REFERENCE_DIGESTS = {"registration.json": "923e6fa1b1fe967071786351461f75ed5e620fa4464fedd5bd8f2038a12205b6",
                     "raw.tar.gz": "864927db1d53cdbb2a85deabc07b89e10875f9fd16f6f01a0eabb6a424a59a41",
                     "result.json": "72e6b33ce9858dae2179d09e698d2269e95a854cbc4563a75b14ebf378bab033"}
CLOCK_RULES = {"phases": ["before", "after"], "fast_pairs_per_phase": 128, "compute_per_phase": 8, "sleep_per_phase": 8,
               "control_interval_ns": 100000000, "resolution_multiplier": 2, "max_tolerance_ns_exclusive": 1000000,
               "compute_min_median_cpu_share_lower": 0.9, "sleep_max_median_cpu_share_upper": 0.1,
               "tolerance_formula": "max(2 * (resolution_mono + resolution_cpu), 0, maximum CPU - wall_high "
                                    "among the independent compute controls in both calibration windows)",
               "main_tolerance": "max(pilot_tolerance_ns, block_tolerance_ns)",
               "wall_bounds": "max(0, end.before - start.after), end.after - start.before",
               "cpu_bounds": "max(0, cpu_delta - tolerance), cpu_delta + tolerance",
               "cpu_gate": "same native TID, all clock reads valid, monotonic boundaries in order, and "
                           "0 <= cpu_delta <= wall_high + tolerance",
               "outside_cpu_bounds": "max(0, wall_low - cpu_high), max(0, wall_high - cpu_low)"}
RULES = {**previous.RULES, "pilot_groups": 4, "groups_per_block": 8,
         "residuals": "Subtract disjoint child uppers from parent lower, child lowers from parent upper; "
                      "clip below zero. Reject a slot if child lower sum exceeds parent upper. Attribute "
                      "elapsed time only to the actual measured calls.",
         "shares": "gap_hi=max(hi_off,hi_on); gap_lo=min(lo_off,lo_on). Compare only disjoint contributions, "
                   "including all residuals; eligibility requires a common leaf or exclusive parent portion."}
TREE = {"constructor": "root", "hello_input": "constructor", "initial_key_share": "constructor",
        "ech_state": "constructor", "hpke_setup": "ech_state", "hpke_info": "hpke_setup",
        "hpke_public_clone": "hpke_setup", "setup_sealer": "hpke_setup", "sealer_new": "setup_sealer",
        "encap": "sealer_new", "keygen": "encap", "public_key": "encap", "kem_context": "encap",
        "agree": "encap", "extract_expand": "agree", "encap_result": "encap", "key_schedule": "sealer_new",
        "emit_client_hello": "constructor", "ech_hello": "emit_client_hello", "hpke_seal": "ech_hello"}


def schedule(block, pilot=False):
    cells = [("A", False), ("D", False), ("A", True), ("D", True)]
    indices = ((0, 1, 3, 2), (1, 2, 0, 3), (2, 3, 1, 0), (3, 0, 2, 1))
    orders = list(indices) * (1 if pilot else 2)
    random.Random(PILOT_SEED if pilot else SEEDS[block]).shuffle(orders)
    slots = []
    for group, order in enumerate(orders, 1):
        desc = ",".join(cells[i][0] + ("-on" if cells[i][1] else "-off") for i in order)
        for position, i in enumerate(order, 1):
            mode, probe = cells[i]
            slot_id = f"{block}-hpke-{group:02d}-{position}-{mode}-{'on' if probe else 'off'}"
            slots.append(dict(id=slot_id, block=block, kind="probe", workload="short", group=group, order=desc,
                              mode=mode, position=position, probe=probe, readiness="fast", instrumented=True))
    return slots


def prior_result():
    computed = json.loads(subprocess.check_output([sys.executable, "-B", str(PRIOR_DRIVER / "verify.py"),
                                                  str(REFERENCE)], text=True))
    failures = computed["descriptive_only"]["block1"]["cpu_bound_failures"]
    check.require(computed == cost.read(REFERENCE / "result.json") and computed["decision"] == "inconclusive"
                  and computed["slots_delivered"] == 64 and computed["slots_verified"] == 61
                  and computed["calibration"]["block1"]["applied_tolerance_ns"] == 708
                  and sorted(x["overrun_ns"] for x in failures if x["stage"] == "hpke_setup") == [833, 874, 874],
                  "previous diagnostic did not reproduce its recorded clock exceptions")


def pilot_receipt():
    folder = CANON / "pilot"
    result = cost.read(folder / "result.json")
    receipt = {key: cost.digest(folder / name) for key, name in (("registration_sha256", "registration.json"),
               ("archive_sha256", "raw.tar.gz"), ("result_sha256", "result.json"))}
    check.require(result["eligible"] is True and result["decision"] == "eligible"
                  and result["slots_verified"] == result["registered_slots"] == 16,
                  "all 16 pilot timings must pass before main registration")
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
                  all(build[k] == parent[k] for k in ("source", "profile", "target", "features")) and
                  build["executables"]["easytier-cli"] == parent["executables"]["easytier-cli"] and
                  build["executables"]["easytier-core"] != parent["executables"]["easytier-core"] and
                  build["parent_core_sha256"] == parent["executables"]["easytier-core"] and
                  build["parent_manifest_sha256"] == prior["build_receipt_sha256"],
                  "HPKE probe build receipt or lineage differs")
    for directory in (args.main, args.candidate):
        for name, digest in build["executables"].items():
            check.require(cost.digest(directory / name) == digest, "all roles require the same registered ELF and CLI")
    helper = args.candidate / "clock-calibration"
    helper_hash = cost.digest(helper)
    check.require(helper_hash == build["clock_calibration"]["sha256"], "native calibration helper differs")
    vm.GUEST = {**SOURCES, helper.name: helper}
    materials = {b: {Path(n).name: cost.digest(args.output / "private" / b / n) for n in vm.PUBLIC} for b in SEEDS}
    check.require(materials == prior["materials"] and materials["block1"] != materials["block2"],
                  "the two pinned laboratory identities must remain distinct")
    pilot = args.preflight
    blocks = {"block1": PILOT_SEED} if pilot else SEEDS
    return {**{k: prior[k] for k in ("base_sha256", "vcpus", "ram_mib", "external_nic", "mtu", "tun",
            "inner_name", "outer_name", "minimum_scratch_bytes", "strict", "peer_pin", "sizes", "poll_interval_ms")},
            "schema": 1, "preflight": pilot, "pilot": None if pilot else pilot_receipt(),
            "materials": materials, "prior_constructor_sha256": REFERENCE_DIGESTS, "seeds": blocks,
            "builds": {"main": build, "candidate": build}, "build_receipt_sha256": cost.digest(receipt),
            "modes": MODES, "analysis_rules": RULES, "clock_rules": CLOCK_RULES, "probe": prior["probe"],
            "hpke_probe": {"environment": "EASYTIER_LAB_WSS_TLS_CONSTRUCTOR_PROBE", "enabled": "on",
                "disabled": None, "scope": "client only; switched together with the original client setup probe",
                "helper": helper.name, "helper_sha256": helper_hash, "marker": "wss_hpke_setup_probe=stage",
                "clock": "CLOCK_MONOTONIC", "cpu_clock": "CLOCK_THREAD_CPUTIME_ID", "stage_parents": TREE},
            "guest_scripts_sha256": {n: cost.digest(p) for n, p in vm.GUEST.items()},
            "host_scripts_sha256": {n: cost.digest(p) for n, p in HOST.items()},
            "schedule": {b: schedule(b, pilot) for b in blocks}}


def register(args):
    reg = vm.CANON / "registration.json"
    check.require(not reg.exists(), "registration already exists")
    check.require(vm.CANON.resolve() == (CANON / "pilot" if args.preflight else CANON).resolve(),
                  "use the canonical pilot or main evidence directory")
    if args.preflight:
        prior_result()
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
