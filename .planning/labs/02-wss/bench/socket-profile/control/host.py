#!/usr/bin/env python3
"""Register an on/off buffer control with the same post-ECH native binary and TLS backend."""
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("socket_instrument", HERE.parent / "host.py")
instrument = importlib.util.module_from_spec(spec)
spec.loader.exec_module(instrument)
previous, cost, check = instrument.previous, instrument.cost, instrument.check
BASE_REG = previous.WSS / "evidence/socket-profile/registration.json"
previous.CANON = BASE_REG.parent / "control"
previous.GUEST.update({"run_lab.py": HERE / "guest.py", "socket_guest.py": HERE.parent / "guest.py"})
previous.HOST.update({"host.py": HERE / "host.py", "socket_profile_host.py": HERE.parent / "host.py"})
previous.BLOCKS = {"block1": 2026120409, "block2": 2026120410}
previous.MODES = {m: {"client_ech": True, "server_ech": True, "build": "candidate",
                     "server_write_buffer": setting} for m, setting in (("C", None), ("D", "16384"))}


def map_slot(slot):
    table = str.maketrans("BC", "CD")
    return {**slot, "mode": slot["mode"].translate(table), "id": slot["id"].translate(table),
            "order": slot["order"].translate(table)}


def inputs(args):
    reg = cost.read(BASE_REG)
    manifest = args.candidate / "build.json"
    candidate = cost.read(manifest)
    previous_candidate = reg["builds"]["candidate"]
    check.require(candidate["executables"]["easytier-core"] != previous_candidate["executables"]["easytier-core"],
                  "buffer-enabled build must be distinct from previous ECH core")
    builds = {"main": reg["builds"]["main"], "candidate": candidate}
    cost.check_builds(builds, candidate, candidate["executables"]["easytier-core"])
    check.require(all(candidate[k] == previous_candidate[k] for k in ("cargo_lock_sha256", "target", "profile",
                  "features", "source", "boringssl")), "base build, crypto inputs or features differ")
    control_patch = "bench/socket-profile/control/server-buffer.patch"
    check.require(candidate["patches_sha256"] == {**previous_candidate["patches_sha256"],
                  control_patch: cost.digest(previous.WSS / control_patch)}
                  and candidate["causal_control"]["accepted_input_core_sha256"] ==
                  previous_candidate["executables"]["easytier-core"]
                  and candidate["builder_sha256"] == cost.digest(HERE / "build.py"),
                  "control patch, builder or parent ECH binary differs")
    for role, base in (("main", args.main), ("candidate", args.candidate)):
        for name, value in builds[role]["executables"].items():
            check.require(cost.digest(base / name) == value, f"{role}/{name} SHA-256 mismatch")
    check.require(cost.digest(args.base) == reg["base_sha256"], "base guest SHA-256 changed")
    material = {b: {Path(n).name: cost.digest(args.output / "private" / b / n) for n in previous.PUBLIC}
                for b in previous.BLOCKS}
    check.require(material == reg["materials"], "public identity differs from B/C")
    if args.preflight:
        slots = {"block1": [dict(id=f"block1-profile-short-1-{position}-{mode}", block="block1",
                      kind="profile", workload="short", group=1, order="CD", mode=mode, position=position)
                      for position, mode in enumerate("CD", 1)]}
    else:
        slots = {block: [map_slot(s) for s in instrument.schedule(block)] for block in previous.BLOCKS}
    reg.update(schema=3, preflight=args.preflight, builds=builds, modes=previous.MODES, seeds=previous.BLOCKS,
               schedule=slots, sizes={"short": 262144} if args.preflight else {"bulk": 268435456},
               base_socket_registration_sha256=cost.digest(BASE_REG), control_build_sha256=cost.digest(manifest),
               guest_scripts_sha256={k: cost.digest(p) for k, p in previous.GUEST.items()},
               host_scripts_sha256={k: cost.digest(p) for k, p in previous.HOST.items()},
               switch="EASYTIER_LAB_WSS_SERVER_WRITE_BUFFER", decision_rule=DECISION,
               causal_criteria={"completed_sendto_sizes": [24, 26], "max_D_over_C_counts": 0.10,
                                "max_D_over_C_cpu_seconds_per_gib_exclusive": 1.0,
                                "required_profile_pairs": 4, "min_block_median_untraced_goodput_D_over_C": 1.05,
                                "required_blocks": 2})
    return reg


DECISION = ("Require at least 90% fewer full positive server sendto of exactly 24 or 26 bytes "
            "(requested == returned, pooled sizes) and strictly lower server CPU seconds per delivered GiB "
            "in each of the four profiled D/C pairs. Also require median paired uninstrumented goodput D/C "
            ">= 1.05 independently in both VM blocks. All registered slots must pass identity, delivery, "
            "TLS, switch and profile integrity checks. Report numbers even when the prediction fails.")


if __name__ == "__main__":
    instrument.inputs = inputs
    previous.inputs = inputs
    previous.register = instrument.register
    previous.main()
