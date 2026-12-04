#!/usr/bin/env python3
"""Register, execute and archive both original GSD 014 clean COST series for buffered WSS."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
WSS = HERE.parents[1]
sys.path.insert(0, str(HERE.parent))
import clean_cost as cost
import archive

CANON = WSS / "evidence/buffered-cost"
ADMISSION = CANON / "admission"
CORE = "5bdc9a33d9aabf0bc4670e65a20c1cda23360f8cc81d319fd3cf2e7435690294"
BUILD = WSS / "bench/socket-profile/control/build.json"
ORIGINAL = WSS / "evidence/cost-clean/registration.json"
STAGED = {**cost.STAGED, "run_lab.py": HERE / "guest.py", "cost_guest.py": HERE.parent / "bench_guest.py"}
HOST = {"host.py": HERE / "host.py", "clean_cost.py": HERE.parent / "clean_cost.py",
        "archive.py": HERE.parent / "archive.py", "run_vm.py": Path(cost.run_vm.__file__),
        "baseline_vm.py": Path(cost.run_vm.vm.__file__)}


def admission():
    source = HERE / "admission/verify.py"
    result = json.loads(subprocess.check_output([sys.executable, "-B", str(source), str(ADMISSION)], text=True))
    registration = cost.read(ADMISSION / "registration.json")
    cost.require(result == cost.read(ADMISSION / "result.json") and result["verified"] and result["accepted"]
                 and registration["candidate_core_sha256"] == result["accepted_core_sha256"] == CORE
                 and registration["candidate_build_sha256"] == cost.digest(BUILD),
                 "admission receipt differs from the accepted buffered core")
    return {"path": (ADMISSION / "result.json").relative_to(WSS).as_posix(), "result_sha256": cost.digest(ADMISSION / "result.json"),
            "archive_sha256": cost.digest(ADMISSION / "raw.tar.gz"), "registration_sha256": cost.digest(ADMISSION / "registration.json"),
            "core_sha256": CORE}


def registration(args):
    base = cost.read(ORIGINAL)
    candidate = cost.read(BUILD)
    builds = {"main": cost.read(cost.BASELINE), "candidate": candidate}
    cost.check_builds(builds, candidate, CORE)
    for role, directory in (("main", args.main), ("candidate", args.candidate)):
        for app, sha in builds[role]["executables"].items():
            cost.require(cost.digest(directory / app) == sha, f"changed {role}/{app}")
    cost.require(cost.digest(args.base) == base["base_sha256"] and base["seeds"] == cost.SEEDS, "VM image or seeds changed")
    schedule = {series: {work: cost.planned_order(series, work) for work in workloads}
                for series, workloads in cost.COUNTS.items()}
    cost.require(schedule == base["schedule"], "previous trial order changed")
    return {"schema": 1, "scope": "native clean WSS cost with an admitted 16384-byte server buffer",
            "builds": builds, "base_sha256": base["base_sha256"], "accepted_core_sha256": CORE,
            "seeds": cost.SEEDS, "schedule": schedule,
            "guest_scripts_sha256": {k: cost.digest(v) for k, v in STAGED.items()},
            "host_scripts_sha256": {k: cost.digest(v) for k, v in HOST.items()},
            "original_registration_sha256": cost.digest(ORIGINAL), "candidate_build_sha256": cost.digest(BUILD),
            "admission": admission(), "limits": cost.clean_verify.LIMITS, "counts": cost.COUNTS,
            "sizes_bytes_per_direction": {"short": 262144, "bulk": 268435456}, "vcpus": 4,
            "ram_mib": 4096, "external_nic": False, "mtu": 1280, "tun": "dpitun",
            "minimum_scratch_bytes": cost.SCRATCH_MIN_BYTES, "server_buffer_variable": "EASYTIER_LAB_WSS_SERVER_WRITE_BUFFER",
            "modes": {"main": {"client_ech": False, "server_ech": False, "server_buffer": None},
                      "candidate": {"client_ech": True, "server_ech": True, "server_buffer": "16384"}},
            "pair_identity": "Fresh pinned Noise key and network secret per adjacent pair, shared across both arms"}


def register(args):
    data = registration(args)
    args.output.mkdir(mode=0o700, parents=True, exist_ok=True)
    cost.write(CANON / "registration.json", data)
    shutil.copyfile(CANON / "registration.json", args.output / "registration.json")
    print(cost.digest(CANON / "registration.json"), flush=True)


def run(args):
    data = registration(args)
    cost.require(data == cost.read(CANON / "registration.json") == cost.read(args.output / "registration.json"),
                 "preregistered inputs changed")
    cost.STAGED = STAGED
    cost.prepare = lambda unused: data
    args.candidate_provenance = BUILD
    args.accepted_core_sha256 = CORE
    cost.execute(args)


def pack(args):
    archive.CANONICAL = CANON
    destination = CANON / (args.partial or "accepted")
    cost.require(not destination.exists(), "archive already exists")
    archive.pack(args.output, destination, bool(args.partial))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    for name in ("register", "run", "pack"):
        group.add_argument("--" + name, action="store_true")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--base", type=Path)
    parser.add_argument("--main", type=Path)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--series", choices=cost.COUNTS, help="execute a single registered series")
    parser.add_argument("--host-timeout", type=int, default=5400)
    parser.add_argument("--partial", help="preserve an incomplete attempt under a separate name")
    opts = parser.parse_args()
    if not opts.pack and not all((opts.base, opts.main, opts.candidate)):
        parser.error("--base, --main and --candidate required")
    (pack if opts.pack else run if opts.run else register)(opts)
