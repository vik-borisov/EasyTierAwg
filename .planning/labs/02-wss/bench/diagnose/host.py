#!/usr/bin/env python3
"""Register, execute and package paired WSS diagnostics on two isolated ARM64 guests."""
import argparse
from itertools import permutations
import json
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import uuid

HERE = Path(__file__).resolve().parent
WSS = HERE.parents[1]
sys.path.insert(0, str(HERE.parent))
import clean_cost as cost
sys.path.insert(0, str(WSS.parent / "01-dpi"))
import check

VM = cost.run_vm.vm
CANON = WSS / "evidence/cost-diagnosis"
GUEST = {**cost.run_vm.SCRIPTS, "run_lab.py": HERE / "guest.py",
         "historic_lab.py": cost.GSD013 / "run_lab.py", "proc_profile.py": HERE / "proc_profile.py",
         "runner.sh": HERE / "runner.sh"}
HOST = {"host.py": HERE / "host.py", "material.py": HERE / "material.py",
        "baseline_vm.py": Path(VM.__file__), "historic_vm.py": Path(cost.run_vm.__file__),
        "clean_cost.py": HERE.parent / "clean_cost.py", "ech_material.py": WSS / "guest/ech_material.py"}
PUBLIC = ("ca.pem", "leaf.pem", "noise-public", "ech/ech-config.bin", "ech/ech-config-list.bin")
BLOCKS = {"block1": 2026120405, "block2": 2026120406}
MODES = {"A": {"build": "main", "client_ech": False, "server_ech": False},
         "B": {"build": "candidate", "client_ech": False, "server_ech": False},
         "C": {"build": "candidate", "client_ech": True, "server_ech": True}}


def schedule(block):
    rng = random.Random(BLOCKS[block])
    slots = []
    for kind in ("timing", "profile"):
        for workload in ("short", "bulk"):
            orders = ["".join(v) for v in permutations("ABC")] if kind == "timing" else ["ABC", "CBA"]
            rng.shuffle(orders)
            for group, order in enumerate(orders, 1):
                for position, mode in enumerate(order, 1):
                    slot_id = f"{block}-{kind}-{workload}-{group}-{position}-{mode}"
                    slots.append(dict(id=slot_id, block=block, kind=kind, workload=workload,
                                      group=group, order=order, mode=mode, position=position))
    return slots


def inputs(args):
    previous = cost.read(WSS / "evidence/cost-clean/registration.json")
    builds = {"main": cost.read(cost.BASELINE), "candidate": cost.read(WSS / "build.json")}
    cost.check_builds(builds, builds["candidate"], previous["accepted_core_sha256"])
    check.require(cost.digest(args.base) == previous["base_sha256"], "base guest image differs")
    for role, directory in (("main", args.main), ("candidate", args.candidate)):
        for name, value in builds[role]["executables"].items():
            check.require(cost.digest(directory / name) == value, f"{role}/{name} differs")
    return {"schema": 1, "base_sha256": previous["base_sha256"], "builds": builds,
            "guest_scripts_sha256": {name: cost.digest(path) for name, path in GUEST.items()},
            "host_scripts_sha256": {name: cost.digest(path) for name, path in HOST.items()},
            "materials": {block: {Path(name).name: cost.digest(args.output / "private" / block / name)
                                      for name in PUBLIC} for block in BLOCKS},
            "prior_cost_sha256": cost.digest(WSS / "evidence/cost-clean/result.json"),
            "modes": MODES, "vcpus": 4, "ram_mib": 4096, "external_nic": False,
            "mtu": 1280, "tun": "dpitun", "inner_name": "dpi-edge.test", "outer_name": "public.dpi.test",
            "strict": True, "peer_pin": True, "minimum_scratch_bytes": cost.SCRATCH_MIN_BYTES,
            "sizes": {"short": 262144, "bulk": 268435456}, "seeds": BLOCKS, "diagnostic_threshold": 0.95,
            "decision_rule": "median paired B/A or C/B <= 0.95 at the same size in both blocks; "
                             "specific attribution additionally requires convergent valid profiles in both blocks",
            "profile": "two ordered triplets at each size: CPU stat and IO system calls before/after payload; "
                       "tracefs per-socket syscall histogram when available, otherwise no localized attribution",
            "schedule": ({"block1": [s for s in schedule("block1") if s["kind"] == "profile" and
                                     s["workload"] == "short" and s["group"] == 1]} if args.preflight
                         else {block: schedule(block) for block in BLOCKS})}


def register(args):
    check.require(not (CANON / "registration.json").exists(), "registration already exists")
    args.output.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (args.output / "prior-cost.json").open("x") as out:
        subprocess.run([sys.executable, "-B", str(HERE.parent / "archive.py"),
                        str(WSS / "evidence/cost-clean/accepted"), "--compare",
                        str(WSS / "evidence/cost-clean/result.json")], stdout=out, check=True)
    if args.reuse_private:
        shutil.copytree(args.reuse_private, args.output / "private")
    else:
        for block in BLOCKS:
            subprocess.run([args.material_python, "-B", str(HERE / "material.py"),
                            str(args.output / "private" / block)], check=True)
    new = inputs(args)
    expected = 3 if args.preflight else 48
    check.require(all(len(s) == expected and len({slot["id"] for slot in s}) == expected
                      for s in new["schedule"].values()),
                  "invalid WSS diagnostic schedule")
    CANON.mkdir(parents=True, exist_ok=True)
    cost.write(CANON / "registration.json", new)
    shutil.copyfile(CANON / "registration.json", args.output / "registration.json")
    print(cost.digest(CANON / "registration.json"), flush=True)


def run(args):
    registration = cost.read(CANON / "registration.json")
    check.require(registration == inputs(args) == cost.read(args.output / "registration.json"), "inputs changed")
    qemu = shutil.which("qemu-system-aarch64")
    check.require(qemu, "missing QEMU")
    for block in ([args.block] if args.block else registration["schedule"]):
        destination = args.output / block
        destination.mkdir(exist_ok=False)
        with tempfile.TemporaryDirectory(prefix="wssdiag-") as tmp:
            work = Path(tmp)
            seed = work / "seed"
            seed.mkdir()
            for name, source in GUEST.items():
                shutil.copyfile(source, seed / name)
            for role, directory in (("main", args.main), ("candidate", args.candidate)):
                for binary in ("core", "cli"):
                    shutil.copyfile(directory / ("easytier-" + binary), seed / (role + "-" + binary))
            shutil.copytree(args.output / "private" / block, seed / "material")
            shutil.copyfile(CANON / "registration.json", seed / "registration.json")
            (seed / "block").write_text(block)
            (seed / "user-data").write_text(VM.USER_DATA.replace(cost.ORIGINAL_RUN, cost.SCRATCH_RUN))
            (seed / "meta-data").write_text(f"instance-id: wssdiag-{uuid.uuid4()}\n")
            (seed / "network-config").write_text("version: 2\nethernets: {}\n")
            (seed / "emit-evidence.py").write_text(VM.EMIT_EVIDENCE)
            iso = work / "seed.iso"
            subprocess.run(["hdiutil", "makehybrid", "-quiet", "-iso", "-joliet", "-default-volume-name",
                            "CIDATA", "-o", str(iso), str(seed)], check=True)
            serial = destination / "serial.log"
            opts = SimpleNamespace(base=args.base.resolve(), accelerator="hvf", host_timeout=3600)
            rc = VM.run_guest(opts, work, qemu, Path(qemu).parent.parent / "share/qemu", iso, serial)
            statuses = VM.decode_archive(serial, work / "evidence.tar.gz")
            VM.extract_evidence(work / "evidence.tar.gz", destination)
            check.require(rc == 0 and statuses == [(0, 0)], f"{block}: guest {rc}, archive {statuses}; evidence retained")
            print(f"Collected {block}", flush=True)


def pack(args):
    with tempfile.TemporaryDirectory() as work:
        tmp = Path(work)
        raw = tmp / "raw"
        raw.mkdir()
        shutil.copyfile(CANON / "registration.json", raw / "registration.json")
        for block in cost.read(CANON / "registration.json")["schedule"]:
            shutil.copytree(args.output / block / "evidence", raw / block / "evidence")
        files = {p.relative_to(raw).as_posix(): cost.digest(p) for p in raw.rglob("*") if p.is_file()}
        cost.write(raw / "manifest.json", {"sha256": files, "registration_sha256": cost.digest(raw / "registration.json")})
        check.pack(raw, tmp / "packed")
        for name in ("raw.tar.gz", "SHA256SUMS"):
            with (CANON / name).open("xb") as dest, (tmp / "packed" / name).open("rb") as source:
                shutil.copyfileobj(source, dest)


def main():
    global CANON
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    for name in ("register", "run", "pack"):
        mode.add_argument("--" + name, action="store_true")
    parser.add_argument("--base", type=Path)
    parser.add_argument("--main", type=Path)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--material-python", default=sys.executable)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--block", choices=tuple(BLOCKS))
    parser.add_argument("--evidence-dir", type=Path, default=CANON)
    parser.add_argument("--reuse-private", type=Path, help="reuse the original per-block credentials")
    parser.add_argument("--preflight", action="store_true", help="run only one short instrument check triplet")
    args = parser.parse_args()
    CANON = args.evidence_dir
    if not args.pack and not all((args.base, args.main, args.candidate)):
        parser.error("--base, --main and --candidate required")
    (pack if args.pack else register if args.register else run)(args)


if __name__ == "__main__":
    main()
