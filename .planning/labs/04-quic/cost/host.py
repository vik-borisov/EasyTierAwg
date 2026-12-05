#!/usr/bin/env python3
"""Prepare and run conditional, privately isolated QUIC cost measurements."""
import argparse
import hashlib
import json
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
import uuid

HERE = Path(__file__).resolve().parent
COUNTS = {"main": {"short": 100, "bulk": 5}, "replay": {"short": 20, "bulk": 2}}
SEEDS = {"main": 202612050401, "replay": 202612050402}
SIZES = {"short": 262144, "bulk": 268435456}


def digest(path):
    value = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def read(path):
    return json.loads(path.read_text())


def write(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, sort_keys=True, indent=2)
        stream.write("\n")


def schedule(series):
    generator = random.Random(SEEDS[series])
    rows = [{"build": arm, "transport": "quic", "workload": "preflight", "trial": 1} for arm in ("v1", "v2")]
    for workload, count in COUNTS[series].items():
        trials = list(range(1, count+1))
        generator.shuffle(trials)
        first = ["v1"] * (count//2) + ["v2"] * (count-count//2)
        generator.shuffle(first)
        for trial, arm in zip(trials, first):
            for build in (arm, "v2" if arm == "v1" else "v1"):
                rows.append(dict(build=build, transport="quic", workload=workload, trial=trial))
    return rows


def gate(repo):
    paired = repo / ".planning/labs/04-quic/paired"
    # This command replays all raw observations and compares with saved result.
    subprocess.run([sys.executable, "-B", str(paired / "verify.py"), str(paired / "evidence")],
                   check=True, stdout=subprocess.DEVNULL)
    result = read(paired / "evidence/result.json")
    if result["main"]["status"] != "observed_pass" or set(result["main"]["blocks"]) != {"block-1", "block-2"}:
        raise RuntimeError("delivery gate is not observed_pass in both blocks")
    for block in result["main"]["blocks"].values():
        if not block["verified"] or not block["modes"]["on"]["gain_ge_20"] or block["modes"]["on"]["gain_pp"] < 20:
            raise RuntimeError("delivery block does not independently meet the gain threshold")
    return paired, result


def prepare(args):
    repo = args.repo.resolve()
    paired, result = gate(repo)
    registered = read(paired / "evidence/registration.json")
    phase1 = repo / ".planning/labs/01-dpi"
    sys.path.insert(0, str(phase1))
    import lab
    files = {
        "core": args.core, "candidate-core": args.candidate_core, "cli": args.cli,
        "dpi0_lab.py": lab.BASELINE / "run_lab.py",
        "cost_fixture.py": repo / ".planning/spikes/011-transport-cost/run_lab.py",
        "transfer.py": repo / ".planning/spikes/011-transport-cost/transfer.py",
        "cost_guest.py": HERE / "guest.py",
    }
    staged = {name: digest(path) for name, path in files.items()}
    if staged["core"] != result["builds"]["v1"] or staged["candidate-core"] != result["builds"]["v2"]:
        raise RuntimeError("cost executable differs from delivery candidate")
    if staged["cli"] != registered["staged_sha256"]["cli"]:
        raise RuntimeError("CLI differs from delivery comparison")
    image = digest(args.base)
    if image != read(phase1 / "provision/provision.json")["image_sha256"]:
        raise RuntimeError("clean VM image differs from pinned base")
    baseline = read(lab.BUILD)
    candidate = read(repo / ".planning/labs/04-quic/native/build.json")
    if candidate["executables"]["easytier-core"] != staged["candidate-core"]:
        raise RuntimeError("native manifest changed")
    candidate = {**candidate, "executables": {**candidate["executables"],
                 "easytier-cli": staged["cli"]}}
    registration = {
        "schema": 1, "gate_result_sha256": digest(paired / "evidence/result.json"),
        "gate_registration_sha256": digest(paired / "evidence/registration.json"),
        "image_sha256": image, "builds": {"v1": baseline, "v2": candidate},
        "staged_sha256": staged, "runner_sha256": digest(Path(__file__)),
        "bounds": {"socket_timeout_s": 35, "app_timeout_s": 80},
        "sizes": SIZES,
        "series": {name: {"seed": SEEDS[name], "counts": counts, "slots": schedule(name)}
                   for name, counts in COUNTS.items()},
    }
    args.evidence.mkdir(parents=True, exist_ok=True)
    target = args.evidence / "registration.json"
    if target.exists():
        if read(target) != registration:
            raise RuntimeError("existing cost registration differs")
    else:
        write(target, registration)
    decision = {
        "schema": 1, "cost": "pending", "reason": "delivery_gate_passed",
        "gate_result_sha256": registration["gate_result_sha256"],
        "gate_registration_sha256": registration["gate_registration_sha256"],
        "registration_sha256": digest(target),
    }
    decision_path = args.evidence / "decision.json"
    if decision_path.exists():
        if read(decision_path) != decision:
            raise RuntimeError("existing cost decision differs")
    else:
        write(decision_path, decision)
    return registration, files, lab


def execute(args, registered, files, lab):
    # Run the gate again immediately before any VM starts.
    paired, _ = gate(args.repo.resolve())
    if digest(paired / "evidence/result.json") != registered["gate_result_sha256"]:
        raise RuntimeError("delivery gate changed since cost registration")
    vm = lab.load_vm()
    qemu = shutil.which("qemu-system-aarch64")
    if not qemu or not shutil.which("hdiutil"):
        raise RuntimeError("QEMU and hdiutil required")
    args.base = args.base.resolve(strict=True)
    destination = args.evidence / args.series
    logs = args.logs / args.series
    if destination.exists():
        raise RuntimeError("cost series already has a terminal archive")
    logs.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="quic-cost-0404-") as directory:
        work = Path(directory)
        seed = work / "seed"
        seed.mkdir()
        for name, source in files.items():
            shutil.copyfile(source, seed / name)
        write(seed / "inputs.json", registered)
        (seed / "user-data").write_text(vm.USER_DATA)
        (seed / "meta-data").write_text(f"instance-id: quic-cost-{uuid.uuid4()}\n")
        (seed / "network-config").write_text("version: 2\nethernets: {}\n")
        (seed / "emit-evidence.py").write_text(vm.EMIT_EVIDENCE)
        (seed / "runner.sh").write_text(
            vm.GUEST_SETUP + "install -m 755 /run/lab-seed/candidate-core ./candidate-core\n"
            "cp /run/lab-seed/inputs.json .\n"
            f"exec /usr/bin/python3 -B -u cost_guest.py {args.series}\n"
        )
        iso = work / "seed.iso"
        subprocess.run(["hdiutil", "makehybrid", "-quiet", "-iso", "-joliet", "-default-volume-name",
                        "CIDATA", "-o", str(iso), str(seed)], check=True)
        code = vm.run_guest(args, work, qemu, Path(qemu).parent.parent / "share/qemu", iso, logs / "serial.log")
        packed = work / "evidence.tar.gz"
        status = vm.decode_archive(logs / "serial.log", packed)
        vm.extract_evidence(packed, logs)
        write(logs / "exit.json", {"qemu": code, "guest_and_archive": status})
        if code or status != [(0, 0)]:
            shutil.copyfile(packed, logs / "partial-evidence.tar.gz")
            raise RuntimeError("guest failed; partial evidence retained")
    from check import pack
    pack(logs / "evidence", destination)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--register", action="store_true")
    mode.add_argument("--run", action="store_true")
    mode.add_argument("--self-test", action="store_true")
    repo_default = next((path for path in HERE.parents if (path / ".planning").is_dir()), Path.cwd())
    parser.add_argument("--repo", type=Path, default=repo_default)
    for name in ("base", "core", "cli", "candidate-core", "logs", "evidence"):
        parser.add_argument("--"+name, type=Path)
    parser.add_argument("--series", choices=COUNTS)
    parser.add_argument("--accelerator", choices=("hvf", "tcg"), default="hvf")
    parser.add_argument("--host-timeout", type=int, default=5400)
    args = parser.parse_args()
    if args.self_test:
        for name, counts in COUNTS.items():
            slots = schedule(name)
            assert len(slots) == 2 + 2*sum(counts.values())
            for a, b in zip(slots[::2], slots[1::2]):
                assert a["trial"] == b["trial"] and a["workload"] == b["workload"] and a["build"] != b["build"]
            for workload, count in counts.items():
                first = [row["build"] for row in slots[::2] if row["workload"] == workload]
                assert abs(first.count("v1")-first.count("v2")) <= 1
        print("PASS deterministic adjacent balanced cost schedules")
        return
    if not all((args.base, args.core, args.cli, args.candidate_core, args.logs, args.evidence)):
        parser.error("base, both cores, CLI, logs and evidence paths required")
    if args.run and not args.series:
        parser.error("--run requires --series")
    registered, files, lab = prepare(args)
    if args.run:
        execute(args, registered, files, lab)


if __name__ == "__main__":
    main()
