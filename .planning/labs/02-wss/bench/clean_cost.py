#!/usr/bin/env python3
"""Compare native strict WSS with and without accepted ECH using GSD 014 clean-path metrics."""

import argparse
import hashlib
import importlib
import json
from pathlib import Path
import random
import re
import shutil
import ssl
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
SPIKES = HERE.parents[2] / "spikes"
GSD013 = SPIKES / "013-wss-address-recovery"
sys.path.insert(0, str(GSD013))
import clean_verify
import run_vm

BASELINE = SPIKES / "014-merged-wss/evidence/merged-build.json"
COUNTS = {"main": {"short": 100, "bulk": 5}, "replay": {"short": 20, "bulk": 2}}
SEEDS = {"main": 2026120403, "replay": 2026120404}
INNER = "dpi-edge.test"
OUTER = "public.dpi.test"
SERVER, CLIENT = "server", "client"
ANSI = re.compile(r"\x1b\[[0-9;]*m")
FIELD = re.compile(r'(?<![\w-])(wss_ech|role|local_addr|peer_addr|inner_name)=("[^"]*"|[^\s,]+)')
STAGED = {**run_vm.SCRIPTS, "run_lab.py": HERE / "bench_guest.py",
          "historic_lab.py": GSD013 / "run_lab.py", "ech_material.py": HERE.parent / "guest/ech_material.py"}
SCRATCH = "/dev/shm/dpi-cost-tmp"
SCRATCH_MIN_BYTES = 768 * 1024 * 1024
ORIGINAL_RUN = "      /bin/bash /run/lab-seed/runner.sh >evidence/lab.log 2>&1"
SCRATCH_RUN = f"""      mkdir -m 700 {SCRATCH} &&
        stat -f -c '%T %S %b %a' {SCRATCH} >evidence/workload-storage.txt &&
        read storage_type block_size total_blocks available_blocks <evidence/workload-storage.txt &&
        test "$storage_type" = tmpfs &&
        test "$((block_size * available_blocks))" -ge {SCRATCH_MIN_BYTES} &&
        TMPDIR={SCRATCH} /bin/bash /run/lab-seed/runner.sh >evidence/lab.log 2>&1"""


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read(path):
    return json.loads(path.read_text())


def digest(path):
    return run_vm.sha256(path)


def write(path, value):
    with path.open("x") as stream:
        print(json.dumps(value, indent=2, sort_keys=True), file=stream)


def planned_order(series, workload):
    """Reconstruct GSD 013 workload_plan for an independent schedule check."""
    rng = random.Random(SEEDS[series])
    start = rng.randrange(2)
    trials = list(range(1, COUNTS[series][workload] + 1))
    rng.shuffle(trials)
    return [[trial, role] for trial in trials
            for role in (("candidate", "main") if (trial + start) % 2 else ("main", "candidate"))]


def check_builds(builds, candidate, pilot_hash):
    require(builds == {"main": read(BASELINE), "candidate": candidate}, "build provenance changed")
    base = builds["main"]
    require(candidate["source"] == base["source"], "candidate base revision mismatch")
    require(candidate["profile"] == base["profile"] == "release", "release artifacts required")
    require(candidate["target"].startswith("aarch64-unknown-linux-"), "candidate is not for the ARM64 Linux guest")
    require(candidate["executables"]["easytier-cli"] == base["executables"]["easytier-cli"],
            "candidate must use the same CLI as baseline")
    require(candidate["executables"]["easytier-core"] == pilot_hash != base["executables"]["easytier-core"]
            and re.fullmatch(r"[a-f0-9]{64}", pilot_hash), "candidate core differs from accepted ECH pilot")
    patch_data = candidate.get("patches_sha256") or candidate.get("candidate_patch_sha256") or candidate.get("patch_sha256")
    hashes = list(patch_data.values()) if isinstance(patch_data, dict) else patch_data
    hashes = [hashes] if isinstance(hashes, str) else hashes
    require(isinstance(hashes, list) and hashes and all(isinstance(s, str) and re.fullmatch(r"[a-f0-9]{64}", s) for s in hashes)
            and re.fullmatch(r"[a-f0-9]{40,64}", candidate["git_tree"])
            and re.fullmatch(r"[a-f0-9]{64}", candidate["cargo_lock_sha256"]),
            "missing candidate source tree, patch or Cargo.lock provenance")
    return {role: row["executables"]["easytier-core"] for role, row in builds.items()}


def prepare(args):
    candidate = read(args.candidate_provenance)
    builds = {"main": read(BASELINE), "candidate": candidate}
    check_builds(builds, candidate, args.accepted_core_sha256)
    for role, directory in (("main", args.main), ("candidate", args.candidate)):
        for app in ("easytier-core", "easytier-cli"):
            require(digest(directory / app) == builds[role]["executables"][app], f"{role}/{app}: mismatched SHA-256")
    registration = {"seeds": SEEDS, "builds": builds, "base_sha256": digest(args.base),
                    "accepted_core_sha256": args.accepted_core_sha256,
                    "guest_scripts_sha256": {name: digest(path) for name, path in STAGED.items()},
                    "schedule": {series: {load: planned_order(series, load) for load in counts}
                                 for series, counts in COUNTS.items()}}
    args.output.mkdir(parents=True, exist_ok=True)
    path = args.output / "registration.json"
    if path.exists():
        require(read(path) == registration, "cost registration changed")
    else:
        write(path, registration)
    return registration


def execute(args):
    registration = prepare(args)
    run_vm.SCRIPTS = STAGED
    require(run_vm.vm.USER_DATA.count(ORIGINAL_RUN) == 1, "unknown guest launch template")
    run_vm.vm.USER_DATA = run_vm.vm.USER_DATA.replace(ORIGINAL_RUN, SCRATCH_RUN)
    for series in (args.series,) if args.series else COUNTS:
        output = args.output / series
        require(not output.exists(), f"{output}: existing attempt, use a fresh destination")
        # GSD 014's host stages and hashes the two ELFs again, then boots a fresh, NIC-less snapshot.
        original_args = sys.argv
        try:
            sys.argv = ["cost-guest", "--base", str(args.base), "--main", str(args.main),
                        "--main-provenance", str(BASELINE), "--candidate", str(args.candidate),
                        "--candidate-provenance", str(args.candidate_provenance), "--condition", "cost",
                        "--series", series, "--seed", str(SEEDS["main"]), "--replay-seed", str(SEEDS["replay"]),
                        "--output", str(output), "--host-timeout", str(args.host_timeout)]
            def validate_role(role, provenance):
                require(registration["builds"][role] == provenance, f"{role}: provenance changed during staging")
            require(run_vm.main(validate_role) == 0, f"{series}: guest failed, its evidence is retained")
        finally:
            sys.argv = original_args


def event_fields(line):
    matches = FIELD.findall(ANSI.sub("", line))
    fields = {key: value.strip('"') for key, value in matches}
    require(len(fields) == len(matches), "duplicate TLS log fields")
    return fields


def check_peers(root, row):
    build = row["build"]
    server, client = row["dial"]["server_socket"]
    sides = row["native_tls"]
    require(set(sides) == {CLIENT, SERVER}, "missing native peer proof")
    for role, local_addr, peer_addr in ((CLIENT, client, server), (SERVER, server, client)):
        side = sides[role]
        expected = f"tls/{row['trial']:03d}-{build}-{role}.log"
        require(side["same_staged_binary"] is True and type(side["pid"]) is int and side["pid"] > 0
                and side["path"] == expected, f"{role}: process or log identity mismatch")
        path = root / expected
        require(side["sha256"] == digest(path), f"{role}: mutated TLS log")
        events = [event_fields(line) for line in path.read_text().splitlines()]
        if build == "main":
            require(not any(event.get("wss_ech") == "accepted" for event in events), "baseline reported ECH accepted")
            continue
        same = [event for event in events
                if event.get("local_addr") == local_addr and event.get("peer_addr") == peer_addr]
        require(same and all(e.get("wss_ech") == "accepted" and e.get("role") == role
                             and e.get("inner_name") == INNER for e in same),
                f"{role}: missing unambiguous ECH acceptance for the delivered socket")


def check_public(root):
    public = root / "public"
    manifest = read(root / "lab-manifest.json")
    cert, ca = public / "leaf.pem", public / "ca.pem"
    require(digest(ca) == manifest["ca_sha256"] and digest(cert) == manifest["leaf_sha256"], "TLS fixtures changed")
    result = subprocess.run(["openssl", "verify", "-no_check_time", "-CAfile", str(ca),
                             "-verify_hostname", INNER, str(cert)], capture_output=True, text=True)
    require(result.returncode == 0, f"certificate for {INNER} did not verify: {result.stderr.strip()}")
    cert_hash = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    require(all(p["cert_der_sha256"] == cert_hash for p in read(root / "endpoint-preflight.json")["probes"]),
            "strict preflight observed a different leaf")
    config = (public / "ech-config.bin").read_bytes()
    wire = (public / "ech-config-list.bin").read_bytes()
    require(wire == len(config).to_bytes(2, "big") + config and config.startswith(b"\xfe\x0d")
            and len(config) == int.from_bytes(config[2:4], "big") + 4
            and config.endswith(bytes([len(OUTER)]) + OUTER.encode() + b"\0\0"), "unexpected public ECH configuration")
    return digest(public / "ech-config.bin")


def verify(args):
    registration = read(args.output / "registration.json")
    candidate = read(args.candidate_provenance)
    check_builds(registration["builds"], candidate, args.accepted_core_sha256)
    require(registration["accepted_core_sha256"] == args.accepted_core_sha256
            and registration["seeds"] == SEEDS and registration["guest_scripts_sha256"] ==
            {name: digest(path) for name, path in STAGED.items()}, "registration/guest source mismatch")
    reports = {}
    configs = {}
    for series, workloads in COUNTS.items():
        series_root = args.output / series / "evidence"
        fs_type, block_size, blocks, available = (series_root / "workload-storage.txt").read_text().split()
        block_size, blocks, available = map(int, (block_size, blocks, available))
        require(fs_type == "tmpfs" and block_size > 0 and blocks >= available > 0 and
                block_size * available >= SCRATCH_MIN_BYTES, f"{series}: insufficient dedicated fixture storage")
        require((series_root / "series-exit.tsv").read_text().splitlines() ==
                [f"{series}-{work}\t0" for work in workloads], f"{series}: guest exit incomplete")
        reports[series] = {}
        configs[series] = set()
        for work, count in workloads.items():
            path = series_root / f"{series}-{work}"
            guest_scripts = read(path / "guest-scripts-sha256.json")
            require(all(guest_scripts.get(name) == value for name, value in registration["guest_scripts_sha256"].items()),
                    f"{series}-{work}: running scripts differ from registration")
            rows = [json.loads(line) for line in (path / "trials.jsonl").read_text().splitlines()]
            order = planned_order(series, work)
            require(registration["schedule"][series][work] == order
                    and [[r["trial"], r["build"]] for r in rows] == order, f"{series}-{work}: changed slot order")
            report = clean_verify.workload_report(path, work, count, candidate,
                     lambda observed, _: check_builds(observed, candidate, args.accepted_core_sha256))
            require(report["seed"] == SEEDS[series], f"{series}-{work}: wrong seed")
            for row in rows:
                check_peers(path, row)
            configs[series].add(check_public(path))
            reports[series][work] = report
        require(len(configs[series]) == 1, f"{series}: config changed between workloads")
    require(configs["main"].isdisjoint(configs["replay"]), "replay reused the primary VM's ECH configuration")
    passed = all(row["pass"] for series in reports.values() for row in series.values())
    return {"scope": "native clean path", "decision": "PASS" if passed else "FAIL",
            "limits": clean_verify.LIMITS, "series": reports,
            "candidate_build_differences": {key: [registration["builds"]["main"].get(key), candidate.get(key)]
                    for key in clean_verify.TOOLCHAIN if registration["builds"]["main"].get(key) != candidate.get(key)}}


def self_test():
    planned = []
    for series, workloads in COUNTS.items():
        for work, n in workloads.items():
            slots = planned_order(series, work)
            require(len(slots) == 2 * n and len(set(tuple(s) for s in slots)) == len(slots), "duplicate test slot")
            for a, b in zip(slots[::2], slots[1::2]):
                require(a[0] == b[0] and a[1] != b[1], "separated pair")
            require(abs(sum(s[1] == "main" for s in slots[::2]) * 2 - n) <= 1, "unbalanced order")
            planned.extend(slots)
    require(len(planned) == 254, "wrong sample size")
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        # Stage the original modules under the same filenames used inside the guest.
        for name, path in STAGED.items():
            shutil.copyfile(path, root / name)
        sys.path.insert(0, str(root))
        try:
            fixture = importlib.import_module("historic_lab")
            for series, loads in COUNTS.items():
                for load, n in loads.items():
                    actual = fixture.workload_plan("clean", n, 5, SEEDS[series], fixture.ROLES)
                    require([[trial, role] for _, trial, role, _ in actual] == planned_order(series, load),
                            "registered order differs from GSD 014")
        finally:
            sys.path.pop(0)
        (root / "tls").mkdir()
        client, server = "192.0.2.1:32100", "192.0.2.2:4433"
        row = {"trial": 1, "build": "candidate", "dial": {"server_socket": [server, client]}, "native_tls": {}}
        def proof(role, local, peer, status="accepted", name=INNER, binary=True):
            relative = f"tls/001-candidate-{role}.log"
            path = root / relative
            path.write_text(f'INFO wss_ech="{status}" role="{role}" local_addr={local} peer_addr={peer} inner_name={name}\n')
            row["native_tls"][role] = {"same_staged_binary": binary, "pid": 7123, "path": relative, "sha256": digest(path)}
        proof(CLIENT, client, server)
        proof(SERVER, server, client)
        check_peers(root, row)
        for local, peer, status, name, binary in (
                (server, "192.0.2.1:32101", "accepted", INNER, True),
                (server, client, "rejected", INNER, True), (server, client, "accepted", OUTER, True),
                (server, client, "accepted", INNER, False)):
            proof(SERVER, local, peer, status, name, binary)
            try:
                check_peers(root, row)
            except ValueError:
                continue
            raise ValueError("invalid native ECH proof accepted")
        proof(SERVER, server, client)
        (root / "tls/001-candidate-server.log").write_text("")
        try:
            check_peers(root, row)
        except ValueError as error:
            require("mutated TLS log" in str(error), "incorrect log mutation diagnostic")
        else:
            raise ValueError("mutated log accepted")
    print("PASS: 254 deterministic slots; both TLS roles, socket, inner name, binary and log integrity")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    for name in ("self-test", "register-only", "run", "verify"):
        mode.add_argument("--" + name, action="store_true")
    for name in ("output", "candidate-provenance", "base", "main", "candidate"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--accepted-core-sha256", help="candidate core hash from the independently accepted native ECH pilot")
    parser.add_argument("--series", choices=COUNTS, help="execute a single preregistered series in a fresh VM")
    parser.add_argument("--host-timeout", type=int, default=5400)
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if not (args.output and args.candidate_provenance and args.accepted_core_sha256):
        parser.error("--output, --candidate-provenance and --accepted-core-sha256 are required")
    if args.verify:
        result = verify(args)
        print(json.dumps(result, indent=2, sort_keys=True))
        return int(result["decision"] != "PASS")
    if not (args.main and args.candidate and args.base and args.host_timeout > 0):
        parser.error("--main, --candidate, --base and a positive host timeout are required")
    if args.register_only:
        prepare(args)
        print("Saved both schedules and pinned inputs")
    else:
        execute(args)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(json.dumps({"decision": "INVALID", "error": str(error)}), file=sys.stderr)
        sys.exit(1)
