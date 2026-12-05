#!/usr/bin/env python3
"""Recompute the native QUIC clean-path budget experiment."""

import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from uuid import UUID


HERE = Path(__file__).resolve().parent
MODES = ("v1", "v2")
COUNTS = {"main": {"short": 100, "bulk": 5}, "replay": {"short": 20, "bulk": 2}}
SEEDS = {"main": 202612050401, "replay": 202612050402}
SIZES = {"short": 262144, "bulk": 268435456}
BOUNDS = {"socket_timeout_s": 35, "app_timeout_s": 80}
VERSIONS = {"v1": "0x00000001", "v2": "0x6b3343cf"}
OUTER = ("192.0.2.1", "192.0.2.2")
PORT = 443


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def open_tools(repo):
    planning = repo / ".planning"
    phase1 = planning / "labs/01-dpi"
    sys.path.insert(0, str(phase1))
    from check import evidence_directory, file_digest, read, verify_files
    from quic_version import read_version
    metrics = load_module("clean_cost_metrics", planning / "spikes/011-transport-cost/verify_evidence.py")
    metrics.PORT = PORT
    return evidence_directory, file_digest, read, verify_files, read_version, metrics


def check_gate(receipt):
    main = receipt["main"]
    require(main["status"] == "observed_pass" and main["cost"] == "pending"
            and not main["reasons"] and receipt["pilot"]["verified"], "paired delivery gate is not met")
    require(set(main["blocks"]) == {"block-1", "block-2"}, "paired delivery gate lacks two blocks")
    for block in main["blocks"].values():
        require(block["verified"] and not block["reasons"], "paired delivery block is invalid")
        require(set(block["modes"]) == {"off", "on"}, "paired delivery modes are missing")
        for mode, result in block["modes"].items():
            counts = result["counts"]
            require(set(counts) == set(MODES) and all(c["registered"] == 10 and c["invalid"] == 0
                    for c in counts.values()), "incomplete paired delivery gate")
            baseline, candidate = [counts[variant]["delivered"] for variant in MODES]
            require(0 <= baseline <= 10 and 0 <= candidate <= 10, "invalid paired delivery counts")
            if mode == "off":
                require(baseline == candidate == 10, "paired clean path did not pass")
            else:
                require(candidate - baseline >= 2, "paired delivery gain is below 20 percentage points")


def check_schedule(registered, series):
    slots, counts = registered["slots"], COUNTS[series]
    require(registered["seed"] == SEEDS[series] and registered["counts"] == counts,
            f"{series}: unexpected counts or seed")
    expected = {"preflight": 1, **counts}
    require(len(slots) == 2 * sum(expected.values()), f"{series}: wrong slot count")
    first = Counter()
    seen = set()
    for offset in range(0, len(slots), 2):
        left, right = slots[offset:offset + 2]
        pair = left["workload"], left["trial"]
        require(pair not in seen and (right["workload"], right["trial"]) == pair
                and {left["build"], right["build"]} == set(MODES)
                and left["transport"] == right["transport"] == "quic", "non-adjacent or incorrect pair")
        seen.add(pair)
        first[left["workload"], left["build"]] += 1
    require(seen == {(label, trial) for label, count in expected.items() for trial in range(1, count + 1)}
            and [(slot["workload"], slot["trial"], slot["build"]) for slot in slots[:2]]
                == [("preflight", 1, "v1"), ("preflight", 1, "v2")], "slot inventory or preflight order mismatch")
    for label, count in counts.items():
        require(abs(first[label, "v1"] - first[label, "v2"]) == count % 2, "unbalanced order")


def check_processes(row, builds):
    variant = row["build"]
    records = row["attestation"]
    require(set(records) == {"client", "server"}, "missing peer process evidence")
    left, right = records["client"], records["server"]
    for process in left, right:
        require(process["sha256"] == builds[variant]["executables"]["easytier-core"]
                and type(process["pid"]) is int and process["pid"] > 0
                and type(process["netns_inode"]) is int and process["netns_inode"] > 0
                and process["netns_inode"] == process["assigned_namespace"]
                and process["secure"] is False and process["peer_pin_sha256"] is None
                and process["flags"]["enable_encryption"] is True, "wrong executable, namespace or peer policy")
    require(left["pid"] != right["pid"] and left["netns_inode"] != right["netns_inode"]
            and re.fullmatch(r"[a-f0-9]{64}", left["secret_sha256"])
            and left["secret_sha256"] == right["secret_sha256"], "peer identities differ")
    require(left["listeners"] == [] and right["peers"] == []
            and left["peers"] == right["listeners"] == [f"quic://{OUTER[1]}:{PORT}"], "unexpected QUIC endpoints")
    return left["secret_sha256"]


def preflight(root, row, tools):
    _, _, read, _, read_version, _ = tools
    folder = root / "preflight" / row["build"]
    wire = read(folder / "row.json")
    require(wire["client_ip"] == OUTER[0] and wire["server_ip"] == OUTER[1] and wire["server_port"] == PORT
            and wire["application"]["delivered"] is True and wire["application"]["tunnels"] == row["tunnels"],
            "preflight capture does not bind to the metric row")
    for side in ("left", "right"):
        capture_log = (folder / f"{side}.tcpdump.log").read_text()
        require(re.search(r"^0 packets dropped by kernel\s*$", capture_log, re.M), "incomplete preflight capture")
    observed = read_version(folder, {**wire, "protocol": "quic", "case": "overlay", "l4": "UDP"})
    want = VERSIONS[row["build"]]
    require(observed["proposed_versions"] == [want] and observed["negotiated_version"] == want,
            "preflight scope or QUIC version mismatch")
    return {"offered_version": want, "negotiated_version": want}


def verify_series(folder, info, series, tools):
    evidence_directory, digest, read, verify_files, _, metrics = tools
    scheduled = info["series"][series]
    check_schedule(scheduled, series)
    with evidence_directory(folder) as raw:
        verify_files(raw, read(raw / "manifest.json")["sha256"])
        require(read(raw / "inputs.json") == info, "guest input differs from registration")
        runtime = read(raw / "guest-runtime.json")
        require(UUID(runtime["boot_id"]).int and runtime["initial_interfaces"] == ["lo"]
                and type(runtime["vcpus"]) is int and runtime["vcpus"] > 0, "guest isolation not established")
        manifest = read(raw / "lab-manifest.json")
        want = {"schema": 1, "series": series, "seed": scheduled["seed"], "counts": scheduled["counts"],
                "sizes": SIZES, "slots": scheduled["slots"], "secure_mode": False, "port": PORT, "mtu": 1280,
                "disabled_offloads": ["gro", "gso", "tso", "tx-udp-segmentation"]}
        require(all(manifest[key] == value for key, value in want.items()), f"{series}: wrong lab manifest")
        hashes = metrics.expected_hashes(scheduled["seed"], SIZES)
        require(hashes == manifest["payload_sha256"], "fixture SHA-256 mismatch")
        rows = [json.loads(line) for line in (raw / "trials.jsonl").read_text().splitlines()]
        require(len(rows) == len(scheduled["slots"]), "actual and registered attempt counts differ")
        failures, probes, problems = [], {}, []
        pair_secret = None
        for i, (row, slot) in enumerate(zip(rows, scheduled["slots"])):
            require(all(row[key] == value for key, value in slot.items())
                    and type(row["ok"]) is bool, "row identity or status differs from registration")
            if not row["ok"]:
                require(isinstance(row.get("stage"), str) and isinstance(row.get("error"), str),
                        "missing recorded failure")
                failures.append({**slot, "stage": row["stage"], "error": row["error"]})
                pair_secret = None
                continue
            secret = check_processes(row, info["builds"])
            if i % 2 and pair_secret is not None:
                require(pair_secret == secret, "pair uses two different secrets")
            pair_secret = secret
            if row["workload"] == "preflight":
                probes[row["build"]] = preflight(raw, row, tools)
        matrix = {}
        for variant in MODES:
            matrix[variant] = {}
            for label, count in {"preflight": 1, **scheduled["counts"]}.items():
                subset = [row for row in rows if row["build"] == variant and row["workload"] == label]
                matrix[variant][label] = metrics.summarize_rows(subset, "quic", label, count, hashes,
                                                                f"{series}/{variant}/{label}", problems, SIZES)
        budgets = budget_comparison(matrix, scheduled["counts"], metrics.LIMITS)
        return {"boot_id": runtime["boot_id"], "vcpus": runtime["vcpus"],
                "archive_sha256": digest(folder / "raw.tar.gz"), "measurements": matrix,
                "preflight": probes, "failures": failures, "problems": problems, "budgets": budgets}


def budget_comparison(matrix, counts, limits):
    output = {}
    for label, count in counts.items():
        baseline, candidate = [matrix[variant][label] for variant in MODES]
        if any(arm["delivered"] != count for arm in (baseline, candidate)):
            output[label] = {"available": False, "ratios": {}, "passes": {}}
            continue
        ratios = {key: candidate[key] / baseline[key] for key in limits}
        passes = {key: value >= limits[key] if key == "goodput_mbit_s_p50" else value <= limits[key]
                  for key, value in ratios.items()}
        output[label] = {"available": True, "ratios": ratios, "passes": passes}
    return output


def atomic_write(path, data):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as handle:
        tmp = Path(handle.name)
        try:
            json.dump(data, handle, ensure_ascii=False, sort_keys=True, indent=2)
            handle.write("\n")
            handle.close()
            tmp.replace(path)
        finally:
            tmp.unlink(missing_ok=True)


def verify(root, repo):
    tools = open_tools(repo)
    _, digest, read, _, _, _ = tools
    paired = repo / ".planning/labs/04-quic/paired"
    registered = root / "registration.json"
    info = read(registered)
    gate_path = paired / "evidence/result.json"
    gate = read(gate_path)
    check_gate(gate)
    subprocess.run([sys.executable, "-B", str(paired / "verify.py"), str(paired / "evidence")],
                   check=True, stdout=subprocess.DEVNULL)
    phase1 = repo / ".planning/labs/01-dpi"
    paired_registration = paired / "evidence/registration.json"
    cli = read(paired_registration)["staged_sha256"]["cli"]
    require(info["schema"] == 1 and info["gate_result_sha256"] == digest(gate_path)
            and info["gate_registration_sha256"] == digest(paired_registration)
            and info["sizes"] == SIZES and info["bounds"] == BOUNDS and set(info["series"]) == set(COUNTS)
            and info["image_sha256"] == read(phase1 / "provision/provision.json")["image_sha256"]
            and info["runner_sha256"] == digest(HERE / "host.py"),
            "registration, gate or benchmark inputs differ")
    require(set(info["builds"]) == set(MODES), "wrong build inventory")
    for variant, manifest in info["builds"].items():
        require(manifest["profile"] == "release" and manifest["executables"]["easytier-core"] == gate["builds"][variant]
                and manifest["executables"]["easytier-cli"] == cli, "cost build differs from paired release")
    decision = read(root / "decision.json")
    require(decision == {"schema": 1, "cost": "pending", "reason": "delivery_gate_passed",
                         "gate_result_sha256": digest(gate_path),
                         "gate_registration_sha256": digest(paired_registration),
                         "registration_sha256": digest(registered)}, "cost decision differs from the verified gate")
    fixtures = {
        "dpi0_lab.py": repo / ".planning/spikes/001-dpi-baseline/run_lab.py",
        "cost_fixture.py": repo / ".planning/spikes/011-transport-cost/run_lab.py",
        "transfer.py": repo / ".planning/spikes/011-transport-cost/transfer.py",
        "cost_guest.py": HERE / "guest.py",
    }
    staged = info["staged_sha256"]
    require(staged == {"core": gate["builds"]["v1"], "candidate-core": gate["builds"]["v2"], "cli": cli,
                       **{name: digest(path) for name, path in fixtures.items()}},
            "staged fixture or executable digest mismatch")
    series = {label: verify_series(root / label, info, label, tools) for label in COUNTS}
    require(len({data["boot_id"] for data in series.values()}) == 2
            and len({data["vcpus"] for data in series.values()}) == 1, "cost repetitions reused VM or differed in CPUs")
    available = all(not (block["failures"] or block["problems"]) and set(block["preflight"]) == set(MODES)
                    for block in series.values())
    budgets = [budget for block in series.values() for budget in block["budgets"].values()]
    status = "inconclusive"
    if available and all(record["available"] for record in budgets):
        status = "observed_pass" if all(all(record["passes"].values()) for record in budgets) else "observed_fail"
    return {"schema": 1, "status": status, "gate_result_sha256": digest(gate_path),
            "registration_sha256": digest(registered), "series": series}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="?", type=Path)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--write-result", action="store_true")
    parser.add_argument("--project", type=Path, default=HERE.parents[3] if len(HERE.parents) >= 4 else None)
    args = parser.parse_args()
    if args.self_test:
        from test_verify import self_test
        print(json.dumps(self_test()))
        return
    if args.root is None or args.project is None:
        parser.error("provide the evidence root and the project path")
    try:
        result = verify(args.root.resolve(), args.project.resolve())
        saved = args.root / "result.json"
        if args.write_result:
            atomic_write(saved, result)
        else:
            require(json.loads(saved.read_text()) == result, "saved result differs from recomputation")
        print(json.dumps({"status": result["status"], "budgets": {
            label: data["budgets"] for label, data in result["series"].items()}}))
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"invalid evidence: {error}\n")


if __name__ == "__main__":
    main()
