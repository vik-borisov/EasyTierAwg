#!/usr/bin/env python3
"""Recompute the phase 2 decision using local evidence, without starting either peer."""

import argparse
import json
import math
from pathlib import Path
import subprocess
import sys

WSS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(WSS.parent / "01-dpi"))
from check import file_digest, read, require


def offline(script, *arguments):
    command = [sys.executable, "-B", str(WSS / script), *map(str, arguments)]
    return json.loads(subprocess.check_output(command, text=True))


def reference(path):
    return {"path": path.relative_to(WSS).as_posix(), "sha256": file_digest(path)}


LIMITS = {"first_byte_p95_ms": 1.25, "goodput_median_mbps": 0.85, "wire_median_bytes": 1.20}
PAIRS = {"main": {"short": 100, "bulk": 5}, "replay": {"short": 20, "bulk": 2}}


def cost_outcome(report, core):
    require(report["limits"] == LIMITS and set(report["series"]) == set(PAIRS), "different budgets or series")
    passed = True
    for series, workloads in PAIRS.items():
        require(set(report["series"][series]) == set(workloads), "missing or unexpected workload")
        for workload, pairs in workloads.items():
            row = report["series"][series][workload]
            require(row["builds"]["candidate"] == core, "cost was measured with a different ELF")
            for role in ("main", "candidate"):
                arm = row["per_build"][role]
                require(arm["attempted"] == arm["delivered"] == pairs, "incomplete cost comparison")
            values = row["candidate_over_main"]
            require(set(values) == set(LIMITS)
                    and all(type(x) in (float, int) and math.isfinite(x) and x > 0 for x in values.values()),
                    "invalid cost ratio")
            gates = {key: values[key] >= limit if key == "goodput_median_mbps" else values[key] <= limit
                     for key, limit in LIMITS.items()}
            require(row["gates"] == gates and row["pass"] is all(gates.values()), "inconsistent budget verdict")
            passed = passed and row["pass"]
    require(report["decision"] == ("PASS" if passed else "FAIL"), "inconsistent cost verdict")
    return "pass" if passed else "fail"


def delivery_delta(base_ok, candidate_ok, per_arm):
    require(per_arm == 10 and all(type(n) is int and 0 <= n <= per_arm for n in (base_ok, candidate_ok)),
            "invalid paired delivery counts")
    return (candidate_ok - base_ok) * 100 // per_arm


def accepted(admission, cost, deltas):
    return (admission == "pass" and cost == "pass" and len(deltas) == 2
            and all(type(delta) is int and delta >= 20 for delta in deltas))


def previous_build():
    root = WSS / "evidence/cost-clean"
    manifest = WSS / "build.json"
    core = read(manifest)["executables"]["easytier-core"]
    result = offline("bench/archive.py", root / "accepted", "--compare", root / "result.json")
    admission_files = []
    for location in ("interop", "interop/wire"):
        evidence = WSS / location
        report = offline(location + "/verify.py", evidence / "evidence")
        require(report["verified"] and report == read(evidence / "result.json"), f"{location} receipt mismatch")
        admission_files.append(reference(evidence / "result.json"))
    return {"core_sha256": core, "manifest": reference(manifest),
            "admission": "pass", "admission_results": admission_files, "cost": cost_outcome(result, core),
            "cost_result": reference(root / "result.json")}


def recorded_delivery(core):
    blocks = {}
    for name in ("block-1", "block-2"):
        evidence = WSS / "evidence" / name
        if not evidence.exists():
            blocks[name] = {"status": "unmeasured", "delta_pp": None}
            continue
        block = offline("verify.py", "--block", evidence)
        require(block["verified"] and block["mode"] == name, f"invalid {name} evidence")
        require(block["identities"]["candidate_sha256"] == core, f"{name} belongs to another build")
        arms = [block["counts"][role + "/on"] for role in ("baseline", "candidate")]
        require(all(arm["registered"] == arm["valid"] == 10 for arm in arms), f"incomplete {name}")
        base, candidate = [arm["delivered"] for arm in arms]
        blocks[name] = {"status": "measured", "baseline": [base, 10], "candidate": [candidate, 10],
                        "delta_pp": delivery_delta(base, candidate, 10)}
    return blocks


def derive():
    root = WSS / "evidence/cost-diagnosis"
    diagnosis = offline("bench/diagnose/verify.py", root)
    require(diagnosis == read(root / "result.json") and
            diagnosis["registration_sha256"] == file_digest(root / "registration.json"), "diagnosis receipt mismatch")
    require(diagnosis["decision"] == "inconclusive", "localized cause requires a separately verified repair result")
    previous = previous_build()
    delivery = recorded_delivery(previous["core_sha256"])
    deltas = [row["delta_pp"] for row in delivery.values()]
    return {"requirement": "WSS-01", "diagnosis": diagnosis["decision"],
            "diagnosis_result": reference(root / "result.json"), "previous": previous,
            "repair": {"status": "not_built", "admission": "not_run", "cost": "not_run"},
            "delivery_core_sha256": previous["core_sha256"],
            "delivery_status": "measured" if all(value is not None for value in deltas) else "unmeasured",
            "delivery": delivery,
            "status": "accepted" if accepted(previous["admission"], previous["cost"], deltas) else "open"}


def self_test():
    for admission, cost, deltas in [("admission_failed", "pass", [20, 20]),
                                   ("pass", "invalid", [20, 20]), ("pass", "fail", [20, 20]),
                                   ("not_run", "not_run", [None, None]), ("pass", "pass", [None, 20]),
                                   ("pass", "pass", [20, 10]), ("pass", "pass", [20])]:
        require(not accepted(admission, cost, deltas), "incomplete receipt was accepted")
    require(accepted("pass", "pass", [delivery_delta(1, 3, 10), delivery_delta(4, 6, 10)]),
            "inclusive delivery boundary failed")
    report = read(WSS / "evidence/cost-clean/result.json")
    for series in report["series"].values():
        for row in series.values():
            row.update(candidate_over_main=dict(LIMITS), gates=dict.fromkeys(LIMITS, True))
            row["pass"] = True
    report["decision"] = "PASS"
    core = read(WSS / "build.json")["executables"]["easytier-core"]
    require(cost_outcome(report, core) == "pass", "inclusive cost boundary failed")
    row = report["series"]["replay"]["bulk"]
    row["candidate_over_main"]["goodput_median_mbps"] = math.nextafter(0.85, 0)
    row["gates"]["goodput_median_mbps"] = row["pass"] = False
    report["decision"] = "FAIL"
    require(cost_outcome(report, core) == "fail", "throughput below the boundary was accepted")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("decision", type=Path, nargs="?")
    cli.add_argument("--self-test", action="store_true")
    cli.add_argument("--write", action="store_true", help="create the decision file after independent verification")
    args = cli.parse_args()
    if args.write and (not args.decision or args.self_test):
        cli.error("--write requires a decision path")
    if args.self_test:
        self_test()
        return
    result = derive()
    if args.write:
        with args.decision.open("x") as stream:
            print(json.dumps(result, indent=2, ensure_ascii=False), file=stream)
    elif args.decision:
        require(read(args.decision) == result, "published WSS-01 decision differs from verified inputs")
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
