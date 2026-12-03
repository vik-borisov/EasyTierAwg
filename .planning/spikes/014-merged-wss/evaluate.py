#!/usr/bin/env python3
"""Verify raw GSD 014 observations against the frozen binaries and GSD 013 gates."""

import argparse
import json
from pathlib import Path
import sys

from bench import check_build
import clean_verify
import verify
from tls_capture import inspect_capture, pcap_packets, tcp_packet


def build_hashes(builds, _candidate=None):
    if set(builds) != {"main", "candidate"}:
        raise ValueError("two builds required")
    for role, record in builds.items():
        check_build(role, record)
    for key in clean_verify.TOOLCHAIN:
        left, right = builds["main"][key], builds["candidate"][key]
        if key == "zig":
            left, right = left.removeprefix("zig "), right.removeprefix("zig ")
        if left != right:
            raise ValueError(f"different build settings: {key}")
    return {role: record["executables"]["easytier-core"] for role, record in builds.items()}


def admission(root, full_hello):
    results = verify.read_json(root / "results.json")
    cases = {"authorized", "untrusted-ca", "wrong-peer-key", "wrong-secret"}
    verify.require(set(results) == cases, "incomplete admission controls")
    for case, row in results.items():
        expected = case == "authorized"
        verify.require(row["counts"] == [int(expected)] * 2 and row["admitted"] is expected,
                       f"unexpected admission for {case}")
        if full_hello:
            verify.require(row["rpc_samples"] >= 2 and row["max_routed_tunnels"] == row["counts"],
                           f"{case}: inconsistent routed peers during the observation")
            delivery = row["delivery"]
            verify.require(delivery["status"] == ("verified" if expected else "not-connected"),
                           f"{case}: unexpected application connection")
            if expected:
                for key, sender in (("a_to_b", "client"), ("b_to_a", "server")):
                    digest = clean_verify.payload_hash(14, "short", sender)
                    verify.require(delivery[key]["bytes"] == verify.SIZE and delivery[key]["sha256"] == digest,
                                   f"incorrect control payload for {sender}")
        attempts = []
        for side in ("a", "b"):
            pcap = root / f"{case}-{side}.pcap"
            if full_hello:
                hellos = inspect_capture(pcap, verify.PORT)["flows"]
                verify.require(any(flow["client_hello"] and flow["client_hello"]["sni"] == [verify.HOST]
                                   and flow["server_hello"] and flow["server_hello"]["negotiated_version"] == "TLS1.3"
                                   for flow in hellos), f"{case}: TLS connection to the service was not observed on {side}")
            flows = []
            for frame in pcap_packets(pcap):
                pkt = tcp_packet(frame)
                if pkt:
                    src, dst, seq, flags, _, _ = pkt
                    if src[0] == verify.CLIENT and dst[1] == verify.PORT and flags & 0x12 == 0x02:
                        key = (dst[0], src[1], seq)
                        if key not in flows:
                            flows.append(key)
            attempts.append([ip for ip, _, _ in flows])
        verify.require(attempts[0] and attempts[0] == attempts[1] and attempts == row["attempted_ips"],
                       f"missing or inconsistent connection attempts for {case}")
    return results


def matrix_report(matrix):
    builds = verify.read_json(matrix / "builds.json")
    build_hashes(builds)
    runs = {}
    for series, trials, controls in (("main", 20, 5), ("replay", 10, 3)):
        fault = verify.verify_series(matrix / series, builds, verify.ROLES, trials, controls)
        verify.require(fault["controls_ok"] and fault["fault"] == "drop", "invalid fault controls")
        # A missing tunnel poll alone cannot establish that TCP was unavailable.
        for line in (matrix / series / "trials.jsonl").read_text().splitlines():
            trial = json.loads(line)
            if trial["timing_class"] == "unavailable":
                blocked = set(trial["blocked_addresses"])
                attempted = set(trial["dial"]["syn_attempts"][0])
                verify.require(attempted and attempted <= blocked,
                               f"{series}: failed session attempted a reachable IP; inspect the two captures")
        conditions = [fault["conditions"][arm] for arm in ("drop-a-first", "drop-b-first")]
        delta = 100 * sum(c["candidate"].get("delivered_4s", 0) - c["main"].get("delivered_4s", 0)
                          for c in conditions) / (2 * trials)
        runs[series] = {"partial_gain_pp": delta, "matrix": fault, "pass": delta >= 20}
    verify.require(runs["main"]["matrix"]["seed"] != runs["replay"]["matrix"]["seed"], "repeated seed")
    return {"builds": build_hashes(builds), "admission": admission(matrix / "admission", False), "series": runs}


def report(matrix, cost, controls):
    result = matrix_report(matrix)
    if cost is not None:
        if controls is None:
            raise ValueError("supply the separate control run with full TLS captures")
        build_hashes(verify.read_json(controls / "builds.json"))
        result["admission_repeat"] = admission(controls / "admission", True)
        for series, short, bulk in (("main", 100, 5), ("replay", 20, 2)):
            run = result["series"][series]
            workloads = {name: clean_verify.workload_report(cost / f"{series}-{name}", name, count, None, build_hashes)
                         for name, count in (("short", short), ("bulk", bulk))}
            verify.require(all(w["seed"] == run["matrix"]["seed"] for w in workloads.values()), "series seed mismatch")
            run["clean"] = workloads
            run["pass"] = run["pass"] and all(w["pass"] for w in workloads.values())
        result["verdict"] = "PASS" if all(run["pass"] for run in result["series"].values()) else "FAIL"
    else:
        result["verdict"] = "MATRIX_ONLY"
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("matrix", type=Path)
    parser.add_argument("cost", type=Path, nargs="?", help="omit for the fault matrix and admission checks only")
    parser.add_argument("--controls", type=Path, help="supplementary guest run with full admission captures")
    args = parser.parse_args()
    result = report(args.matrix, args.cost, args.controls)
    print(json.dumps(result, indent=2, sort_keys=True))
    sys.exit(result["verdict"] == "FAIL")
