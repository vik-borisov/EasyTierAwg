#!/usr/bin/env python3
"""Verify trial evidence and compare the documented clean-path budgets."""

import argparse
from collections import defaultdict
import hashlib
import json
import math
from pathlib import Path
import re
import statistics
import sys
import tempfile
from urllib.parse import urlparse


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "003-metadata-shaping"))
from compare import inspect


REVISIONS = {"main": "dd29164cd92f31c0fdf62c3040a2c27459397327",
             "privacy": "97754601fd4dab63c8f1d338a7a116cbcc266c12"}
TRANSPORTS = ("tcp", "wss")
SIZES = {"short": 262144, "bulk": 268435456}
SUSTAINED_SIZES = {"short": SIZES["short"], "sustained": 4 * 1024**3}
OUTER = ("192.0.2.1", "192.0.2.2")
INNER = ("10.203.42.1", "10.203.42.2")
PORT = 31123
LIMITS = {"first_useful_ms_p95": 1.25, "goodput_mbit_s_p50": .85, "wire_tx_bytes_p50": 1.20}
ENVIRONMENT = ("target", "profile", "features", "rustc", "cargo", "zig", "locked", "offline")


def expected_hashes(seed, sizes=SIZES):
    results = {}
    for workload, size in sizes.items():
        results[workload] = {}
        for sender in ("client", "server"):
            digest = hashlib.sha256()
            chunk = 1 << 20
            fixture_size = min(size, SIZES["bulk"])
            with tempfile.TemporaryFile() as fixture:
                for offset in range(0, fixture_size, chunk):
                    label = f"dpi11/{seed}/{workload}/{sender}/{offset}".encode()
                    piece = hashlib.shake_256(label).digest(min(fixture_size - offset, chunk))
                    digest.update(piece)
                    if size > fixture_size:
                        fixture.write(piece)
                for _ in range(1, size // fixture_size):
                    fixture.seek(0)
                    for piece in iter(lambda: fixture.read(chunk), b""):
                        digest.update(piece)
            results[workload][sender] = digest.hexdigest()
    return results


def endpoint(peer, field):
    url = urlparse(peer[field]["url"])
    return url.scheme, url.hostname, url.port


def measure_row(row, transport, workload, hashes, sizes=SIZES):
    if row["stage"] != "complete":
        raise ValueError("successful row stopped before completing the transfer")
    peers = row["tunnels"]
    if [[peer["tunnel_type"] for peer in node] for node in peers] != [[transport], [transport]]:
        raise ValueError("configured transport was not observed on both peers")
    left, right = (node[0] for node in peers)
    local = endpoint(left, "local_addr")
    server = transport, OUTER[1], PORT
    if (local[:2] != (transport, OUTER[0]) or not local[2]
            or endpoint(left, "resolved_remote_addr") != server
            or endpoint(right, "local_addr") != server or endpoint(right, "resolved_remote_addr") != local):
        raise ValueError("active tunnel endpoints do not match the test pair")
    if len(row["routes"]) != 2 or any(
        not route.startswith(destination + " ") or not re.search(r"\bdev dpitun\b", route)
        for route, destination in zip(row["routes"], reversed(INNER))
    ):
        raise ValueError("one or both overlay routes missed TUN")
    size = sizes[workload]
    outgoing, reply = row["a_to_b"], row["b_to_a"]
    for observed, sender in ((outgoing, "client"), (reply, "server")):
        if observed["bytes"] != size or observed["sha256"] != hashes[workload][sender]:
            raise ValueError(f"{sender} payload has wrong length or SHA-256")
    start, first, last = row["start_ns"], outgoing["first_byte_ns"], reply["last_byte_ns"]
    timeline = (start, first, outgoing["last_byte_ns"], reply["first_byte_ns"], last)
    if list(timeline) != sorted(timeline) or not start < first < last:
        raise ValueError("invalid monotonic transfer timestamps")
    wire = row["wire_tx_bytes"]
    if len(wire) != 2 or any(type(counter) is not int or counter < size for counter in wire):
        raise ValueError("invalid veth byte counters")
    return ((first - start) / 1e6, (last - first) / 1e9, 16000 * size / (last - first), sum(wire))


def check_order(rows, problems):
    for offset in range(0, len(rows), 2):
        pair = rows[offset:offset + 2]
        if (len(pair) != 2 or {row["build"] for row in pair} != set(REVISIONS)
                or len({(row["workload"], row["transport"], row["trial"]) for row in pair}) != 1):
            problems.append(f"non-adjacent A/B observations at row {offset + 1}")


def summarize_rows(rows, transport, workload, expected, hashes, label, problems, sizes):
    if sorted(row["trial"] for row in rows) != list(range(1, expected + 1)):
        problems.append(f"{label}: missing or duplicate trial number")
    samples, failed = [], []
    for row in rows:
        if not row.get("ok"):
            failed.append({"trial": row["trial"], "stage": row["stage"], "error": row.get("error")})
            continue
        try:
            samples.append(measure_row(row, transport, "short" if workload == "preflight" else workload, hashes, sizes))
        except (ValueError, KeyError) as error:
            problems.append(f"{label} trial {row['trial']}: {error}")
    result = {"delivered": len(samples), "attempted": len(rows), "failed": failed}
    if samples and workload == "sustained":
        initial, elapsed, goodput, wire = samples[0]
        result.update(initial_data_ms=initial, payload_seconds=elapsed, goodput_mbit_s=goodput, wire_tx_bytes=wire)
    elif samples:
        first, elapsed, goodput, wire = map(sorted, zip(*samples))
        result.update(first_useful_ms_p95=first[math.ceil(0.95 * len(first)) - 1],
                      first_useful_ms_p50=statistics.median(first), payload_seconds_p50=statistics.median(elapsed),
                      goodput_mbit_s_p50=statistics.median(goodput), wire_tx_bytes_p50=statistics.median(wire))
    return result


def compare(matrix, counts):
    results = {}
    for transport in TRANSPORTS:
        for workload in ("short", "bulk"):
            label = f"{transport}-{workload}"
            baseline, privacy = (matrix[f"{role}-{label}"] for role in REVISIONS)
            minimum = counts[workload] - int(workload == "short" and counts[workload] >= 100)
            available = min(baseline["delivered"], privacy["delivered"]) >= minimum
            ratios, passes = {}, {}
            if available:
                for metric, threshold in LIMITS.items():
                    ratio = privacy[metric] / baseline[metric]
                    ratios[metric] = ratio
                    passes[metric] = ratio >= threshold if metric == "goodput_mbit_s_p50" else ratio <= threshold
            results[label] = {"availability_gate_pass": available, "ratios_privacy_over_main": ratios,
                              "metric_budget_passes": passes, "all_budgets_pass": available and all(passes.values())}
    return results


def verify(root, provenance, expected_counts, seed, sustained=False):
    manifest = json.loads((root / "lab-manifest.json").read_text())
    problems = []
    sizes = SUSTAINED_SIZES if sustained else SIZES
    if any(manifest.get(field) != expected for field, expected in {
        "schema": 1, "sizes": sizes, "underlay": list(OUTER), "overlay": list(INNER), "port": PORT,
        "mtu": 1280, "workers": 1, "secure_mode": True, "architecture": "aarch64",
        "trials": expected_counts["short"], "bulk_trials": expected_counts["bulk"], "seed": seed,
    }.items()):
        problems.append("unexpected isolation, fixture, seed or trial configuration")
    for role, revision in REVISIONS.items():
        build, recorded = provenance[role], manifest["binaries"][role]
        if (recorded["source"] != revision or build["source"] != revision
                or any(recorded.get(field) != build.get(field) for field in ENVIRONMENT)
                or any(recorded[f"{binary}_sha256"] != build["executables"][f"easytier-{binary}"]
                       for binary in ("core", "cli"))):
            problems.append(f"{role}: provenance or digest mismatch")
    matched_toolchain = all(
        provenance["main"].get(field) is not None
        and provenance["main"][field] == provenance["privacy"].get(field) for field in ENVIRONMENT
    )
    hashes = expected_hashes(seed, sizes)
    if manifest["payload_sha256"] != hashes:
        problems.append("synthetic fixture digests do not match")
    rows = [json.loads(line) for line in (root / "trials.jsonl").read_text().splitlines()]
    check_order(rows, problems)
    grouped = defaultdict(list)
    for row in rows:
        grouped[row["build"], row["transport"], row["workload"]].append(row)
    matrix, captures = {}, {}
    counts = {"preflight": 1, "sustained": 1} if sustained else {"preflight": 1, **expected_counts}
    arms = {(role, transport, workload) for role in REVISIONS for transport in TRANSPORTS for workload in counts}
    if set(grouped) != arms:
        problems.append("unexpected combination or missing measurement arm")
    for role, transport, workload in sorted(arms):
        label = f"{role}-{transport}-{workload}"
        matrix[label] = summarize_rows(grouped[role, transport, workload], transport, workload, counts[workload],
                                       hashes, label, problems, sizes)
        if workload == "preflight":
            if matrix[label]["delivered"] != 1:
                problems.append(f"{label}: transport and payload preflight did not deliver")
            captures[label] = {side: inspect(root / f"{role}-{transport}-{side}.pcap", PORT,
                                              role == "privacy" or transport == "wss", problems)
                               for side in ("a", "b")}
    budgets = None if sustained else compare(matrix, counts)
    return {"evidence_ok": not problems, "matched_build_toolchain": matched_toolchain,
            "manifest": manifest, "matrix": matrix, "preflight_captures": captures,
            "budget_limits": LIMITS, "budgets": budgets, "problems": problems}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--main-provenance", type=Path, required=True)
    parser.add_argument("--privacy-provenance", type=Path, required=True)
    parser.add_argument("--trials", type=int, required=True)
    parser.add_argument("--bulk-trials", type=int, required=True)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--sustained", action="store_true", help="verify the single long sanity observation per arm")
    args = parser.parse_args()
    if min(args.trials, args.bulk_trials) < 1:
        parser.error("trial counts must be positive")
    if args.sustained and (args.trials, args.bulk_trials) != (1, 1):
        parser.error("the sustained mode requires both trial arguments set to 1")
    provenance = {role: json.loads(getattr(args, f"{role}_provenance").read_text()) for role in REVISIONS}
    try:
        report = verify(args.evidence, provenance, {"short": args.trials, "bulk": args.bulk_trials},
                        args.seed, args.sustained)
    except (OSError, KeyError, TypeError, ValueError) as error:
        report = {"evidence_ok": False, "problems": [str(error)]}
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["evidence_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
