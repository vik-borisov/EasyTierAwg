#!/usr/bin/env python3
"""Compare the two clean-path WSS workloads against the pinned main build."""

import argparse
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import re
import statistics
import sys
from urllib.parse import urlsplit

from verify import check_preflight


HERE = Path(__file__).resolve().parent
MAIN = HERE.parent / "012-wss-version-compat/evidence/main-build.json"
BASELINE = "33aa1cecb4b62fd90fee953bc4a23c4bc97b05f4"
ROLES = ("main", "candidate")
SOURCE = "192.0.2.1"
ADDRESSES = {"192.0.2.2", "192.0.2.3"}
OVERLAY = ("10.203.42.1", "10.203.42.2")
PORT = 4433
SIZES = {"short": 256 * 1024, "bulk": 256 * 1024 * 1024}
LIMITS = {"first_byte_p95_ms": 1.25, "goodput_median_mbps": 0.85, "wire_median_bytes": 1.20}
TOOLCHAIN = ("cargo_lock_sha256", "target", "profile", "features", "rustc", "cargo", "zig", "offline", "locked")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_json(path):
    return json.loads(path.read_text())


def payload_hash(seed, workload, sender):
    size = SIZES[workload]
    digest = hashlib.sha256()
    step = 1024 * 1024
    for offset in range(0, size, step):
        label = f"dpi11/{seed}/{workload}/{sender}/{offset}".encode()
        digest.update(hashlib.shake_256(label).digest(min(size - offset, step)))
    return digest.hexdigest()


def endpoint(tunnel, field):
    parsed = urlsplit(tunnel[field]["url"])
    require(parsed.scheme == "wss", f"{field}: expected WSS endpoint")
    return parsed.hostname, parsed.port


def sample(row, size, hashes):
    require(row["ok"] is True and row["stage"] == "complete", "delivery did not complete")
    require(row["blocked_addresses"] == [] and not row["fault_counters"], "fault active on clean path")
    order = row["dns"]["order"]
    require(row["dns"]["resolved_order"] == order, "configured and resolved address order differ")
    responses = [q for q in row["dns"]["queries"] if q["name"] == "dpi-edge.test" and q["type"] == 1]
    require(responses and all(q["addresses"] == order and q["source"] == SOURCE for q in responses),
            "no matching A response during the EasyTier attempt")
    client, server = row["tunnels"]
    require(len(client) == len(server) == 1, "expected exactly one active tunnel on each peer")
    left, right = client[0], server[0]
    require(left["tunnel_type"] == right["tunnel_type"] == "wss", "wrong active transport")
    local = endpoint(left, "local_addr")
    peer = endpoint(left, "resolved_remote_addr")
    require(local[0] == SOURCE and local[1] and peer[0] in ADDRESSES and peer[1] == PORT,
            "unexpected client TCP endpoints")
    require(left["remote_addr"]["url"] == "wss://dpi-edge.test:4433/peer#easytier-tls=verify",
            "unexpected configured WSS peer")
    server_listener = endpoint(right, "local_addr")
    require(endpoint(right, "resolved_remote_addr") == local
            and server_listener in (peer, ("0.0.0.0", PORT))
            and row["dial"]["server_socket"] == [f"{peer[0]}:{peer[1]}", f"{local[0]}:{local[1]}"],
            "server TCP endpoints disagree with client")
    require(row["dial"]["selected_address"] == peer[0], "recorded selection disagrees with active tunnel")
    require(len(row["routes"]) == 2, "missing overlay routes")
    for route, source, destination in zip(row["routes"], OVERLAY, reversed(OVERLAY)):
        require(route.split()[0] == destination and re.search(r"\bdev dpitun\b", route)
                and re.search(rf"\bsrc {re.escape(source)}\b", route),
                "payload did not use both expected TUN routes")
    outgoing, reply = row["a_to_b"], row["b_to_a"]
    for obs, side in ((outgoing, "client"), (reply, "server")):
        require(obs["bytes"] == size and obs["sha256"] == hashes[side], f"{side} payload mismatch")
    start, first, last = row["start_ns"], outgoing["first_byte_ns"], reply["last_byte_ns"]
    require(0 < start < first <= outgoing["last_byte_ns"] <= reply["first_byte_ns"] <= last and first < last,
            "inconsistent monotonic payload timestamps")
    wire = row["wire_tx_bytes"]
    require(len(wire) == 2 and all(type(n) is int and n >= size for n in wire), "bad outer byte counters")
    return ((first - start) / 1e6, 16000 * size / (last - first), sum(wire))


def check_builds(observed, candidate):
    pinned = {"main": read_json(MAIN), "candidate": read_json(candidate)}
    require(pinned["main"]["source"] == BASELINE, "main source does not match GSD 012")
    patch = hashlib.sha256((HERE / "candidate.patch").read_bytes()).hexdigest()
    require(pinned["candidate"]["source"] == BASELINE and pinned["candidate"]["patch_sha256"] == patch
            and observed["candidate"]["patch_sha256"] == patch and observed["main"].get("patch_sha256") is None,
            "candidate patch or base revision mismatch")
    require(pinned["main"]["executables"]["easytier-core"] != pinned["candidate"]["executables"]["easytier-core"],
            "candidate and baseline core binaries are identical")
    for role, expected in pinned.items():
        recorded = observed[role]
        for field in ("source", "executables", *TOOLCHAIN):
            require(recorded[field] == expected[field], f"{role}: provenance differs at {field}")
    for field in TOOLCHAIN:
        require(pinned["main"][field] == pinned["candidate"][field], f"unmatched build parameters at {field}")
    return {role: row["executables"]["easytier-core"] for role, row in pinned.items()}


def workload_report(root, workload, expected, candidate, validate_builds=check_builds):
    manifest = read_json(root / "lab-manifest.json")
    recorded_builds = read_json(root.parent / "builds.json")
    builds = validate_builds(recorded_builds, candidate)
    require(manifest["build_sha256"] == {role: row["executables"] for role, row in recorded_builds.items()},
            "guest binary hashes differ from the staged binaries")
    size = SIZES[workload]
    seed = manifest["seed"]
    required = {"schema": 1, "condition": "clean", "workload": workload, "roles": list(ROLES),
                "payload_bytes": size, "trials": expected, "hostname": "dpi-edge.test", "port": PORT,
                "path": "/peer", "client_address": SOURCE, "mtu": 1280, "strict": True,
                "fixture": "dpi11-shake256"}
    require(all(manifest[key] == value for key, value in required.items())
            and set(manifest["addresses"]) == ADDRESSES, "wrong measurement manifest")
    check_preflight(root)
    hashes = {side: payload_hash(seed, workload, side) for side in ("client", "server")}
    rows = [json.loads(line) for line in (root / "trials.jsonl").read_text().splitlines()]
    require(len(rows) == 2 * expected, "wrong number of attempts")
    values = {role: [] for role in ROLES}
    seen = set()
    order = Counter()
    for pos in range(0, len(rows), 2):
        a, b = rows[pos:pos + 2]
        require({a["build"], b["build"]} == set(ROLES) and a["trial"] == b["trial"], "non-adjacent A/B pair")
        trial = a["trial"]
        require(type(trial) is int and 1 <= trial <= expected and trial not in seen, "missing or repeated pair ID")
        seen.add(trial)
        order[a["build"]] += 1
        require(a["dns"]["order"] == b["dns"]["order"], "resolver order changed within a pair")
        for row in (a, b):
            require(row["condition"] == "clean" and row["workload"] == workload, "wrong condition or workload")
            require(len(row["dns"]["order"]) == 2 and set(row["dns"]["order"]) == ADDRESSES, "wrong address set")
            try:
                values[row["build"]].append(sample(row, size, hashes))
            except (ValueError, KeyError) as error:
                raise ValueError(f"{workload} pair {trial} {row['build']}: {error}") from error
    require(len(order) == 2 and abs(order["main"] - order["candidate"]) <= 1, "unbalanced A/B launch order")
    per_build = {}
    for role, measurements in values.items():
        latency, goodput, wire = zip(*measurements)
        per_build[role] = {
            "delivered": len(measurements), "attempted": expected,
            "first_byte_p95_ms": sorted(latency)[math.ceil(0.95 * len(latency)) - 1],
            "goodput_median_mbps": statistics.median(goodput), "wire_median_bytes": statistics.median(wire),
        }
    ratios = {key: per_build["candidate"][key] / per_build["main"][key] for key in LIMITS}
    gates = {key: ratio >= LIMITS[key] if key == "goodput_median_mbps" else ratio <= LIMITS[key]
             for key, ratio in ratios.items()}
    return {"builds": builds, "seed": seed, "first_in_pair": dict(order), "per_build": per_build,
            "candidate_over_main": ratios, "gates": gates, "pass": all(gates.values())}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--short", required=True, type=Path, help="directory with clean 256 KiB observations")
    parser.add_argument("--bulk", required=True, type=Path, help="directory with clean 256 MiB observations")
    parser.add_argument("--candidate-provenance", type=Path, required=True)
    parser.add_argument("--series", choices=("main", "replay"), required=True)
    args = parser.parse_args()
    counts = {"short": 100, "bulk": 5} if args.series == "main" else {"short": 20, "bulk": 2}
    try:
        matrix = {key: workload_report(getattr(args, key), key, count, args.candidate_provenance)
                  for key, count in counts.items()}
        require(matrix["short"]["seed"] == matrix["bulk"]["seed"], "workloads belong to different series")
        passed = all(row["pass"] for row in matrix.values())
        report = {"scope": "clean laboratory WSS", "series": args.series, "limits": LIMITS,
                  "workloads": matrix, "decision": "PASS" if passed else "FAIL"}
    except (ValueError, KeyError, TypeError, OSError, IndexError) as error:
        report = {"scope": "clean laboratory WSS", "decision": "INVALID", "error": str(error)}
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["decision"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
