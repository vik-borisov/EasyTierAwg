#!/usr/bin/env python3
"""Independently verify the offline WSS address matrix and compare paired delivery."""

import argparse
from collections import Counter, defaultdict
from hashlib import sha256, shake_256
import json
from pathlib import Path
import re
from statistics import median
import sys
from urllib.parse import urlparse


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "002-wss-https-edge"))
from tls_capture import inspect_capture, pcap_packets, tcp_packet


BASELINE = "33aa1cecb4b62fd90fee953bc4a23c4bc97b05f4"
ROLES = ("main", "candidate")
HOST, PORT, PATH = "dpi-edge.test", 4433, "/peer"
CLIENT, A, B = "192.0.2.1", "192.0.2.2", "192.0.2.3"
ADDRESSES = (A, B)
BLOCKED = {"clean": (), "drop-a-first": (A,), "drop-b-first": (B,), "all-drop": ADDRESSES}
INNER = ("10.203.42.1", "10.203.42.2")
SIZE = 262144


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_json(path):
    return json.loads(path.read_text())


def sha(path):
    digest = sha256()
    with path.open("rb") as stream:
        for data in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(data)
    return digest.hexdigest()


def route_checks(value):
    require(len(value["client"]) == len(value["server"]) == len(ADDRESSES), "missing unicast route")
    for address, client, server in zip(ADDRESSES, value["client"], value["server"]):
        require(client["dst"] == server["dst"] == address and client["dev"] == "dpi-link"
                and client.get("type", "unicast") == "unicast" and client["prefsrc"] == CLIENT
                and server["type"] == "local" and server["dev"] == "lo", "incorrect test address route")


def check_preflight(directory):
    preflight = read_json(directory / "endpoint-preflight.json")
    route_checks(preflight["routes"])
    probes = preflight["probes"]
    require([probe["address"] for probe in probes] == list(ADDRESSES), "missing strict WSS endpoint preflight")
    require(all(probe["status"] == 101 and probe["tls"] == "TLSv1.3" for probe in probes), "preflight TLS/HTTP failure")
    require(re.fullmatch(r"[0-9a-f]{64}", probes[0]["cert_der_sha256"])
            and probes[0]["cert_der_sha256"] == probes[1]["cert_der_sha256"], "different service certificate by address")


def inspect_wire(root, row):
    reports = []
    for entry in row["pcap"]:
        relative = Path(entry["path"])
        pcap = (root / relative).resolve()
        require(relative.parts[:1] == ("pcap",) and pcap.is_relative_to(root.resolve()) and sha(pcap) == entry["sha256"],
                "invalid pcap path or digest")
        require("0 packets dropped by kernel" in pcap.with_suffix(".tcpdump.log").read_text().splitlines(),
                "kernel drops made the packet capture incomplete")
        flows = []
        for frame in pcap_packets(pcap):
            packet = tcp_packet(frame)
            if packet:
                source, destination, sequence, flags, _, _ = packet
                if flags & 0x12 == 0x02 and source[0] == CLIENT and destination[1] == PORT:
                    key = (destination[0], source[1], sequence)
                    if key not in flows:
                        flows.append(key)
        reports.append(([address for address, _, _ in flows], inspect_capture(pcap, PORT)["flows"]))
    require(len(reports) == 2, "expected capture from both endpoints")
    actual = [addresses for addresses, _ in reports]
    require(actual[0] and actual[0] == actual[1] and actual == row["dial"]["syn_attempts"]
            and set(actual[0]) <= set(ADDRESSES), "SYN attempt order differs across evidence")
    return actual[0], [flows for _, flows in reports]


def check_delivery(row, expected, tcp_flows):
    selected = row["dial"]["selected_address"]
    require(selected in ADDRESSES and selected not in row["blocked_addresses"], "invalid selected service address")
    for captures in tcp_flows:
        matching = [flow for flow in captures if flow["server"] == f"{selected}:{PORT}"
                    and flow["client_hello"] and flow["server_hello"]]
        require(any(flow["client_hello"]["sni"] == [HOST]
                    and flow["server_hello"]["negotiated_version"] == "TLS1.3" for flow in matching),
                "selected address lacked observable strict-hostname TLS 1.3 on one endpoint")
    require(len(row["tunnels"]) == 2 and all(len(side) == 1 for side in row["tunnels"]), "unexpected learned peers")
    client, server = [side[0] for side in row["tunnels"]]
    client_local = urlparse(client["local_addr"]["url"])
    configured = urlparse(client["remote_addr"]["url"])
    server_remote = urlparse(server["resolved_remote_addr"]["url"])
    client_remote = urlparse(client["resolved_remote_addr"]["url"])
    server_local = urlparse(server["local_addr"]["url"])
    require(client["tunnel_type"] == server["tunnel_type"] == "wss"
            and all(url.scheme == "wss" for url in (client_local, client_remote, server_local, server_remote))
            and (configured.scheme, configured.hostname, configured.port, configured.path, configured.fragment)
            == ("wss", HOST, PORT, PATH, "easytier-tls=verify")
            and client_local.hostname == server_remote.hostname == CLIENT and client_local.port == server_remote.port
            and client_remote.hostname == selected and server_local.hostname in (selected, "0.0.0.0")
            and client_remote.port == server_local.port == PORT
            and row["dial"]["server_socket"] == [f"{selected}:{PORT}", f"{CLIENT}:{client_local.port}"],
            "CLI did not show reciprocal direct WSS endpoints")
    require(len(row["routes"]) == 2 and all(route.startswith(INNER[1 - side] + " ")
            and re.search(r"\bdev dpitun\b", route) and re.search(rf"\bsrc {re.escape(INNER[side])}\b", route)
            for side, route in enumerate(row["routes"])), "delivery did not use both TUN interfaces")
    forward, reverse = row["a_to_b"], row["b_to_a"]
    require(forward["bytes"] == reverse["bytes"] == SIZE and forward["sha256"] == expected["client"]
            and reverse["sha256"] == expected["server"], "independent payload hashes disagree")
    require(row["start_ns"] < forward["first_byte_ns"] <= forward["last_byte_ns"] <= reverse["first_byte_ns"]
            <= reverse["last_byte_ns"], "invalid monotonic timestamp order")
    elapsed = (reverse["last_byte_ns"] - row["start_ns"]) / 1e6
    require(elapsed == row["delivery_ms"], "delivery milliseconds disagree with last verified byte")
    return elapsed


def verify_series(root, builds, roles, trials, controls):
    manifest = read_json(root / "lab-manifest.json")
    require(all(manifest[key] == expected for key, expected in {
        "schema": 1, "condition": "matrix", "roles": list(roles), "payload_bytes": SIZE, "workload": "short",
        "port": PORT, "hostname": HOST, "path": PATH, "strict": True, "addresses": list(ADDRESSES),
        "client_address": CLIENT, "mtu": 1280, "deadline_seconds": 4, "late_seconds": 8,
        "fixture": "dpi11-shake256", "trials": trials, "control_trials": controls,
    }.items()), "unexpected series configuration")
    fault = manifest["fault"]
    require(fault in ("drop", "reject"), "unknown address fault")
    for role in roles:
        require(manifest["build_sha256"][role] == builds[role]["executables"], "guest executable pins disagree")
    check_preflight(root)
    seed = manifest["seed"]
    expected = {role: sha256(shake_256(f"dpi11/{seed}/short/{role}/0".encode()).digest(SIZE)).hexdigest()
                for role in ("client", "server")}
    observations = defaultdict(dict)
    counters = defaultdict(Counter)
    durations = defaultdict(list)
    for line in (root / "trials.jsonl").read_text().splitlines():
        row = json.loads(line)
        role, arm, trial = row["build"], row["condition"], row["trial"]
        limit = controls if arm in ("clean", "all-drop") else trials
        require(role in roles and arm in BLOCKED and type(trial) is int and 1 <= trial <= limit
                and role not in observations[arm, trial], "invalid matrix key or duplicate role trial")
        require(row["workload"] == "short" and row["blocked_addresses"] == list(BLOCKED[arm]), "address condition changed")
        reverse = arm == "drop-b-first" or (arm in ("clean", "all-drop") and trial % 2 == 0)
        order = list(ADDRESSES[::-1] if reverse else ADDRESSES)
        require(row["dns"]["order"] == row["dns"]["resolved_order"] == order, "resolver order differs from fixture")
        matching_dns = [entry for entry in row["dns"]["queries"] if entry["name"] == HOST and entry["type"] == 1]
        require(matching_dns and all(entry["source"] == CLIENT and entry["addresses"] == order for entry in matching_dns),
                "no matching real client A response after launch")
        route_checks(row["underlay_routes"])
        addresses, reports = inspect_wire(root, row)
        drops = row["fault_counters"]
        require(set(drops) == set(BLOCKED[arm]) and all(count > 0 for address, count in drops.items() if address in addresses),
                "fault did not affect the address actually dialed")
        require(all(count == 0 for address, count in drops.items() if address not in addresses),
                "address fault counter and observed dial disagree")
        require(row["timing_class"] != "error" and "error" not in row, "runtime error prevents comparison")
        cell = counters[arm, role]
        cell["trials"] += 1
        first_blocked = addresses[0] in BLOCKED[arm]
        cell["first_syn_blocked"] += first_blocked
        cell["first_syn_healthy"] += not first_blocked
        elapsed = None
        if row["ok"]:
            require(row["stage"] == "complete" and row["dial"]["selected_address"] in addresses, "ambiguous delivery")
            require(len(row["wire_tx_bytes"]) == 2 and min(row["wire_tx_bytes"]) > SIZE, "invalid link byte observations")
            elapsed = check_delivery(row, expected, reports)
            durations[arm, role].append(elapsed)
            cell["delivered_any"] += 1
            cell["delivered_4s"] += elapsed <= 4000
            cell["delivered_8s"] += elapsed <= 8000
            cell["failed_first_delivered_4s"] += first_blocked and elapsed <= 4000
            cell["failed_first_delivered_8s"] += first_blocked and elapsed <= 8000
            classification = "initial" if elapsed <= 4000 else "late" if elapsed <= 8000 else "after-window"
        else:
            require(row["stage"] == "overlay-admission" and not row["tunnels"]
                    and not row["dial"]["selected_address"], "unavailable trial retained a live peer")
            classification = "unavailable"
        require(classification == row["timing_class"], "delivery window mismatch")
        cell[classification] += 1
        observations[arm, trial][role] = elapsed
    for arm in BLOCKED:
        count = controls if arm in ("clean", "all-drop") else trials
        for trial in range(1, count + 1):
            require(set(observations[arm, trial]) == set(roles), f"incomplete paired measurement {arm} {trial}")
        for role in roles:
            require(counters[arm, role]["trials"] == count, "incorrect arm size")
    summary = {}
    for arm in BLOCKED:
        count = controls if arm in ("clean", "all-drop") else trials
        summary[arm] = {role: {**counters[arm, role], "median_delivery_ms": median(durations[arm, role])
                                if durations[arm, role] else None} for role in roles}
        if tuple(roles) == ROLES:
            for label, deadline in (("4s", 4000), ("8s", 8000)):
                comparisons = Counter()
                for trial in range(1, count + 1):
                    left, right = (observations[arm, trial][role] for role in ROLES)
                    passed = (left is not None and left <= deadline, right is not None and right <= deadline)
                    comparisons[{(True, True): "both", (True, False): "main_only", (False, True): "candidate_only",
                                 (False, False): "neither"}[passed]] += 1
                summary[arm][f"pairs_{label}"] = {key: comparisons[key] for key in ("both", "main_only", "candidate_only", "neither")}
                summary[arm][f"candidate_delta_pp_{label}"] = 100.0 * (comparisons["candidate_only"] - comparisons["main_only"]) / count
    controls_ok = all(counters["clean", role]["delivered_4s"] == controls
                      and counters["all-drop", role]["delivered_any"] == 0 for role in roles)
    return {"seed": seed, "fault": fault, "controls_ok": controls_ok, "conditions": summary}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--main", type=Path, required=True)
    parser.add_argument("--replay", type=Path)
    parser.add_argument("--builds", type=Path)
    parser.add_argument("--trials", type=int, default=20)
    parser.add_argument("--control-trials", type=int, default=5)
    parser.add_argument("--replay-trials", type=int, default=10)
    parser.add_argument("--replay-control-trials", type=int, default=3)
    parser.add_argument("--main-only", action="store_true")
    opts = parser.parse_args()
    try:
        roles = ROLES[:1] if opts.main_only else ROLES
        builds = read_json(opts.builds or opts.main.parent / "builds.json")
        require(set(builds) == set(roles), "wrong staged build roles")
        for role in roles:
            build = builds[role]
            require(build["source"] == BASELINE and build["target"] == "aarch64-unknown-linux-musl"
                    and build.get("patch_sha256") == (sha(HERE / "candidate.patch") if role == "candidate" else None),
                    "wrong build source, target or patch")
        main_result = verify_series(opts.main, builds, roles, opts.trials, opts.control_trials)
        replay = verify_series(opts.replay, builds, roles, opts.replay_trials, opts.replay_control_trials) if opts.replay else None
        if replay:
            require(main_result["seed"] != replay["seed"] and main_result["fault"] == replay["fault"], "invalid replay independence")
        result = {"verified": True, "main": main_result, "replay": replay}
        require(main_result["controls_ok"] and (replay is None or replay["controls_ok"]), "service controls did not pass")
    except (OSError, KeyError, TypeError, ValueError) as error:
        parser.exit(1, f"Verification failed: {error}\n")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
