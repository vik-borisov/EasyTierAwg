#!/usr/bin/env python3
"""Verify DPI-2 trial evidence and report passive UDP structure separately."""

import argparse
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import urlparse

from inspect_udp import inspect_capture


PINNED_BINARIES = {
    "core_sha256": "6835afa6dedce505f1ea65ff30c1db8e8b32a57419355e48b80710fe7f917434",
    "cli_sha256": "83af61a5b456ab5f6479da499e5b266d5f48eb0903ab0b2f2d764573c9bf59f5",
    "h3_sha256": "2f3799797c246a3bf96baa7a387b85df27cac0f94cbc7f7be448184ae4664fc2",
}
MODES = {"awg": "awg", "awg-imit": "awg", "quic": "quic", "udp-quic": "udp+quic"}
CONDITIONS = ("open", "netem", "udp-blocked")
ARMS = {(mode, condition) for condition in CONDITIONS for mode in MODES}
ARMS.update({("awg", "ipv6-open"), ("awg-imit", "ipv6-open")})
PAYLOAD_SIZE = 256 * 1024
PORT = 31123
OUTER = ("192.0.2.1", "192.0.2.2")
OUTER6 = ("fd42:d2::1", "fd42:d2::2")
INNER = ("10.203.42.1", "10.203.42.2")
FRAGMENT_COUNTERS = {"Ip6FragCreates": 0, "Ip6ReasmReqds": 0}
NETEM = {"delay_ms_per_direction": 15, "loss_pct_per_direction": 2}
DIRECTIONS = ("client_to_server", "server_to_client")
LEGACY_CAPTURE_SNAPSHOT = 262144
LEGACY_CAPTURE_PACKET_CAP = 120
H3_SHA = hashlib.sha256(
    b"".join(hashlib.sha256(index.to_bytes(4, "big")).digest() for index in range(8192))
).hexdigest()


def load_json(path):
    with path.open() as stream:
        return json.load(stream)


def load_trials(root, label, expected_count, problems):
    path = root / f"{label}.jsonl"
    if not path.is_file():
        problems.append(f"{label}: no recorded trials")
        return []
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    if [row.get("trial") for row in rows] != list(range(1, expected_count + 1)):
        problems.append(f"{label}: expected exactly {expected_count} consecutively numbered trials")
    return rows


def endpoint(link, field):
    parsed = urlparse(link[field]["url"])
    return parsed.scheme, parsed.hostname, parsed.port


def verify_delivery(row, mode, condition, seed, label, problems):
    old_problem_count = len(problems)
    scheme = MODES[mode]
    client, server = OUTER6 if condition == "ipv6-open" else OUTER
    connections = row["tunnels"]
    if [[link["tunnel_type"] for link in node] for node in connections] != [[scheme], [scheme]]:
        problems.append(f"{label}: incorrect peer transport")
    else:
        left, right = (node[0] for node in connections)
        local = endpoint(left, "local_addr")
        if (local[:2] != (scheme, client) or not local[2]
                or endpoint(left, "resolved_remote_addr") != (scheme, server, PORT)
                or endpoint(right, "local_addr") != (scheme, server, PORT)
                or endpoint(right, "resolved_remote_addr") != local):
            problems.append(f"{label}: tunnel endpoints do not identify the isolated peer")
    routes = row["routes"]
    if len(routes) != 2 or any(
        not route.startswith(destination + " ") or not re.search(r"\bdev dpitun\b", route)
        for route, destination in zip(routes, reversed(INNER))
    ):
        problems.append(f"{label}: missing TUN route to the expected peer")
    for key, sender in (("a_to_b", "client"), ("b_to_a", "server")):
        nonce = f"dpi-baseline/dpi2/{seed}/{mode}-{condition}/{row['trial']}/{sender}"
        payload = hashlib.shake_256(nonce.encode()).digest(PAYLOAD_SIZE)
        observed = row[key]
        if observed.get("bytes") != PAYLOAD_SIZE or observed.get("sha256") != hashlib.sha256(payload).hexdigest():
            problems.append(f"{label}: invalid {key} payload integrity")
    if condition == "ipv6-open" and row.get("ipv6_fragment_deltas") != [FRAGMENT_COUNTERS, FRAGMENT_COUNTERS]:
        problems.append(f"{label}: IPv6 fragmentation counters are absent or nonzero")
    return len(problems) == old_problem_count


def summarize_transport(rows, mode, condition, seed, problems, deviations):
    expected = "blocked" if condition == "udp-blocked" else "delivered"
    counts = dict(attempts=len(rows), matching=0, expected=expected,
                  payload_deliveries_verified=0, first_payload_delivery_verified=False)
    for row in rows:
        label = f"{mode}-{condition} trial {row['trial']}"
        outcome = row.get("outcome")
        if row.get("mode") != mode or row.get("condition") != condition:
            problems.append(f"{label}: wrong trial scope")
        error = row.get("error")
        capture_error = outcome == "error" and isinstance(error, str) and error.startswith("invalid packet capture in ")
        payload_verified = False
        if outcome == "delivered" or capture_error:
            if all(key in row for key in ("tunnels", "routes", "a_to_b", "b_to_a")):
                payload_verified = verify_delivery(row, mode, condition, seed, label, problems)
            elif outcome == "delivered":
                problems.append(f"{label}: delivery verdict is missing payload evidence")
            counts["payload_deliveries_verified"] += int(payload_verified)
            if row["trial"] == 1:
                counts["first_payload_delivery_verified"] = payload_verified
        if outcome == "blocked":
            counters = row.get("udp_drop_packets", [])
            if row.get("stage") != "udp-egress-drop" or len(counters) != 2 or counters[0] <= 0 or row.get("tunnels"):
                problems.append(f"{label}: absent UDP DROP or contradictory connection evidence")
        if outcome == expected:
            counts["matching"] += 1
            continue
        deviation = {
            "trial": row["trial"], "outcome": outcome, "stage": row.get("stage"), "error": error,
            "failure_kind": "capture_teardown" if capture_error else "runtime_or_outcome",
            "payload_verified": payload_verified,
        }
        deviations.setdefault(f"{mode}-{condition}", []).append(deviation)
        if not (capture_error or (condition == "netem" and outcome == "error" and error
                                  and row.get("stage") in ("overlay-admission", "tun-delivery"))):
            problems.append(f"{label}: unexpected outcome {outcome!r}")
    return counts


def h3_matches(row, condition):
    result = row.get("result", {})
    if result.get("protocol") != "h3":
        return False
    if condition == "udp-blocked":
        return (result.get("ok") is False and result.get("error") == "timeout"
                and row.get("udp_drop_packets", 0) > 0 and result.get("bytes") == 0
                and all(result.get(field) is None for field in ("alpn", "http_version", "status", "sha256")))
    return (result.get("ok") is True and result.get("status") == 200 and result.get("alpn") == "h3"
            and result.get("http_version") == "HTTP/3" and result.get("bytes") == PAYLOAD_SIZE
            and result.get("sha256") == H3_SHA and row.get("udp_drop_packets") == 0)


def summarize_h3(rows, condition, problems, deviations):
    counts = dict(attempts=len(rows), matching=0, expected="blocked" if condition == "udp-blocked" else "http3")
    for row in rows:
        label = f"h3-{condition} trial {row['trial']}"
        matches = h3_matches(row, condition)
        if row.get("condition") != condition or row.get("ok") is not matches:
            problems.append(f"{label}: trial scope or guest verdict contradicts HTTP/3 evidence")
        if matches:
            counts["matching"] += 1
            continue
        result = row.get("result", {})
        deviations.setdefault(f"h3-{condition}", []).append({"trial": row["trial"], "result": result})
        if not (condition == "netem" and result.get("ok") is False and result.get("error") in ("timeout", "h3_error")):
            problems.append(f"{label}: unexpected HTTP/3 control result")
    return counts


def verify_netem(root, label, problems):
    raws = load_json(root / f"{label}-netem.json")
    if len(raws) != 2:
        problems.append(f"{label}: missing a netem endpoint")
    counters = []
    for side, raw in zip(("a", "b"), raws):
        config = re.search(r"^qdisc netem[^\n]*\bdelay\s+(\d+(?:\.\d+)?)ms\s+loss\s+(\d+(?:\.\d+)?)%", raw, re.M)
        stat = re.search(r"\bSent\s+(\d+) bytes (\d+) pkt \(dropped (\d+),", raw)
        if not config or tuple(map(float, config.groups())) != (15, 2):
            problems.append(f"{label}-{side}: netem delay/loss differs from the lab manifest")
        if not stat:
            problems.append(f"{label}-{side}: missing netem packet/drop counters")
            counters.append(None)
            continue
        stats = dict(zip(("bytes", "packets", "drops"), map(int, stat.groups())))
        if stats["packets"] and not stats["drops"]:
            problems.append(f"{label}-{side}: netem transmitted packets without recording a drop")
        counters.append(stats)
    return counters


def compact_flow(flow):
    features = {key: flow[key] for key in (
        "client", "server", "reciprocal_server_long_headers", "reciprocal_server_initial_or_handshake",
    )}
    for direction in DIRECTIONS:
        stats = flow[direction]
        features[direction] = {
            "udp_datagrams": stats["udp_datagrams"],
            "udp_payload_bytes": stats["udp_payload_bytes"],
            "first_udp_payload_sizes": stats["udp_first_payload_sizes"],
            "structural_long_headers": stats["quic_long_headers"],
            "known_long_headers_fixed_bit_clear": stats["quic_v1_v2_long_headers_fixed_bit_clear"],
        }
    return features


def passive_shape_ok(mode, flows):
    initial_versions = []
    for flow in flows:
        headers = flow["client_to_server"]["quic_long_headers"]
        initial_versions.extend(version for version, types in headers.items() if types.get("initial", 0))
    reciprocal = sum(flow["reciprocal_server_initial_or_handshake"] for flow in flows)
    if mode == "awg":
        return not initial_versions and reciprocal == 0
    if mode == "awg-imit":
        first_initial = any(
            flow["client_to_server"]["udp_first_payload_sizes"][:1] == [1200]
            and flow["client_to_server"]["quic_long_headers"].get("0x00000001", {}).get("initial", 0) > 0
            for flow in flows
        )
        return first_initial and reciprocal == 0 and not any(
            flow["reciprocal_server_long_headers"] for flow in flows
        )
    return bool(initial_versions and reciprocal > 0)


def verify_captures(root, mode, condition, first_ok, config, problems, classification_errors):
    label = f"{mode}-{condition}"
    addresses = OUTER6 if condition == "ipv6-open" else OUTER
    result = {}
    for side in ("a", "b"):
        capture = inspect_capture(root / f"{label}-{side}.pcap", PORT, *addresses)
        counters, flows = capture["capture"], capture["flows"]
        log = (root / f"{label}-{side}.tcpdump.log").read_text()
        captured = re.search(r"^(\d+) packets? captured$", log, re.M)
        received = re.search(r"^(\d+) packets? received by filter$", log, re.M)
        dropped = re.search(r"^(\d+) packets? dropped by kernel$", log, re.M)
        snapshot = re.search(r"snapshot length (\d+) bytes", log)
        snapshot_length = int(snapshot[1]) if snapshot else None
        cap = config["packet_cap"]
        cap_known = snapshot_length == config["snapshot_bytes"]
        issues = []
        if not (captured and received and dropped and int(captured[1]) == counters["frames"]):
            issues.append("tcpdump statistics missing or inconsistent with PCAP")
        if not cap_known:
            issues.append("unknown capture configuration")
        counters["kernel_dropped_packets"] = int(dropped[1]) if dropped else None
        counters["packets_received_by_filter"] = int(received[1]) if received else None
        if counters["kernel_dropped_packets"]:
            issues.append("tcpdump lost packets in the kernel")
        if cap is None and counters["frames"] != counters["packets_received_by_filter"]:
            issues.append("uncapped PCAP did not save every frame counted by tcpdump")
        counts = {direction: sum(flow[direction]["udp_datagrams"] for flow in flows) for direction in DIRECTIONS}
        if counters["snaplen_truncated_frames"] or any(
            flow[direction]["truncated_udp_datagrams"] for flow in flows for direction in DIRECTIONS
        ):
            issues.append("snapshot truncated captured frame bytes")
        if cap and counters["frames"] > cap:
            issues.append("PCAP frames exceed the known capture cap")
        if condition == "udp-blocked" and any(counts.values()):
            problems.append(f"{label}-{side}: UDP passed despite full deny")
        if condition != "udp-blocked" and first_ok and not all(counts.values()):
            problems.append(f"{label}-{side}: first successful trial lacks reciprocal UDP")
        if condition == "ipv6-open" and (counters["ipv6_fragment_frames"] or counters["ipv6_atomic_fragment_frames"]):
            problems.append(f"{label}-{side}: capture contains an IPv6 Fragment header")
        result[side] = {
            "capture": counters,
            "scope": {
                "trial": 1, "snapshot_bytes": snapshot_length, "packet_cap": cap,
                "packet_cap_known": cap_known, "reached_packet_cap": cap is not None and counters["frames"] == cap,
            },
            "quality_ok": not issues,
            "quality_issues": issues,
            "matching_udp_datagrams": counts,
        }
        if condition in ("open", "ipv6-open"):
            result[side]["flows"] = [compact_flow(flow) for flow in flows]
            matched = first_ok and all(counts.values()) and passive_shape_ok(mode, flows)
            result[side]["structural_expectation_met"] = bool(matched)
            if not matched:
                classification_errors.append(f"{label}-{side}: expected passive UDP structure was not observed")
    return result


def verify(root, expected_trials=None):
    manifest = load_json(root / "lab-manifest.json")
    summary = load_json(root / "summary.json")
    problems, classification_errors = [], []
    deviations, controls, transports, captures, netem = {}, {}, {}, {}, {}
    if any(manifest.get(key) != value for key, value in PINNED_BINARIES.items()):
        problems.append("binary checksums differ from the pinned ARM64 artifacts")
    if (manifest.get("port") != PORT or manifest.get("mtu") != 1280
            or manifest.get("payload_per_direction") != PAYLOAD_SIZE
            or tuple(manifest.get("ipv4_underlay", ())) != OUTER or tuple(manifest.get("ipv6_underlay", ())) != OUTER6
            or manifest.get("netem") != NETEM):
        problems.append("manifest topology or payload differs from the lab specification")
    arms = [tuple(arm) for arm in manifest["arms"]]
    if len(arms) != len(ARMS) or set(arms) != ARMS:
        problems.append("manifest does not list every transport arm exactly once")
    trials = manifest["trials"]
    if type(trials) is not int or trials < 1:
        raise ValueError(f"invalid trial count {trials!r}")
    if expected_trials is not None and trials != expected_trials:
        problems.append(f"manifest lists {trials} trials per arm, expected {expected_trials}")
    capture_config = manifest.get("capture", {"snapshot_bytes": LEGACY_CAPTURE_SNAPSHOT,
                                               "packet_cap": LEGACY_CAPTURE_PACKET_CAP})

    for mode, condition in sorted(ARMS):
        label = f"{mode}-{condition}"
        rows = load_trials(root, label, expected_trials or trials, problems)
        transports[label] = summarize_transport(rows, mode, condition, manifest["seed"], problems, deviations)
        first_ok = transports[label]["first_payload_delivery_verified"]
        captures[label] = verify_captures(root, mode, condition, first_ok, capture_config, problems, classification_errors)
        if condition == "netem":
            netem[label] = verify_netem(root, label, problems)
    for condition in CONDITIONS:
        label = f"h3-{condition}"
        rows = load_trials(root, label, 4, problems)
        controls[label] = summarize_h3(rows, condition, problems, deviations)
        first_ok = bool(rows and h3_matches(rows[0], condition))
        captures[label] = verify_captures(root, "h3", condition, first_ok, capture_config, problems, classification_errors)
        if condition == "netem":
            netem[label] = verify_netem(root, label, problems)

    measurements = {**transports, **controls}
    guest_arms = summary["arms"]
    if set(guest_arms) != set(measurements) or summary["errors"]:
        problems.append("guest reported missing or failed measurement jobs")
    for label, measured in measurements.items():
        if any(guest_arms.get(label, {}).get(field) != measured[field] for field in ("attempts", "matching", "expected")):
            problems.append(f"{label}: guest summary disagrees with independently checked rows")
    expected_outcomes_ok = not deviations and all(
        row["matching"] == (4 if label.startswith("h3-") else trials) for label, row in measurements.items()
    )
    transport_delivery_ok = all(
        row["matching" if row["expected"] == "blocked" else "payload_deliveries_verified"] == trials
        for row in transports.values()
    )
    if summary["ok"] is not (expected_outcomes_ok and not summary["errors"]):
        problems.append("guest overall verdict disagrees with the verified outcome counts")
    endpoint_captures = [capture for pair in captures.values() for capture in pair.values()]
    capture_quality_ok = all(capture["quality_ok"] for capture in endpoint_captures)
    full_first_trial_capture_ok = capture_quality_ok and all(
        capture["scope"]["packet_cap_known"] and capture["scope"]["packet_cap"] is None
        for capture in endpoint_captures
    )
    return {
        "evidence_ok": not problems,
        "passive_shape_checks_ok": not classification_errors,
        "expected_outcomes_ok": expected_outcomes_ok,
        "transport_delivery_ok": transport_delivery_ok,
        "capture_quality_ok": capture_quality_ok,
        "full_first_trial_capture_ok": full_first_trial_capture_ok,
        "trials_per_transport_arm": trials,
        "transports": transports,
        "http3_controls": controls,
        "pcap": captures,
        "netem": netem,
        "outcome_deviations": deviations,
        "classification_errors": classification_errors,
        "problems": problems,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--trials", type=int, help="independently expected number of trials per transport arm")
    parser.add_argument("--require-full-captures", action="store_true", help="require uncapped, lossless first-trial PCAPs")
    args = parser.parse_args()
    if args.trials is not None and args.trials < 1:
        parser.error("--trials must be positive")
    try:
        report = verify(args.evidence, args.trials)
    except (OSError, ValueError, TypeError, KeyError) as error:
        report = {"evidence_ok": False, "problems": [str(error)]}
    print(json.dumps(report, indent=2, sort_keys=True))
    accepted = report["evidence_ok"] and report.get("passive_shape_checks_ok")
    if args.require_full_captures:
        accepted = accepted and report.get("full_first_trial_capture_ok")
    return int(not accepted)


if __name__ == "__main__":
    raise SystemExit(main())
