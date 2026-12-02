#!/usr/bin/env python3
"""Evaluate already collected field observations. This tool opens no sockets."""

import argparse
from collections import Counter
from datetime import datetime
import hashlib
import ipaddress
import json
from pathlib import Path
import re


SIZE = 256 * 1024
H3_SHA256 = "5c34f691e37751b6f44d1c66b20fe7e3dc65f70530d6c58535aa58a5e7b1613c"
MODES = {"awg": "awg", "awg-imit": "awg", "quic": "quic", "udp-quic": "udp+quic"}
PATH_FAILURES = {"outer-timeout", "transport-timeout", "transfer-timeout"}
HEX256 = re.compile(r"[0-9a-f]{64}")


def has_sha(value):
    return isinstance(value, str) and HEX256.fullmatch(value) is not None


def timestamp(value):
    parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
    if parsed.utcoffset() is None:
        raise ValueError(f"timestamp must include a UTC offset: {value!r}")
    return parsed


def scope(record):
    port = record["udp_port"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError(f"invalid UDP port: {port!r}")
    access = record["access_id"]
    if not isinstance(access, str) or not access.strip():
        raise ValueError("the access path must have a stable identifier")
    return access, ipaddress.ip_address(record["destination_ip"]), port


def h3_outcome(record):
    if record.get("outcome") == "success":
        if (record.get("http_version") == "HTTP/3" and record.get("alpn") == "h3"
                and record.get("tls_verified") is True and record.get("status") == 200
                and record.get("bytes") == SIZE and record.get("sha256") == H3_SHA256):
            return "success"
    if record.get("outcome") == "failure" and record.get("stage") in PATH_FAILURES:
        return "failure"
    return "unknown"


def expected_payload(round_id, sender):
    nonce = f"dpi-baseline/dpi2-field/{round_id}/{sender}".encode()
    return hashlib.sha256(hashlib.shake_256(nonce).digest(SIZE)).hexdigest()


def easytier_outcome(round_id, record):
    mode = record["mode"]
    # Both profiles report tunnel_type=awg. Confirm the effective profile at both ends.
    if mode in ("awg", "awg-imit"):
        expected_profile = "quic" if mode == "awg-imit" else "none"
        if record.get("effective_imitation") != {"client": expected_profile, "server": expected_profile}:
            return "unknown"
    if record.get("outcome") == "success":
        if record.get("observed_transport") != MODES[mode] or record.get("tun_route_verified") is not True:
            return "unknown"
        for direction, sender in (("a_to_b", "client"), ("b_to_a", "server")):
            observed = record.get(direction, {})
            if observed.get("bytes") != SIZE or observed.get("sha256") != expected_payload(round_id, sender):
                return "unknown"
        return "success"
    if (record.get("outcome") == "failure" and record.get("stage") in PATH_FAILURES
            and record.get("explicit_peer_checked") is True and record.get("listener_ready") is True):
        return "failure"
    return "unknown"


def evaluate(document, *, min_pairs=20, min_h3_percent=95, min_gap_pp=20, pair_seconds=120):
    if document.get("schema") != 1 or document.get("kind") not in ("field", "fixture", "offline"):
        raise ValueError("expected schema 1 and an explicit field, fixture or offline kind")
    path = document["path"]
    expected_scope = scope(path)
    if not isinstance(path.get("name"), str) or not path["name"].strip():
        raise ValueError("expected a name for the test ingress")
    pins = document["builds"]
    if not all(has_sha(pins.get(key)) for key in ("easytier_core_sha256", "h3_control_sha256")):
        raise ValueError("record the SHA-256 of both test builds")
    rounds = document["rounds"]
    used_rounds, used_attempts = set(), set()
    by_mode = {mode: Counter() for mode in MODES}
    exclusions = Counter()
    failures = Counter()
    for pair in rounds:
        round_id, h3, transport = pair["id"], pair["h3"], pair["easytier"]
        if not isinstance(round_id, str) or not round_id.strip() or round_id in used_rounds:
            raise ValueError("round IDs must be unique nonempty strings")
        used_rounds.add(round_id)
        mode = transport["mode"]
        if mode not in MODES:
            raise ValueError(f"unknown EasyTier mode: {mode!r}")
        for record in (h3, transport):
            attempt_id = record["attempt_id"]
            if not isinstance(attempt_id, str) or not attempt_id.strip() or attempt_id in used_attempts:
                raise ValueError("attempt IDs must be unique nonempty strings")
            used_attempts.add(attempt_id)
        if any(scope(record) != expected_scope for record in (h3, transport)):
            exclusions["different_access_or_ingress"] += 1
            continue
        if abs((timestamp(h3["time"]) - timestamp(transport["time"])).total_seconds()) > pair_seconds:
            exclusions["outside_pair_window"] += 1
            continue
        if any(record.get("fresh_session") is not True for record in (h3, transport)):
            exclusions["reused_or_unconfirmed_session"] += 1
            continue
        if any(not has_sha(record.get(key)) for record in (h3, transport)
               for key in ("client_capture_sha256", "ingress_capture_sha256")):
            exclusions["missing_capture_reference"] += 1
            continue
        left, right = h3_outcome(h3), easytier_outcome(round_id, transport)
        if left == "unknown" or right == "unknown":
            exclusions["unverified_control_or_transport_outcome"] += 1
            continue
        by_mode[mode][(left, right)] += 1
        if left == "success" and right == "failure":
            failures[f"{mode}/{transport['stage']}"] += 1

    reference = document.get("reference", {})
    access_asn = path.get("access_asn")
    known_asn = bool(re.fullmatch(r"AS[1-9][0-9]*", access_asn or ""))
    field_ready = (document["kind"] == "field" and path.get("owned_test_ingress") is True
                   and known_asn and reference.get("kind") == "clean-field" and reference.get("builds") == pins
                   and has_sha(reference.get("clean_path_artifact_sha256")))
    comparisons = {}
    for mode, counts in by_mode.items():
        paired = sum(counts.values())
        h3_only = counts["success", "failure"]
        easytier_only = counts["failure", "success"]
        both = counts["success", "success"]
        h3_percent = 100 * (h3_only + both) / paired if paired else None
        gap_pp = 100 * (h3_only - easytier_only) / paired if paired else None
        if paired < min_pairs:
            signal, reason = "INCONCLUSIVE", "insufficient_comparable_pairs"
        elif h3_percent < min_h3_percent:
            signal, reason = "INCONCLUSIVE", "h3_control_did_not_hold"
        elif gap_pp >= min_gap_pp:
            signal, reason = "PASS", "h3_delivery_advantage_observed"
        else:
            signal, reason = "FAIL", "delivery_gap_below_pilot_threshold"
        mode_field_ready = field_ready and mode in reference.get("successful_modes", ())
        comparisons[mode] = {
            "usable_pairs": paired, "both_delivered": both, "h3_only": h3_only,
            "easytier_only": easytier_only, "neither_delivered": counts["failure", "failure"],
            "h3_deliveries": h3_only + both, "easytier_deliveries": easytier_only + both,
            "h3_success_percent": h3_percent, "h3_advantage_pp": gap_pp,
            "pilot_signal": signal, "reason": reason,
            "field_decision": signal if mode_field_ready else "INCONCLUSIVE",
            "field_provenance_ready_for_mode": mode_field_ready,
        }
    return {
        "kind": document["kind"], "path_name": path["name"], "access_asn": access_asn if known_asn else None,
        "pairs_recorded": len(rounds),
        "comparisons": comparisons, "excluded_pairs": dict(exclusions),
        "differential_failure_stages": dict(failures), "field_provenance_ready": field_ready,
        "operator_attribution": "unestablished",
        "thresholds": {
            "minimum_comparable_pairs": min_pairs, "minimum_h3_success_percent": min_h3_percent,
            "minimum_h3_advantage_pp": min_gap_pp, "maximum_pair_separation_seconds": pair_seconds,
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("observations", type=Path)
    parser.add_argument("--min-pairs", type=int, default=20)
    parser.add_argument("--min-h3-percent", type=float, default=95)
    parser.add_argument("--min-gap-pp", type=float, default=20)
    parser.add_argument("--pair-seconds", type=float, default=120)
    args = parser.parse_args()
    if (args.min_pairs < 1 or not 0 < args.min_h3_percent <= 100
            or not 0 < args.min_gap_pp <= 100 or not 0 < args.pair_seconds < float("inf")):
        parser.error("invalid pilot thresholds")
    try:
        document = json.loads(args.observations.read_text())
        result = evaluate(document, min_pairs=args.min_pairs, min_h3_percent=args.min_h3_percent,
                          min_gap_pp=args.min_gap_pp, pair_seconds=args.pair_seconds)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.error(f"invalid observation file: {error}")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
