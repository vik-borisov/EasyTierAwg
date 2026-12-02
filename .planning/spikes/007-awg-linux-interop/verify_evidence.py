#!/usr/bin/env python3
"""Verify the independently recorded AWG kernel-TUN interop evidence."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import sys


EXPECTED_ARTIFACTS = {
    "core": "547f8238323afa99c231673f9314252e9b7cf9fed271f0f3021942f5e8646d43",
    "cli": "d95ca63e16ffeb3fdcfa54f58da7189230a377d5acc6469779334f4937262704",
    "easytier_core": "6835afa6dedce505f1ea65ff30c1db8e8b32a57419355e48b80710fe7f917434",
    "easytier_cli": "83af61a5b456ab5f6479da499e5b266d5f48eb0903ab0b2f2d764573c9bf59f5",
}
IMITATION = ("stock-imit-rust-first", "stock-imit-go-first",
             "stock-imit-nohp-rust-first", "stock-imit-nohp-go-first")
ARMS = ("stock-matched", "stock-matched-nohp", *IMITATION, "easytier-matched", "easytier-quic-imitation")
SIZE = 256 * 1024


def valid_delivery(data, seed, token):
    for name, sender in (("a_to_b", 0), ("b_to_a", 1)):
        payload = hashlib.shake_256(f"awg-linux-interop/{seed}/{token}/{sender}".encode()).digest(SIZE)
        if data.get(name) != {"bytes": SIZE, "sha256": hashlib.sha256(payload).hexdigest()}:
            return False
    return True


def measure_capture(path, inspect):
    result = inspect(path, 31124, "192.0.2.1", "192.0.2.2")
    flows = result["flows"]
    return {
        "udp_frames": result["capture"]["address_pair_udp_frames"],
        "tcp_frames": result["capture"]["address_pair_tcp_frames"],
        "ipv4_fragment_frames": result["capture"]["ipv4_fragment_frames"],
        "recognized_v1_client_initial": sum(flow["client_to_server"]["quic_long_headers"]
                                            .get("0x00000001", {}).get("initial", 0) for flow in flows),
        "reciprocal_server_long_headers": sum(flow["reciprocal_server_long_headers"] for flow in flows),
    }


def verify(directory, expected_artifacts):
    manifest = json.loads((directory / "lab-manifest.json").read_text())
    report = json.loads((directory / "summary.json").read_text())
    errors = []

    def need(condition, message):
        if not condition:
            errors.append(message)

    need(manifest["binaries"] == expected_artifacts, "binary fingerprints")
    need(manifest["tun_mtu"] == manifest["outer_mtu"] == 1280 and manifest["size"] == SIZE,
         "MTU and payload size")
    need(set(report) == set(ARMS), "complete matrix")
    for name in ARMS:
        need(report[name]["status"] == "passed", name)
    if errors:
        return {"ok": False, "errors": errors}

    matched, nohp = report["stock-matched"], report["stock-matched-nohp"]
    timer, forced = matched["timed_rekey"], matched["static_rotation"]
    seed = manifest["seed"]
    need(len(matched["tuns"]) == 2 and
         all(tun["kind"] == "tun" and tun["mtu"] == 1280 for tun in matched["tuns"]), "real Linux TUNs")
    need(valid_delivery(matched["initial"], seed, "stock-matched-initial"), "initial two-way content")
    need(valid_delivery(timer["delivery"], seed, "stock-matched-timed"), "post-timer two-way content")
    need(valid_delivery(forced["delivery"], seed, "stock-matched-rotated"), "post-rotation two-way content")
    need(matched["header_protection"] and not nohp["header_protection"] and
         nohp["initial_handshake_ns"] > 0 and valid_delivery(nohp["initial"], seed, "stock-matched-nohp-initial"),
         "matching non-imitation control without shared header protection")
    need(matched["pid_initial"] == timer["pids"] == forced["pids"], "process identity across both changes")
    need(0 < matched["initial_handshake_ns"] < timer["handshake_ns"] < forced["handshake_ns"],
         "separate handshake completions")
    need(timer["remote_public_key_sha256"] != forced["remote_public_key_sha256"]
         and not forced["stale_key"]["delivered"], "replacement of the old peer's static key")
    need({(row["direction"], row["family"], row["ip_size"]) for row in matched["mtu_boundary"]} ==
         {(direction, family, 1280) for direction in ("a_to_b", "b_to_a") for family in ("ipv4", "ipv6")},
         "coverage of the TUN MTU boundary")
    imitation_results = {}
    for label in IMITATION:
        arm = report[label]
        first = "b_to_a" if label.endswith("go-first") else "a_to_b"
        second = "a_to_b" if first == "b_to_a" else "b_to_a"
        need(arm["initial_handshake_ns"] == 0 and
             [item["direction"] for item in arm["attempts"]] == [first, second], f"fresh initiator {label}")
        need(arm["header_protection"] == ("-nohp-" not in label), f"profile {label}")
        delivered = any(row["delivered"] for row in arm["attempts"])
        if delivered:
            need(arm["go_handshake"] > 0 and valid_delivery(arm.get("delivery", {}), seed, f"{label}-payload"),
                 f"independent two-way content {label}")
        imitation_results[label] = {"go_handshake": arm["go_handshake"] > 0,
                                    "first_ping_delivered": arm["attempts"][0]["delivered"],
                                    "two_way_delivery": delivered}
    product_results = {}
    for name in ("easytier-matched", "easytier-quic-imitation"):
        arm = report[name]
        need(arm["tun"]["kind"] == "tun" and len(arm["attempts"]) == 2, f"EasyTier overlay boundary in {name}")
        delivered = any(row["delivered"] for row in arm["attempts"])
        if delivered:
            need(valid_delivery(arm.get("delivery", {}), seed, f"{name}-payload"), f"EasyTier overlay content {name}")
        product_results[name] = {"go_handshake": arm["go_handshake_ns"] > 0, "tun_mtu": arm["tun"]["mtu"],
                                 "overlay_tunnels": arm["overlay_tunnels"], "two_way_delivery": delivered}

    shared = Path(__file__).resolve().parents[1] / "005-udp-http3-controls" / "inspect_udp.py"
    inspect = runpy.run_path(str(shared))["inspect_capture"]
    captures = {}
    for label in ARMS:
        captures[label] = {}
        for side in ("a", "b"):
            result = measure_capture(directory / f"{label}-{side}.pcap", inspect)
            captures[label][side] = result
            need(result["udp_frames"] > 0 and result["tcp_frames"] == 0, f"UDP underlay {label} {side}")
            need(result["reciprocal_server_long_headers"] == 0, f"no reciprocal QUIC handshake {label} {side}")
            if label in ("stock-imit-rust-first", "stock-imit-nohp-rust-first", "easytier-quic-imitation"):
                need(result["recognized_v1_client_initial"] > 0, f"QUIC imitation preamble {label} {side}")
    return {"ok": not errors, "errors": errors, "captures": captures, "mtu_boundary": matched["mtu_boundary"],
            "imitation": imitation_results, "product": product_results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--expected-artifacts", type=Path, help="override artifact SHA-256 map for a rebuilt version")
    args = parser.parse_args()
    expected_artifacts = (json.loads(args.expected_artifacts.read_text())
                          if args.expected_artifacts else EXPECTED_ARTIFACTS)
    try:
        result = verify(args.evidence, expected_artifacts)
    except (OSError, KeyError, ValueError, TypeError) as error:
        parser.error(str(error))
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
