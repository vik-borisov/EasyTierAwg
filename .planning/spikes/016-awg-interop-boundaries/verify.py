#!/usr/bin/env python3
"""Independently verify extended AWG TUN observations and captured underlay."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy


SIZE = 262144
BINARIES = {
    "core": "547f8238323afa99c231673f9314252e9b7cf9fed271f0f3021942f5e8646d43",
    "cli": "d95ca63e16ffeb3fdcfa54f58da7189230a377d5acc6469779334f4937262704",
    "easytier_core": "6835afa6dedce505f1ea65ff30c1db8e8b32a57419355e48b80710fe7f917434",
    "easytier_cli": "83af61a5b456ab5f6479da499e5b266d5f48eb0903ab0b2f2d764573c9bf59f5",
}
SCENARIOS = ("stock-matched", "stock-matched-nohp", "stock-imit-rust-first", "stock-imit-go-first",
             "stock-imit-nohp-rust-first", "stock-imit-nohp-go-first", "easytier-matched",
             "easytier-quic-imitation", "stock-junk", "wrong-key", "wrong-h1")
OUTERS = {"ipv4": ("192.0.2.1", "192.0.2.2"), "ipv6": ("2001:db8:16::1", "2001:db8:16::2")}


def delivery(data, seed, token):
    for direction, sender in (("a_to_b", 0), ("b_to_a", 1)):
        value = hashlib.shake_256(f"awg-linux-interop/{seed}/{token}/{sender}".encode()).digest(SIZE)
        if data.get(direction) != {"bytes": SIZE, "sha256": hashlib.sha256(value).hexdigest()}:
            return False
    return True


def verify(directory, expected_artifacts=BINARIES):
    manifest = json.loads((directory / "lab-manifest.json").read_text())
    summary = json.loads((directory / "summary.json").read_text())
    errors = []

    def need(condition, message):
        if not condition:
            errors.append(message)

    need(manifest["binaries"] == expected_artifacts, "pinned binary fingerprints")
    need(manifest["size"] == SIZE and manifest["outer_mtu"] == manifest["tun_mtu"] == 1280,
         "payload and MTU")
    expected = {f"{family}-{scenario}" for family in OUTERS for scenario in SCENARIOS}
    need(set(summary) == expected, "complete matrix")
    inspect = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                                "005-udp-http3-controls/inspect_udp.py"))["inspect_capture"]
    results = {}
    deliveries = 0
    for family, addresses in OUTERS.items():
        for scenario in SCENARIOS:
            label = f"{family}-{scenario}"
            state = summary.get(label, {})
            need(state.get("status") == "passed", f"{label}: fixture completed")
            result = {"fixture_status": state.get("status"), "captures": {}}
            results[label] = result
            if state.get("status") != "passed":
                result["error"] = state.get("error")
                continue
            for side in ("a", "b"):
                capture = inspect(directory / label / f"{scenario}-{side}.pcap", 31124, *addresses)
                counts = capture["capture"]
                need(counts["address_pair_udp_frames"] > 0 and counts["address_pair_tcp_frames"] == 0,
                     f"{label}/{side}: UDP underlay")
                need(counts["snaplen_truncated_frames"] == 0, f"{label}/{side}: capture truncation")
                log = (directory / label / f"{scenario}-{side}.tcpdump.log").read_text()
                need("0 packets dropped by kernel" in log, f"{label}/{side}: capture drops")
                initial = sum(flow["client_to_server"]["quic_long_headers"].get("0x00000001", {})
                              .get("initial", 0) for flow in capture["flows"])
                reciprocal = sum(flow["reciprocal_server_long_headers"] for flow in capture["flows"])
                need(reciprocal == 0, f"{label}/{side}: unexpected reciprocal QUIC handshake")
                result["captures"][side] = {"udp_frames": counts["address_pair_udp_frames"],
                    "ipv4_fragment_frames": counts["ipv4_fragment_frames"],
                    "ipv6_fragment_frames": counts["ipv6_fragment_frames"],
                    "client_initial": initial, "reciprocal_quic_long_headers": reciprocal}
            if scenario.startswith("easytier"):
                result["go_handshake"] = state["go_handshake_ns"] > 0
                result["overlay_tunnels"] = state["overlay_tunnels"]
                result["tun_mtu"] = state["tun"]["mtu"]
                result["two_way_delivery"] = any(row["delivered"] for row in state["attempts"])
                need(result["go_handshake"] and not result["overlay_tunnels"] and
                     not result["two_way_delivery"], f"{label}: product framing boundary")
                continue
            need(all(tun["kind"] == "tun" and tun["mtu"] == 1280 for tun in state["tuns"]),
                 f"{label}: real kernel TUN and MTU")
            if scenario.startswith("wrong-"):
                need(not any(row["delivered"] for row in state["failed_probes"]) and
                     state["failed_handshake_ns"] == 0, f"{label}: negative control")
                need(state["recovered_handshake_ns"] > 0 and
                     delivery(state["recovery"], manifest["seed"], f"{scenario}-recovery"),
                     f"{label}: recovery content")
                result["negative_probes"] = state["failed_probes"]
                result["recovered_two_way"] = True
                deliveries += 1
            elif "imit" in scenario:
                need(all(row["delivered"] for row in state["attempts"]) and state["go_handshake"] > 0,
                     f"{label}: both initiating directions")
                need(delivery(state.get("delivery", {}), manifest["seed"], f"{scenario}-payload"),
                     f"{label}: imitation content")
                result["two_way_delivery"] = True
                deliveries += 1
            else:
                need(delivery(state["initial"], manifest["seed"], f"{scenario}-initial"),
                     f"{label}: initial content")
                result["two_way_delivery"] = True
                deliveries += 1
                if scenario == "stock-matched":
                    timer, rotation = state["timed_rekey"], state["static_rotation"]
                    need(0 < state["initial_handshake_ns"] < timer["handshake_ns"] < rotation["handshake_ns"],
                         f"{label}: handshake progression")
                    need(state["pid_initial"] == timer["pids"] == rotation["pids"], f"{label}: process continuity")
                    need(not rotation["stale_key"]["delivered"], f"{label}: stale key rejection")
                    need(delivery(timer["delivery"], manifest["seed"], "stock-matched-timed") and
                         delivery(rotation["delivery"], manifest["seed"], "stock-matched-rotated"),
                         f"{label}: post-rekey content")
                    result["mtu_boundary"] = state["mtu_boundary"]
                    need(len(state["mtu_boundary"]) == 4 and
                         all(row["delivered"] and row["ip_size"] == 1280 for row in state["mtu_boundary"]),
                         f"{label}: inner MTU boundary")
                    deliveries += 2
    return {"ok": not errors, "errors": errors, "seed": manifest["seed"],
            "scenarios": len(summary), "verified_bidirectional_exchanges": deliveries, "results": results}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--expected-artifacts", type=Path)
    options = parser.parse_args()
    expected = json.loads(options.expected_artifacts.read_text()) if options.expected_artifacts else BINARIES
    result = verify(options.evidence, expected)
    print(json.dumps(result, indent=2, sort_keys=True))
    raise SystemExit(0 if result["ok"] else 1)
