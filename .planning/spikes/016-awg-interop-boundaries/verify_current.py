#!/usr/bin/env python3
"""Verify a pinned current-main EasyTier AWG functional matrix."""

import argparse
import json
from pathlib import Path
import runpy


HERE = Path(__file__).resolve().parent
SHARED = runpy.run_path(str(HERE / "verify.py"))
CURRENT_CORE = "a9e4cd790d8892fb691ff81fe6d2776b812d9cea46f533420f0972c314845c24"
CURRENT_CLI = "9b64bb3a5b9ae7b1bd472f352ef53ffcbae3d83007f1699e1fa202befff93aac"


def verify(directory):
    manifest = json.loads((directory / "lab-manifest.json").read_text())
    summary = json.loads((directory / "summary.json").read_text())
    expected = dict(SHARED["BINARIES"], easytier_core=CURRENT_CORE, easytier_cli=CURRENT_CLI)
    errors = []

    def need(condition, message):
        if not condition:
            errors.append(message)

    need(manifest["binaries"] == expected, "binary fingerprints")
    need(manifest["outer_mtu"] == 1280 and manifest["size"] == 262144, "MTU and payload size")
    scenarios = ("easytier-go-plain", "easytier-go-imitation", "easytier-pair-plain", "easytier-pair-imitation")
    need(set(summary) == {f"{family}-{scenario}" for family in SHARED["OUTERS"] for scenario in scenarios},
         "complete current-main matrix")
    inspect = runpy.run_path(str(HERE.parent / "005-udp-http3-controls/inspect_udp.py"))["inspect_capture"]
    observations = {}
    for family, addresses in SHARED["OUTERS"].items():
        for scenario in scenarios:
            label = f"{family}-{scenario}"
            state = summary.get(label, {})
            need(state.get("status") == "passed", f"{label}: fixture completed")
            observations[label] = result = {"fixture_status": state.get("status"), "captures": {}}
            if state.get("status") != "passed":
                result["error"] = state.get("error")
                continue
            for side in ("a", "b"):
                data = inspect(directory / label / f"{label}-{side}.pcap", 31124, *addresses)
                counts = data["capture"]
                need(counts["address_pair_udp_frames"] > 0 and counts["address_pair_tcp_frames"] == 0 and
                     counts["snaplen_truncated_frames"] == 0, f"{label}/{side}: UDP capture")
                need("0 packets dropped by kernel" in
                     (directory / label / f"{label}-{side}.tcpdump.log").read_text(), f"{label}/{side}: capture drops")
                result["captures"][side] = {"udp_frames": counts["address_pair_udp_frames"],
                    "ipv6_fragment_frames": counts["ipv6_fragment_frames"],
                    "client_initial": sum(flow["client_to_server"]["quic_long_headers"].get("0x00000001", {})
                                          .get("initial", 0) for flow in data["flows"]),
                    "first_client_payload_sizes": [size for flow in data["flows"]
                        for size in flow["client_to_server"]["udp_first_payload_sizes"]][:8]}
            if "-go-" in scenario:
                result.update({"go_handshake": state["go_handshake_ns"] > 0,
                               "overlay_tunnels": state["overlay_tunnels"], "tun_mtu": state["tun"]["mtu"],
                               "two_way_delivery": any(row["delivered"] for row in state["attempts"])})
                need(result["go_handshake"] and not result["overlay_tunnels"] and not result["two_way_delivery"],
                     f"{label}: framing boundary")
            else:
                need(state["overlay_tunnels"] == [["awg"], ["awg"]], f"{label}: overlay transport")
                need(len(state["tuns"]) == 2 and all(tun["kind"] == "tun" and tun["mtu"] <= 1280
                                                    for tun in state["tuns"]), f"{label}: system TUN")
                valid = SHARED["delivery"](state["delivery"], manifest["seed"], f"{label}-payload")
                need(valid, f"{label}: bidirectional content")
                result.update({"two_way_delivery": valid, "overlay_tunnels": state["overlay_tunnels"],
                               "tun_mtu": [tun["mtu"] for tun in state["tuns"]]})
    return {"ok": not errors, "errors": errors, "source": "f3aae41ab55964847e90047597aa58452755aed6",
            "seed": manifest["seed"], "scenarios": len(summary), "results": observations}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()
    report = verify(args.evidence)
    print(json.dumps(report, indent=2, sort_keys=True))
    raise SystemExit(0 if report["ok"] else 1)
