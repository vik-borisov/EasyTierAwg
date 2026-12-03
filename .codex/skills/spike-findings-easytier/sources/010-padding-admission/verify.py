#!/usr/bin/env python3
"""Verify paired DPI-3 padding observations and summarize visible wire bytes."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import statistics
import sys


HERE = Path(__file__).resolve().parent
TRANSPORTS = ("tcp", "wss")
STAGES = ("startup_through_admission_tx_bytes", "delivery_stage_tx_bytes", "total_tx_bytes")
MODES = ("on", "off")


def need(condition, message):
    if not condition:
        raise ValueError(message)


def expected_delivery(seed, transport, pair, size):
    nonce = f"dpi010/{seed}/{transport}/{pair}"
    return {
        direction: {
            "bytes": size,
            "sha256": hashlib.sha256(
                hashlib.shake_256(f"dpi-baseline/{nonce}/{sender}".encode()).digest(size)
            ).hexdigest(),
        }
        for direction, sender in (("a_to_b", "client"), ("b_to_a", "server"))
    }


def check_row(row, transport, pair, mode, order, manifest):
    tag = f"{transport}/{pair}/{mode}"
    need(row["ok"] and (row["transport"], row["pair"], row["padding"], row["order"])
         == (transport, pair, mode, order), f"unexpected trial {tag}")
    need(row["tunnel_types"] == [[transport], [transport]], f"wrong transport {tag}")
    need(row["codec_logs"] == [[f"DPI010 codec padding={mode}"]] * 2, f"wrong mode {tag}")
    need(row["delivery"] == expected_delivery(
        manifest["seed"], transport, pair, manifest["payload_per_direction"]
    ), f"wrong delivery hash {tag}")
    need(len(row["routes"]) == 2 and all("dev dpitun " in f"{route} " for route in row["routes"]),
         f"wrong TUN path {tag}")
    for stage in STAGES:
        need(len(row[stage]) == 2 and all(type(value) is int and value > 0 for value in row[stage]),
             f"invalid sampled bytes {tag} {stage}")
    need(row[STAGES[2]] == [a + b for a, b in zip(row[STAGES[0]], row[STAGES[1]])],
         f"nonadditive stage bytes {tag}")


def paired_values(pairs, stage):
    on = [sum(pair["on"][stage]) for pair in pairs]
    off = [sum(pair["off"][stage]) for pair in pairs]
    shifts = [a - b for a, b in zip(on, off)]
    return {
        "on_median": statistics.median(on),
        "off_median": statistics.median(off),
        "paired_delta_on_minus_off": shifts,
        "paired_delta_median": statistics.median(shifts),
        "paired_delta_range": [min(shifts), max(shifts)],
    }


def wire_record_headers(path, port, tls):
    streams = {direction: tls["TcpStream"]() for direction in ("client_to_server", "server_to_client")}
    for frame in tls["pcap_packets"](path):
        parsed = tls["tcp_packet"](frame)
        if parsed is None:
            continue
        sender, receiver, seq, flags, payload, size = parsed
        if receiver[1] == port:
            direction = "client_to_server"
        elif sender[1] == port:
            direction = "server_to_client"
        else:
            continue
        streams[direction].add(seq, bool(flags & 0x02), payload, size)
    results = {}
    for direction, stream in streams.items():
        data = stream.contiguous_prefix()
        pos = 0
        records = []
        while pos + 5 <= len(data) and len(records) < 12:
            content, major_version = data[pos:pos + 2]
            body_length = int.from_bytes(data[pos + 3:pos + 5], "big")
            end = pos + 5 + body_length
            if content not in (20, 21, 22, 23, 24) or major_version != 3 or end > len(data):
                break
            records.append({"content_type": content, "body_bytes": body_length})
            pos = end
        results[direction] = records
    return results


def capture_results(root, transport, mode, port, tls):
    records = {}
    for side in ("a", "b"):
        path = root / f"{transport}-{mode}-{side}.pcap"
        flows = tls["inspect_capture"](path, port)["flows"]
        need(len(flows) == 1, f"unexpected capture flow count in {path.name}")
        flow = flows[0]
        hello, server = flow["client_hello"], flow["server_hello"]
        need(hello and server and server["negotiated_version"] == "TLS1.3" and not server["hello_retry_request"],
             f"TLS1.3 Hello not established in {path.name}")
        records[side] = {
            "client_hello": hello,
            "server_hello": server,
            "first_tcp_payloads": flow["tcp_first_payload_lengths"],
            "visible_tls_record_headers": wire_record_headers(path, port, tls),
        }
    return records


def verify(root, provenance):
    manifest = json.loads((root / "lab-manifest.json").read_text())
    report = json.loads((root / "summary.json").read_text())
    need(manifest["core_sha256"] == provenance["core_sha256"] and
         manifest["cli_sha256"] == provenance["cli_sha256"], "unexpected build binaries")
    need(provenance["patch_sha256"] == hashlib.sha256((HERE / "padding-switch.patch").read_bytes()).hexdigest(),
         "unexpected lab patch")
    need(manifest["secure_mode"] and manifest["veth_mtu"] == 1280 and
         manifest["pad_switch"] == "EASYTIER_DPI010_PADDING" and
         manifest["payload_per_direction"] == 256 * 1024, "incomplete fixture manifest")
    count = manifest["trials"]
    need(count >= 2 and set(manifest["schedule"]) == set(TRANSPORTS), "incomplete trial schedule")
    need(report["ok"] and set(report["transports"]) == set(TRANSPORTS), "guest run was incomplete")
    tls = runpy.run_path(str(HERE.parent / "002-wss-https-edge/tls_capture.py"))
    output = {"ok": True, "pairs": count, "transport": {}}
    for transport in TRANSPORTS:
        rows = [json.loads(line) for line in (root / f"{transport}.jsonl").read_text().splitlines()]
        schedule = manifest["schedule"][transport]
        need(len(rows) == count * 2 and len(schedule) == count, f"trial count mismatch for {transport}")
        first_on = sum(pair[0] == "on" for pair in schedule)
        need(first_on == count // 2, f"unbalanced order for {transport}")
        pairs = []
        for trial, modes in enumerate(schedule, 1):
            need(set(modes) == set(MODES) and len(modes) == 2, f"invalid modes {transport}/{trial}")
            pair = {}
            for position, mode in enumerate(modes, 1):
                row = rows[(trial - 1) * 2 + position - 1]
                check_row(row, transport, trial, mode, position, manifest)
                pair[mode] = row
            pairs.append(pair)
        captures = {mode: capture_results(root, transport, mode, manifest["port"], tls) for mode in MODES}
        output["transport"][transport] = {
            "delivered": len(rows),
            "tx_bytes": {stage: paired_values(pairs, stage) for stage in STAGES},
            "capture_pair_1": captures,
            "same_parsed_client_hello_by_side": {
                side: captures["on"][side]["client_hello"] == captures["off"][side]["client_hello"]
                for side in ("a", "b")
            },
        }
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--provenance", type=Path, default=HERE / "evidence/build.json")
    args = parser.parse_args()
    try:
        report = verify(args.evidence, json.loads(args.provenance.read_text()))
    except (OSError, KeyError, TypeError, ValueError) as error:
        parser.error(str(error))
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    sys.exit(main())
