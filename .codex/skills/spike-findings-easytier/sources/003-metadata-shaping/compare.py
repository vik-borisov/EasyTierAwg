#!/usr/bin/env python3
"""Verify native DPI-3 evidence and compare the two pinned releases."""

import argparse
import hashlib
import json
from pathlib import Path
import statistics
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "002-wss-https-edge"))
from tls_capture import TcpStream, find_hello, pcap_packets, tcp_packet


BASE_CORE = "6835afa6dedce505f1ea65ff30c1db8e8b32a57419355e48b80710fe7f917434"
BASE_CLI = "83af61a5b456ab5f6479da499e5b266d5f48eb0903ab0b2f2d764573c9bf59f5"
TRANSPORTS = ("tcp", "wss")
SIZE = 256 * 1024


def streams_from_capture(path, port):
    connections = {}
    for frame in pcap_packets(path):
        candidate = tcp_packet(frame)
        if not candidate:
            continue
        sender, receiver, seq, flags, body, size = candidate
        if receiver[1] == port:
            key, direction = (sender, receiver), 0
        elif sender[1] == port:
            key, direction = (receiver, sender), 1
        else:
            continue
        streams = connections.setdefault(key, (TcpStream(), TcpStream()))
        streams[direction].add(seq, bool(flags & 0x02), body, size)
    return [pair for pair in connections.values() if all(stream.segments for stream in pair)]


def encrypted_record_lengths(prefix):
    visible = []
    offset = 0
    while offset + 5 <= len(prefix) and len(visible) < 20:
        kind, version, length = struct.unpack_from("!BHH", prefix, offset)
        if kind not in (20, 21, 22, 23) or not 0x0301 <= version <= 0x0303 or length > 18432:
            break
        if kind == 23 and offset + 5 + length <= len(prefix):
            visible.append(length)
        offset += 5 + length
    return visible


def first_tcp_frames(prefix):
    observed = []
    offset = 0
    while offset + 20 <= len(prefix) and len(observed) < 4:
        length, source, destination, kind = struct.unpack_from("<IIIB", prefix, offset)
        if not 16 <= length <= 65535 or offset + 4 + length > len(prefix):
            break
        observed.append({"length": length, "type": kind, "source_id_visible": source != 0,
                         "destination_id_visible": destination != 0})
        offset += 4 + length
    return observed


def inspect(path, port, expected_tls, problems):
    pairs = streams_from_capture(path, port)
    if len(pairs) != 1:
        problems.append(f"{path.name} shows {len(pairs)} TCP connections with data in both directions")
        return {}
    outgoing, incoming = pairs[0]
    left, right = outgoing.contiguous_prefix(), incoming.contiguous_prefix()
    client = find_hello(left, 1)
    server = find_hello(right, 2)
    result = {"captured_client_tcp_payloads": outgoing.first_lengths,
              "captured_server_tcp_payloads": incoming.first_lengths}
    if client and server:
        result.update(client_hello=client, server_hello=server,
                      encrypted_client_record_lengths=encrypted_record_lengths(left),
                      encrypted_server_record_lengths=encrypted_record_lengths(right))
        if not expected_tls or server["negotiated_version"] != "TLS1.3" or server["hello_retry_request"]:
            problems.append(f"unexpected negotiated TLS in {path.name}")
    else:
        # A partial TLS transcript must never be treated as an unencrypted peer header.
        if expected_tls or left[:1] == b"\x16":
            problems.append(f"missing full expected TLS exchange in {path.name}")
            return result
        sides = (first_tcp_frames(left), first_tcp_frames(right))
        result["clear_frames"] = sides
        if not all(sides) or not any(frame["source_id_visible"] for side in sides for frame in side):
            problems.append(f"missing exposed peer headers in {path.name}")
    return result


def expected_payload(nonce, sender):
    return hashlib.sha256(hashlib.shake_256(f"dpi-baseline/{nonce}/{sender}".encode()).digest(SIZE)).hexdigest()


def verify_arm(root, branch, meta, transport, problems):
    file = root / f"{transport}.jsonl"
    rows = [json.loads(line) for line in file.read_text().splitlines()] if file.is_file() else []
    if [row["trial"] for row in rows] != list(range(1, meta["trials"] + 1)):
        problems.append(f"incomplete trials for {branch}/{transport}")
    good = []
    for row in rows:
        trial = row["trial"]
        nonce = f"dpi3/{meta['seed']}/{transport}/{trial}"
        routes = row.get("routes", [])
        tunnels = [[peer["tunnel_type"] for peer in node] for node in row.get("tunnels", [])]
        if (row["transport"] != transport or not row["ok"] or tunnels != [[transport], [transport]]
                or len(routes) != 2 or any(" dev dpitun " not in route for route in routes)
                or any(row[direction]["bytes"] != SIZE or row[direction]["sha256"] != expected_payload(nonce, sender)
                       for direction, sender in (("a_to_b", "client"), ("b_to_a", "server")))):
            problems.append(f"delivery verification failed for {branch}/{transport} trial {trial}")
        else:
            good.append(row)
    evidence = {side: inspect(root / f"{transport}-{side}.pcap", meta["port"], branch == "privacy" or transport == "wss", problems)
                for side in ("a", "b") if (root / f"{transport}-{side}.pcap").is_file()}
    if len(evidence) != 2:
        problems.append(f"incomplete captures for {branch}/{transport}")
    report = {"delivered": len(good), "attempted": len(rows), "captures": evidence}
    if good:
        report["first_useful_ms_p50"] = statistics.median(row["first_useful_ms"] for row in good)
        report["wire_tx_bytes_p50"] = statistics.median(sum(row["wire_tx_bytes"]) for row in good)
        intervals = [row["b_to_a"]["last_byte_monotonic_ns"] - row["a_to_b"]["first_byte_monotonic_ns"] for row in good]
        report["goodput_mbit_s_p50"] = statistics.median(16_000 * SIZE / interval for interval in intervals)
        for side in ("client", "server"):
            rss = [row["process_sample"][side]["rss_kib"] for row in good if row["process_sample"][side]["rss_kib"] is not None]
            report[f"{side}_rss_kib_p50"] = statistics.median(rss) if rss else None
            report[f"{side}_cpu_ms_p50"] = statistics.median(row["process_sample"][side]["cpu_ms"] for row in good)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--main", type=Path, required=True)
    parser.add_argument("--privacy", type=Path, required=True)
    parser.add_argument("--privacy-core-sha256", required=True)
    parser.add_argument("--privacy-cli-sha256", required=True)
    args = parser.parse_args()
    matrices, metadata, problems = {}, {}, []
    expected_hashes = {"main": (BASE_CORE, BASE_CLI), "privacy": (args.privacy_core_sha256, args.privacy_cli_sha256)}
    for name in ("main", "privacy"):
        root = getattr(args, name)
        meta = json.loads((root / "lab-manifest.json").read_text())
        metadata[name] = meta
        if (meta["core_sha256"], meta["cli_sha256"]) != expected_hashes[name]:
            problems.append(f"{name} binary digests differ from the expected build")
        if meta["payload_per_direction"] != SIZE or meta["secure_mode"] is not True:
            problems.append(f"{name} used the wrong fixture")
        matrices[name] = {transport: verify_arm(root, name, meta, transport, problems) for transport in TRANSPORTS}
    for name in ("kernel", "seed", "trials", "mtu", "port", "underlay"):
        if metadata["main"][name] != metadata["privacy"][name]:
            problems.append(f"unmatched runtime input {name}")
    ratios = {}
    for transport in TRANSPORTS:
        base, changed = (matrices[name][transport] for name in ("main", "privacy"))
        if base["delivered"] and changed["delivered"]:
            ratios[transport] = {metric: changed[metric] / base[metric]
                                 for metric in ("first_useful_ms_p50", "wire_tx_bytes_p50", "goodput_mbit_s_p50")}
    print(json.dumps({"ok": not problems, "builds": metadata, "matrices": matrices,
                      "privacy_over_main": ratios, "problems": problems}, indent=2, sort_keys=True))
    return int(bool(problems))


if __name__ == "__main__":
    sys.exit(main())
