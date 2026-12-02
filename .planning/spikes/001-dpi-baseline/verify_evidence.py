#!/usr/bin/env python3
"""Check the captured lab evidence independently of the guest verdict."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import socket
import struct
import sys


PINNED_BINARIES = {
    "core_sha256": "6835afa6dedce505f1ea65ff30c1db8e8b32a57419355e48b80710fe7f917434",
    "cli_sha256": "83af61a5b456ab5f6479da499e5b266d5f48eb0903ab0b2f2d764573c9bf59f5",
}
ARMS = {(transport, condition) for transport in ("wss", "quic", "awg") for condition in ("open", "udp-blocked")}


def tunnel_packets(path, port, addresses):
    counts = {direction: {"tcp": 0, "udp": 0} for direction in ("a_to_b", "b_to_a")}
    directions = {tuple(socket.inet_aton(ip) for ip in addresses): "a_to_b",
                  tuple(socket.inet_aton(ip) for ip in reversed(addresses)): "b_to_a"}
    with path.open("rb") as source:
        header = source.read(24)
        magic = header[:4]
        if magic in (bytes.fromhex("d4c3b2a1"), bytes.fromhex("4d3cb2a1")):
            endian = "<"
        elif magic in (bytes.fromhex("a1b2c3d4"), bytes.fromhex("a1b23c4d")):
            endian = ">"
        else:
            raise ValueError(f"invalid pcap header in {path.name}")
        if struct.unpack(endian + "I", header[20:24])[0] != 1:
            raise ValueError(f"expected Ethernet capture in {path.name}")
        for record in iter(lambda: source.read(16), b""):
            _, _, captured, _ = struct.unpack(endian + "4I", record)
            packet = source.read(captured)
            if len(packet) != captured:
                raise ValueError(f"truncated pcap record in {path.name}")
            if len(packet) < 34 or packet[12:14] != b"\x08\x00":
                continue
            offset = 14 + (packet[14] & 15) * 4
            fragments = struct.unpack("!H", packet[20:22])[0] & 0x1FFF
            protocol = {6: "tcp", 17: "udp"}.get(packet[23])
            flow = directions.get((packet[26:30], packet[30:34]))
            if not fragments and protocol and flow and len(packet) >= offset + 4:
                ports = struct.unpack("!2H", packet[offset:offset + 4])
                if port in ports:
                    counts[flow][protocol] += 1
    return counts


def verify_web(root, problems):
    verified = Counter()
    body = b"".join(hashlib.sha256(index.to_bytes(4, "big")).digest() for index in range(8192))
    body_hash = hashlib.sha256(body).hexdigest()
    for condition in ("open", "udp-blocked"):
        path = root / f"{condition}-web.jsonl"
        rows = [json.loads(line) for line in path.read_text().splitlines()] if path.is_file() else []
        if Counter(row["protocol"] for row in rows) != {"https": 3, "h3": 3}:
            problems.append(f"incomplete web controls for {condition}")
        for row in rows:
            protocol = row["protocol"]
            tag = f"{condition}-{protocol}"
            result = json.loads(row["stdout"]) if row["stdout"] else {}
            if condition == "udp-blocked" and protocol == "h3":
                ok = (row["exit_code"] != 0 and row["udp_drop_packets"] > 0 and result.get("ok") is False
                      and result.get("bytes") == 0 and result.get("alpn") is None and result.get("error") == "timeout")
            else:
                version, alpn = ("HTTP/3", "h3") if protocol == "h3" else ("HTTP/1.1", "http/1.1")
                ok = (row["exit_code"] == 0 and result.get("ok") is True and result.get("status") == 200
                      and result.get("http_version") == version and result.get("alpn") == alpn
                      and result.get("bytes") == len(body) and result.get("sha256") == body_hash)
            if row["condition"] == condition and result.get("protocol") == protocol and ok:
                verified[tag] += 1
            else:
                problems.append(f"unexpected web control response for {tag}: {result}")
    return dict(verified)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--port", type=int, default=31123)
    parser.add_argument("--transport-only", action="store_true", help="verify a transport-only baseline run")
    args = parser.parse_args()
    root = args.evidence
    config = json.loads((root / "lab-manifest.json").read_text())
    summary = json.loads((root / "summary.json").read_text())
    size = config["payload_bytes_per_direction"]
    problems = []
    matrix = {}
    if any(config[key] != value for key, value in PINNED_BINARIES.items()):
        problems.append("binary hashes differ from the pinned ARM64 artifact")
    if len(config["arms"]) != len(ARMS) or {tuple(arm) for arm in config["arms"]} != ARMS:
        problems.append("manifest does not define the complete transport matrix exactly once")
    if size != 256 * 1024:
        problems.append("payload size differs from the fixed 256 KiB per direction")
    for transport, condition in sorted(ARMS):
        tag = f"{condition}-{transport}"
        rows = [json.loads(line) for line in (root / f"{tag}.jsonl").read_text().splitlines()]
        expected = "blocked" if condition == "udp-blocked" and transport != "wss" else "connected"
        expected_count = summary["arms"][tag]["verified"]
        count = sum(row["status"] == expected for row in rows)
        minimum = config["trials"] - int(condition == "open" and config["trials"] >= 100)
        trial_numbers = [row["trial"] for row in rows]
        if trial_numbers != list(range(1, config["trials"] + 1)) or count != expected_count or count < minimum:
            problems.append(f"unexpected outcomes for {tag}: {count}/{len(rows)}")
        for row in rows:
            if row["transport"] != transport or row["condition"] != condition:
                problems.append(f"mismatched arm for {tag} trial {row['trial']}")
            if row["status"] == "blocked" and row["udp_drop_packets"][0] <= 0:
                problems.append(f"missing measured drop for {tag} trial {row['trial']}")
            if row["status"] != "connected":
                continue
            if [[link["tunnel_type"] for link in node] for node in row["tunnels"]] != [[transport], [transport]]:
                problems.append(f"wrong peer tunnel in {tag} trial {row['trial']}")
            if len(row["routes"]) != 2 or any(" dev dpitun " not in route for route in row["routes"]):
                problems.append(f"missing TUN route in {tag} trial {row['trial']}")
            token = f"{config['seed']}/{condition}/{transport}/{row['trial']}"
            for key, side in (("a_to_b", "client"), ("b_to_a", "server")):
                data = hashlib.shake_256(f"dpi-baseline/{token}/{side}".encode()).digest(size)
                observed = row[key]
                if observed["bytes"] != size or observed["sha256"] != hashlib.sha256(data).hexdigest():
                    problems.append(f"invalid payload evidence for {tag} trial {row['trial']} {side}")
        captures = {side: tunnel_packets(root / f"{tag}-{side}.pcap", args.port, config["underlay"])
                    for side in ("a", "b")}
        wanted = "tcp" if transport == "wss" else "udp"
        other = "udp" if transport == "wss" else "tcp"
        for side, directions in captures.items():
            if expected == "connected" and any(counts[wanted] == 0 or counts[other] for counts in directions.values()):
                problems.append(f"missing {wanted} in {tag} capture {side}")
            if expected == "blocked" and any(any(counts.values()) for counts in directions.values()):
                problems.append(f"unexpected outer packets in {tag} capture {side}")
        matrix[tag] = {"verified": count, "attempted": len(rows), "outer_packets": captures}
    report = {"transport_evidence_ok": not problems, "arms": matrix}
    if not args.transport_only:
        report["web_controls"] = verify_web(root, problems)
    report["problems"] = problems
    print(json.dumps(report, indent=2, sort_keys=True))
    return bool(problems)


if __name__ == "__main__":
    sys.exit(main())
