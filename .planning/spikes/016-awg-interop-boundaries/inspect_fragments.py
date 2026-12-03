#!/usr/bin/env python3
"""Reassemble captured direct IPv6 Fragment-header UDP datagrams offline."""

import argparse
import hashlib
import ipaddress
import json
from pathlib import Path
import runpy
import struct


def inspect(directory):
    shared = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                               "005-udp-http3-controls/inspect_udp.py"))
    results = {}
    errors = []
    for path in sorted(directory.glob("ipv6-*/*.pcap")):
        groups = {}
        truncated_count = 0
        for frame, truncated in shared["pcap_packets"](path):
            truncated_count += int(truncated)
            if len(frame) < 62 or frame[12:14] != b"\x86\xdd" or frame[20] != 44:
                continue
            packet = frame[14:]
            payload_length = int.from_bytes(packet[4:6], "big")
            if len(packet) < 40 + payload_length:
                errors.append(f"{path.name}: incomplete IPv6 payload")
                continue
            source = str(ipaddress.IPv6Address(packet[8:24]))
            destination = str(ipaddress.IPv6Address(packet[24:40]))
            fragment = packet[40:48]
            next_header = fragment[0]
            offset_flags = int.from_bytes(fragment[2:4], "big")
            key = (source, destination, int.from_bytes(fragment[4:8], "big"), next_header)
            groups.setdefault(key, []).append((offset_flags >> 3 << 3, bool(offset_flags & 1),
                                               packet[48:40 + payload_length]))
        if not groups:
            continue
        if truncated_count:
            errors.append(f"{path.name}: snaplen-truncated frame")
        observations = []
        for (source, destination, identifier, next_header), parts in groups.items():
            position, combined = 0, bytearray()
            complete = True
            for offset, more, payload in sorted(parts):
                if offset != position:
                    complete = False
                    break
                combined.extend(payload)
                position += len(payload)
            complete = complete and not sorted(parts)[-1][1]
            observation = {"source": source, "destination": destination, "fragment_id": identifier,
                           "fragments": len(parts), "complete": complete}
            if not complete or next_header != 17 or len(combined) < 8:
                errors.append(f"{path.name}: incomplete or non-UDP fragment group")
                observations.append(observation)
                continue
            source_port, destination_port, udp_length, _ = struct.unpack("!HHHH", combined[:8])
            if udp_length != len(combined):
                errors.append(f"{path.name}: reassembled UDP length mismatch")
            payload = bytes(combined[8:])
            headers = shared["quic_headers"](payload, source == "2001:db8:16::1")
            observation.update({"source_port": source_port, "destination_port": destination_port,
                                "udp_payload_bytes": len(payload), "udp_payload_sha256": hashlib.sha256(payload).hexdigest(),
                                "quic_headers": [{"version": f"0x{header.version:08x}", "kind": header.kind,
                                                  "source_cid": header.source_cid.hex(),
                                                  "destination_cid": header.destination_cid.hex()}
                                                 for header in headers]})
            observations.append(observation)
        results[str(path.relative_to(directory))] = observations
    for scenario in ("stock-imit-rust-first", "stock-imit-nohp-rust-first"):
        left = results.get(f"ipv6-{scenario}/{scenario}-a.pcap", [])
        right = results.get(f"ipv6-{scenario}/{scenario}-b.pcap", [])
        if left != right or len(left) != 1:
            errors.append(f"{scenario}: fragment observations disagree across capture points")
        if left and (left[0].get("udp_payload_bytes") != 1250 or
                     not any(header["kind"] == "initial" and header["version"] == "0x00000001"
                             for header in left[0].get("quic_headers", []))):
            errors.append(f"{scenario}: reassembled Initial differs from recorded WireSock profile")
    return {"ok": not errors, "errors": errors, "captures_with_fragments": len(results), "results": results}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()
    report = inspect(args.evidence)
    print(json.dumps(report, indent=2, sort_keys=True))
    raise SystemExit(0 if report["ok"] else 1)
