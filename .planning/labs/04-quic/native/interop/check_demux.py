#!/usr/bin/env python3
"""Reproduce the local UDP receiver regression using its exact Rust parser and clean captures."""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "01-dpi"))
import check
import quic_version as quic

SOURCE = "easytier-core/src/socket/udp/packet.rs"
V2 = 0x6B3343CF
MAIN = """
fn main() {
    use std::io::Read;
    let mut packet = vec![];
    std::io::stdin().read_to_end(&mut packet).unwrap();
    if let Some(cid) = parse_quic_initial_dcid(&packet) {
        for byte in cid { print!("{byte:02x}"); }
    }
}
"""


def build_parser(source, dest):
    parser = source[source.index("fn parse_quic_varint("):source.index("fn is_quic_packet(")]
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-o", str(dest), "-"],
                   input=parser + MAIN, text=True, check=True)
    return dest


def captures(root, parsers):
    measurements = {}
    with check.evidence_directory(root) as raw:
        manifest = check.read(raw / "manifest.json")
        check.verify_files(raw, manifest["sha256"])
        for trial in sorted((raw / "trials").iterdir()):
            row = check.read(trial / "row.json")
            sides = {}
            for side in ("left", "right"):
                packets, replies = [], 0
                pcap = trial / (side + ".pcap")
                for frame, truncated in quic.pcap_packets(pcap):
                    if truncated:
                        raise ValueError(f"{pcap}: truncated frame")
                    ip = quic.ethernet_ip(frame)
                    if ip is None or ip.fragment or ip.protocol != 17:
                        continue
                    sport, dport = struct.unpack_from("!HH", ip.body)
                    if (ip.source, ip.destination, sport) == (row["server_ip"], row["client_ip"], 443):
                        replies += 1
                    if (ip.source, ip.destination, dport) != (row["client_ip"], row["server_ip"], 443):
                        continue
                    packet = ip.body[8:]
                    header = next(quic.quic_headers(packet, True), None)
                    if header and header.kind == "initial" and header.fixed_bit_set:
                        expected = header.destination_cid.hex()
                        before, after = compare(parsers, packet)
                        if before != ("" if header.version == V2 else expected) or after != expected:
                            raise ValueError(f"{pcap}: length={len(packet)}, version={header.version:#x}, "
                                             f"expected DCID={expected}, first={before}, corrected={after}")
                        packets.append(hashlib.sha256(packet).hexdigest())
                if not packets:
                    raise ValueError(f"{pcap}: no captured client Initial")
                sides[side] = (packets, replies)
            if sides["left"] != sides["right"]:
                raise ValueError(f"{trial.name}: endpoints observed different Initials or replies")
            packets, replies = sides["right"]
            measurements[trial.name] = {"fixed_bit_client_initials_per_side": len(packets), "server_udp_per_side": replies,
                                        "first_parser_accepted": row["variant"] == "v1",
                                        "corrected_parser_accepted": True}
    return measurements


def compare(parsers, packet):
    return tuple(subprocess.check_output([str(parser)], input=packet).decode() for parser in parsers)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prepared", type=Path)
    parser.add_argument("--first-pilot", type=Path, required=True, help="first pilot evidence dir or packed dir")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    src = args.prepared / "src"
    original = subprocess.check_output(["git", "-C", str(src), "show", "f3aae41a:" + SOURCE], text=True)
    corrected = (src / SOURCE).read_text()
    initial = bytes.fromhex((HERE / "rfc9369-client-initial.hex").read_text())
    cid = "8394c8f03e515708"
    retry = bytes.fromhex("cf6b3343cf0008f067a5502a4262b5746f6b656ec8646ce8bfe33952d955543665dcc7b6")
    # Header-only unit inputs retain the original length/varint/CID layout.
    # These are used only by the pure parsing function.
    def example(version, kind):
        return bytes([0xC0 | kind]) + version.to_bytes(4, "big") + initial[5:]
    cases = {"RFC9369-A2": (initial, "", cid), "RFC9369-A4": (retry, "", ""),
             "v1-Initial": (example(1, 0), cid, cid), "v1-Retry": (example(1, 0x30), "", ""),
             "ETQ1-Initial": (example(0x45545131, 0), cid, cid),
             "unknown-legacy-layout": (example(0x12345678, 0), cid, cid),
             "Version-Negotiation": (example(0, 0), "", ""),
             "existing-receiver-test-short": (bytes([0xC0]) * 32, "", ""),
             "existing-receiver-test-malformed": (bytes([0xC0]) * 1200, "", ""),
             "v2-Retry-type-with-Initial-length": (example(V2, 0), cid, ""),
             "v2-Handshake-type": (example(V2, 0x30), "", "")}
    with tempfile.TemporaryDirectory() as work:
        parsers = [build_parser(source, Path(work) / name) for name, source in
                   (("first", original), ("corrected", corrected))]
        for name, (packet, first, second) in cases.items():
            if compare(parsers, packet) != (first, second):
                raise ValueError(f"{name}: unexpected DCID")
        report = {"scope": "native UDP receiver only", "unit_cases": list(cases),
                  "first_pilot": captures(args.first_pilot, parsers)}
    with args.output.open("x") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")


if __name__ == "__main__":
    main()
