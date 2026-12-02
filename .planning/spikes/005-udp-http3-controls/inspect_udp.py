#!/usr/bin/env python3
"""Summarize lab UDP captures and visible QUIC-shaped long headers."""

import argparse
from collections import Counter
from dataclasses import dataclass, field
import ipaddress
import json
from pathlib import Path
import socket
import struct
import sys


PCAP_BYTE_ORDER = {
    b"\xd4\xc3\xb2\xa1": "<",
    b"\x4d\x3c\xb2\xa1": "<",
    b"\xa1\xb2\xc3\xd4": ">",
    b"\xa1\xb2\x3c\x4d": ">",
}
QUIC_TYPES = {
    0x00000001: ("initial", "zero_rtt", "handshake", "retry"),
    0x6B3343CF: ("retry", "initial", "zero_rtt", "handshake"),
}
FIRST_SIZES = 16
MAX_RECORD_SIZE = 16 * 1024 * 1024


def uint(data, offset, width):
    return int.from_bytes(data[offset:offset + width], "big")


def pcap_packets(path):
    with path.open("rb") as source:
        header = source.read(24)
        if len(header) != 24 or header[:4] not in PCAP_BYTE_ORDER:
            raise ValueError("expected a classic pcap file")
        endian = PCAP_BYTE_ORDER[header[:4]]
        snaplen, link_type = struct.unpack_from(endian + "II", header, 16)
        if (link_type & 0xFFFF) != 1:
            raise ValueError("expected Ethernet frames in pcap")
        while record := source.read(16):
            if len(record) != 16:
                raise ValueError("truncated pcap record header")
            _, _, captured_size, original_size = struct.unpack(endian + "IIII", record)
            if captured_size > min(snaplen, original_size, MAX_RECORD_SIZE):
                raise ValueError("invalid pcap record size")
            packet = source.read(captured_size)
            if len(packet) != captured_size:
                raise ValueError("truncated pcap record")
            yield packet, captured_size < original_size


@dataclass(frozen=True)
class IpPacket:
    source: str
    destination: str
    protocol: int
    body: bytes
    wire_body_size: int
    fragment: str = ""


def ipv4_packet(frame, offset):
    if len(frame) < offset + 20 or frame[offset] >> 4 != 4:
        return None
    header_len = (frame[offset] & 15) * 4
    length = uint(frame, offset + 2, 2)
    if not 20 <= header_len <= length or len(frame) < offset + header_len:
        return None
    source = socket.inet_ntop(socket.AF_INET, frame[offset + 12:offset + 16])
    destination = socket.inet_ntop(socket.AF_INET, frame[offset + 16:offset + 20])
    fragment = "ipv4" if uint(frame, offset + 6, 2) & 0x3FFF else ""
    return IpPacket(source, destination, frame[offset + 9],
                    frame[offset + header_len:offset + length], length - header_len, fragment)


def ipv6_packet(frame, offset):
    if len(frame) < offset + 40 or frame[offset] >> 4 != 6:
        return None
    length = uint(frame, offset + 4, 2)
    if not length:
        return None
    source = socket.inet_ntop(socket.AF_INET6, frame[offset + 8:offset + 24])
    destination = socket.inet_ntop(socket.AF_INET6, frame[offset + 24:offset + 40])
    protocol = frame[offset + 6]
    cursor, end = offset + 40, offset + 40 + length
    captured_end = min(end, len(frame))
    fragment = ""
    while protocol in (0, 43, 44, 51, 60, 135, 139, 140):
        if cursor + 2 > captured_end:
            return None
        following = frame[cursor]
        if protocol == 44:
            if cursor + 8 > captured_end:
                return None
            flags = uint(frame, cursor + 2, 2)
            if flags & 0xFFF9:
                return IpPacket(source, destination, following, b"", 0, "ipv6")
            fragment = "ipv6_atomic"
            step = 8
        elif protocol == 51:
            step = (frame[cursor + 1] + 2) * 4
        else:
            step = (frame[cursor + 1] + 1) * 8
        if cursor + step > captured_end:
            return None
        cursor += step
        protocol = following
    return IpPacket(source, destination, protocol, frame[cursor:end], end - cursor, fragment)


def ethernet_ip(frame):
    if len(frame) < 14:
        return None
    ether_type, offset = uint(frame, 12, 2), 14
    while ether_type in (0x8100, 0x88A8):
        if len(frame) < offset + 4:
            return None
        ether_type, offset = uint(frame, offset + 2, 2), offset + 4
    if ether_type == 0x0800:
        return ipv4_packet(frame, offset)
    if ether_type == 0x86DD:
        return ipv6_packet(frame, offset)
    return None


def quic_varint(data, start):
    if start >= len(data):
        raise ValueError("missing variable-length integer")
    width = 1 << (data[start] >> 6)
    end = start + width
    if end > len(data):
        raise ValueError("truncated variable-length integer")
    return uint(data, start, width) & ((1 << (width * 8 - 2)) - 1), end


def quic_cid(data, start):
    if start >= len(data):
        raise ValueError("missing connection ID length")
    size = data[start]
    end = start + 1 + size
    if size > 20 or end > len(data):
        raise ValueError("invalid connection ID bounds")
    return data[start + 1:end], end


@dataclass(frozen=True)
class QuicHeader:
    version: int
    kind: str
    destination_cid: bytes
    source_cid: bytes
    end: int
    offered_versions: tuple = ()
    fixed_bit_set: bool = True


def quic_header(data, start, from_client):
    if len(data) - start < 7 or not data[start] & 0x80:
        return None
    first = data[start]
    version = uint(data, start + 1, 4)
    fixed_bit_set = bool(first & 0x40)
    try:
        destination_cid, pos = quic_cid(data, start + 5)
        source_cid, pos = quic_cid(data, pos)
        if version == 0:
            if from_client or len(data) - pos < 4 or (len(data) - pos) % 4:
                return None
            offered = tuple(uint(data, index, 4) for index in range(pos, len(data), 4))
            if 0 in offered:
                return None
            return QuicHeader(version, "version_negotiation", destination_cid, source_cid,
                              len(data), offered, fixed_bit_set)
        types = QUIC_TYPES.get(version)
        if types is None:
            # Unknown versions have no known length grammar. Keep them out of
            # the structurally recognized v1/v2 counts.
            if not fixed_bit_set or len(data) - pos < 20:
                return None
            return QuicHeader(version, "unknown_invariants", destination_cid, source_cid, len(data))

        # A QUIC peer can send a clear fixed bit after the other peer advertises
        # support for it. Keep the known-version length checks regardless.
        kind = types[(first >> 4) & 3]
        if (from_client and kind == "retry") or (not from_client and kind == "zero_rtt"):
            return None
        if kind == "retry":
            # Retry has a nonempty token and a 16-byte integrity tag, but no
            # visible length. The tag is not verified by this analyzer.
            if len(data) - pos < 17:
                return None
            end = len(data)
        else:
            if kind == "initial":
                if from_client and len(data) < 1200:
                    return None
                token_length, pos = quic_varint(data, pos)
                pos += token_length
            protected_size, pos = quic_varint(data, pos)
            end = pos + protected_size
            # Header protection needs the complete 16-byte sample starting four
            # bytes after the packet-number offset.
            if protected_size < 20 or end > len(data):
                return None
        return QuicHeader(version, kind, destination_cid, source_cid, end,
                          fixed_bit_set=fixed_bit_set)
    except ValueError:
        return None


def quic_headers(data, from_client):
    offset = 0
    while header := quic_header(data, offset, from_client):
        yield header
        offset = header.end


def version_text(version):
    return f"0x{version:08x}"


@dataclass
class Direction:
    udp_datagrams: int = 0
    udp_payload_bytes: int = 0
    udp_first_payload_sizes: list = field(default_factory=list)
    truncated_udp_datagrams: int = 0
    tcp_packets: int = 0
    tcp_payload_bytes: int = 0
    quic_long_header_datagrams: int = 0
    quic_long_headers: dict = field(default_factory=dict)
    quic_v1_v2_long_headers_fixed_bit_clear: int = 0
    unknown_quic_header_candidates: Counter = field(default_factory=Counter)
    quic_version_negotiation_offers: Counter = field(default_factory=Counter)

    def observe_header(self, header):
        version = version_text(header.version)
        if header.kind == "unknown_invariants":
            self.unknown_quic_header_candidates[version] += 1
            return
        kinds = self.quic_long_headers.setdefault(version, Counter())
        kinds[header.kind] += 1
        if header.version in QUIC_TYPES and not header.fixed_bit_set:
            self.quic_v1_v2_long_headers_fixed_bit_clear += 1
        self.quic_version_negotiation_offers.update(map(version_text, header.offered_versions))

    def report(self):
        return vars(self)


@dataclass
class Flow:
    request: Direction = field(default_factory=Direction)
    response: Direction = field(default_factory=Direction)
    client_initials: set = field(default_factory=set)
    client_ids_for_version_negotiation: set = field(default_factory=set)
    reciprocal_server_long_headers: int = 0
    reciprocal_server_initial_or_handshake: int = 0
    reciprocal_server_version_negotiation: int = 0

    def udp(self, from_client, size, payload):
        stats = self.request if from_client else self.response
        stats.udp_datagrams += 1
        stats.udp_payload_bytes += size
        if len(stats.udp_first_payload_sizes) < FIRST_SIZES:
            stats.udp_first_payload_sizes.append(size)
        if len(payload) < size:
            stats.truncated_udp_datagrams += 1
            return
        recognized = False
        for header in quic_headers(payload, from_client):
            stats.observe_header(header)
            if header.kind == "unknown_invariants":
                continue
            recognized = True
            if from_client and header.kind == "initial":
                self.client_initials.add((header.version, header.source_cid))
                self.client_ids_for_version_negotiation.add(
                    (header.source_cid, header.destination_cid)
                )
            elif from_client:
                continue
            elif header.kind == "version_negotiation":
                if (header.destination_cid, header.source_cid) in self.client_ids_for_version_negotiation:
                    self.reciprocal_server_version_negotiation += 1
            elif ((header.version, header.destination_cid) in self.client_initials
                  and header.kind in ("initial", "handshake", "retry")):
                self.reciprocal_server_long_headers += 1
                if header.kind in ("initial", "handshake"):
                    self.reciprocal_server_initial_or_handshake += 1
        stats.quic_long_header_datagrams += int(recognized)

    def tcp(self, from_client, size):
        stats = self.request if from_client else self.response
        stats.tcp_packets += 1
        stats.tcp_payload_bytes += size

    def report(self, client, server):
        return {
            "client": endpoint_text(client),
            "server": endpoint_text(server),
            "client_to_server": self.request.report(),
            "server_to_client": self.response.report(),
            "reciprocal_server_long_headers": self.reciprocal_server_long_headers,
            "reciprocal_server_initial_or_handshake": self.reciprocal_server_initial_or_handshake,
            "reciprocal_server_version_negotiation": self.reciprocal_server_version_negotiation,
        }


def endpoint_text(endpoint):
    host, port = endpoint
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def matches_addresses(source, destination, client, server):
    return (client is None or source == client) and (server is None or destination == server)


def flow_orientation(ips, ports, port, client, server):
    sender, receiver = ips
    from_port, to_port = ports
    if to_port == port and matches_addresses(sender, receiver, client, server):
        return ((sender, from_port), (receiver, to_port)), True
    if from_port == port and matches_addresses(receiver, sender, client, server):
        return ((receiver, to_port), (sender, from_port)), False
    return None


def transport_fields(packet):
    data = packet.body
    if packet.protocol == 17:
        if len(data) < 8:
            return None
        length = uint(data, 4, 2)
        if not 8 <= length <= packet.wire_body_size:
            return None
        return struct.unpack_from("!HH", data), length - 8, data[8:length]
    if packet.protocol == 6:
        if len(data) < 20:
            return None
        header_size = (data[12] >> 4) * 4
        if not 20 <= header_size <= packet.wire_body_size:
            return None
        return struct.unpack_from("!HH", data), packet.wire_body_size - header_size, None
    return None


def inspect_capture(path, port, client=None, server=None):
    counters = dict(frames=0, snaplen_truncated_frames=0, address_pair_ip_frames=0,
                    address_pair_udp_frames=0, address_pair_tcp_frames=0,
                    address_pair_other_ip_frames=0, ipv4_fragment_frames=0,
                    ipv6_fragment_frames=0, ipv6_atomic_fragment_frames=0)
    flows = {}
    for frame, truncated in pcap_packets(path):
        counters["frames"] += 1
        counters["snaplen_truncated_frames"] += int(truncated)
        packet = ethernet_ip(frame)
        if packet is None:
            continue
        ips = (packet.source, packet.destination)
        if not (matches_addresses(*ips, client, server) or
                matches_addresses(*reversed(ips), client, server)):
            continue
        counters["address_pair_ip_frames"] += 1
        protocol = {6: "tcp", 17: "udp"}.get(packet.protocol, "other_ip")
        counters[f"address_pair_{protocol}_frames"] += 1
        if packet.fragment:
            counters[f"{packet.fragment}_fragment_frames"] += 1
            if packet.fragment != "ipv6_atomic":
                continue
        fields = transport_fields(packet)
        if fields is None:
            continue
        ports, size, payload = fields
        orientation = flow_orientation(ips, ports, port, client, server)
        if orientation is None:
            continue
        endpoints, from_client = orientation
        if endpoints not in flows:
            flows[endpoints] = Flow()
        flow = flows[endpoints]
        if packet.protocol == 17:
            flow.udp(from_client, size, payload)
        else:
            flow.tcp(from_client, size)
    return {
        "port": port,
        "client_filter": client,
        "server_filter": server,
        "capture": counters,
        "flows": [flow.report(*endpoints) for endpoints, flow in flows.items()],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", type=Path)
    parser.add_argument("--port", type=int, default=31123)
    parser.add_argument("--client", type=ipaddress.ip_address)
    parser.add_argument("--server", type=ipaddress.ip_address)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be in 1..65535")
    client = socket.inet_ntop(socket.AF_INET if args.client.version == 4 else socket.AF_INET6,
                              args.client.packed) if args.client else None
    server = socket.inet_ntop(socket.AF_INET if args.server.version == 4 else socket.AF_INET6,
                              args.server.packed) if args.server else None
    if args.client and args.server and args.client.version != args.server.version:
        parser.error("--client and --server must use the same IP family")
    try:
        report = inspect_capture(args.pcap, args.port, client, server)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    sys.exit(main())
