#!/usr/bin/env python3
"""Inspect visible TCP and TLS Hello metadata in an Ethernet pcap."""

import argparse
from dataclasses import dataclass, field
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
TLS_VERSIONS = {0x0301: "TLS1.0", 0x0302: "TLS1.1", 0x0303: "TLS1.2", 0x0304: "TLS1.3"}
HELLO_RETRY_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
TCP_PREFIX_LIMIT = 128 * 1024
FIRST_PAYLOAD_LIMIT = 12


def uint(data, offset, length):
    return int.from_bytes(data[offset:offset + length], "big")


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
            if captured_size > min(snaplen, original_size, 16 * 1024 * 1024):
                raise ValueError("invalid pcap record size")
            frame = source.read(captured_size)
            if len(frame) != captured_size:
                raise ValueError("truncated pcap record")
            yield frame


def tcp_packet(frame):
    if len(frame) < 34 or frame[12:14] != b"\x08\x00":
        return None
    header_len = (frame[14] & 15) * 4
    if frame[14] >> 4 != 4 or header_len < 20 or frame[23] != 6:
        return None
    if uint(frame, 20, 2) & 0x3FFF:
        return None
    start = 14 + header_len
    if len(frame) < start + 20:
        return None
    ip_end = 14 + uint(frame, 16, 2)
    tcp_header_len = (frame[start + 12] >> 4) * 4
    payload_start = start + tcp_header_len
    if tcp_header_len < 20 or payload_start > min(ip_end, len(frame)):
        return None
    from_port, to_port, sequence = struct.unpack_from("!HHI", frame, start)
    sender = (socket.inet_ntoa(frame[26:30]), from_port)
    receiver = (socket.inet_ntoa(frame[30:34]), to_port)
    return sender, receiver, sequence, frame[start + 13], frame[payload_start:ip_end], ip_end - payload_start


@dataclass
class TcpStream:
    anchor: int = None
    syn_sequence: int = None
    segments: dict = field(default_factory=dict)
    first_lengths: list = field(default_factory=list)

    def offset(self, sequence):
        return ((sequence - self.anchor + 2**31) % 2**32) - 2**31

    def add(self, sequence, syn, payload, wire_payload_length):
        if syn:
            self.syn_sequence = sequence
        if not syn and not wire_payload_length:
            return
        start = (sequence + int(syn)) % 2**32
        if self.anchor is None:
            self.anchor = start
        if wire_payload_length and len(self.first_lengths) < FIRST_PAYLOAD_LIMIT:
            self.first_lengths.append(wire_payload_length)
        offset = self.offset(start)
        if payload and -TCP_PREFIX_LIMIT <= offset < TCP_PREFIX_LIMIT:
            payload = payload[:TCP_PREFIX_LIMIT - offset]
            if len(payload) > len(self.segments.get(offset, b"")):
                self.segments[offset] = payload

    def contiguous_prefix(self):
        if not self.segments:
            return b""
        start = (self.offset((self.syn_sequence + 1) % 2**32)
                 if self.syn_sequence is not None else min(self.segments))
        end = start + TCP_PREFIX_LIMIT
        result = bytearray()
        for offset, segment in sorted(self.segments.items()):
            needed = start + len(result)
            if offset > needed or needed >= end:
                break
            result.extend(segment[needed - offset:end - offset])
        return bytes(result)


class TlsFields:
    def __init__(self, data):
        self.data = memoryview(data)
        self.position = 0

    def __bool__(self):
        return self.position < len(self.data)

    def take(self, count):
        end = self.position + count
        if end > len(self.data):
            raise ValueError("incomplete TLS field")
        part = self.data[self.position:end]
        self.position = end
        return part

    def number(self, width):
        return int.from_bytes(self.take(width), "big")

    def vector(self, width):
        return self.take(self.number(width))


def extensions(fields):
    if not fields:
        return {}
    items = TlsFields(fields.vector(2))
    result = {}
    while items:
        name = items.number(2)
        result[name] = items.vector(2)
    return result


def client_names(extension):
    if extension is None:
        return []
    names = TlsFields(TlsFields(extension).vector(2))
    result = []
    while names:
        name_type = names.number(1)
        name = names.vector(2)
        if name_type == 0:
            result.append(bytes(name).decode("ascii", errors="backslashreplace"))
    return result


def client_alpn(extension):
    if extension is None:
        return []
    protocols = TlsFields(TlsFields(extension).vector(2))
    result = []
    while protocols:
        result.append(bytes(protocols.vector(1)).decode("ascii", errors="backslashreplace"))
    return result


def tls_version(number):
    return TLS_VERSIONS.get(number, f"0x{number:04x}")


def client_versions(extension):
    if extension is None:
        return []
    numbers = TlsFields(TlsFields(extension).vector(1))
    result = []
    while numbers:
        result.append(tls_version(numbers.number(2)))
    return result


def decode_hello(body, handshake_type):
    fields = TlsFields(body)
    legacy_version = fields.number(2)
    hello_random = fields.take(32)
    fields.vector(1)
    if handshake_type == 1:
        fields.vector(2)
        fields.vector(1)
        extra = extensions(fields)
        return {
            "legacy_version": tls_version(legacy_version),
            "sni": client_names(extra.get(0)),
            "offered_alpn": client_alpn(extra.get(16)),
            "offered_versions": client_versions(extra.get(43)),
        }
    fields.take(3)
    extra = extensions(fields)
    negotiated = TlsFields(extra[43]).number(2) if 43 in extra else legacy_version
    return {
        "negotiated_version": tls_version(negotiated),
        "hello_retry_request": bytes(hello_random) == HELLO_RETRY_RANDOM,
    }


def find_hello(data, handshake_type):
    pos = 0
    pending = bytearray()
    retry = None
    while pos + 5 <= len(data):
        record_type, major_version = data[pos:pos + 2]
        size = uint(data, pos + 3, 2)
        start = pos + 5
        pos = start + size
        if major_version != 3 or record_type not in (20, 21, 22, 23, 24) or size > 18432:
            break
        if record_type != 22:
            continue
        pending.extend(data[start:pos])
        cursor = 0
        while cursor + 4 <= len(pending):
            end = cursor + 4 + uint(pending, cursor + 1, 3)
            if end > len(pending):
                break
            if pending[cursor] == handshake_type:
                try:
                    hello = decode_hello(pending[cursor + 4:end], handshake_type)
                except ValueError:
                    return None
                if not hello.get("hello_retry_request"):
                    return hello
                retry = hello
            cursor = end
        del pending[:cursor]
    return retry


def endpoint_text(endpoint):
    host, port = endpoint
    return f"{host}:{port}"


def inspect_capture(path, port):
    flows = []
    active = {}
    for frame in pcap_packets(path):
        packet = tcp_packet(frame)
        if packet is None:
            continue
        sender, receiver, sequence, flags, payload, size = packet
        syn = bool(flags & 0x02)
        if receiver[1] == port:
            endpoints, direction = (sender, receiver), 0
        elif sender[1] == port:
            endpoints, direction = (receiver, sender), 1
        else:
            continue
        if not syn and not size:
            continue
        streams = active.get(endpoints)
        client_syn = direction == 0 and syn and not (flags & 0x10)
        if streams is None or (client_syn and streams[0].syn_sequence not in (None, sequence)):
            streams = (TcpStream(), TcpStream())
            active[endpoints] = streams
            flows.append((endpoints, streams))
        streams[direction].add(sequence, syn, payload, size)
    return {
        "flows": [
            {
                "client": endpoint_text(client),
                "server": endpoint_text(server),
                "client_hello": find_hello(request.contiguous_prefix(), 1),
                "server_hello": find_hello(response.contiguous_prefix(), 2),
                "tcp_first_payload_lengths": {
                    "client_to_server": request.first_lengths,
                    "server_to_client": response.first_lengths,
                },
            }
            for (client, server), (request, response) in flows
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", type=Path)
    parser.add_argument("--port", type=int, default=4433)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be in 1..65535")
    try:
        report = inspect_capture(args.pcap, args.port)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    sys.exit(main())
