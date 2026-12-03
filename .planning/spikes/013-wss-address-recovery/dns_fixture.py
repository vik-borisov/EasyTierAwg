#!/usr/bin/env python3
"""Serve the fixed synthetic DNS A RRset inside the offline test namespace."""

import argparse
import json
import socket
import struct


HOST = "dpi-edge.test"
CLIENT = "192.0.2.1"
ADDRESSES = ("192.0.2.2", "192.0.2.3")


def response(message, order):
    if len(message) < 17:
        return None
    txid, flags, questions, _, _, _ = struct.unpack_from("!6H", message)
    if questions != 1 or flags & 0xF800:
        return None
    cursor, labels = 12, []
    while cursor < len(message) and message[cursor]:
        length = message[cursor]
        if length > 63 or cursor + length >= len(message):
            return None
        labels.append(message[cursor + 1:cursor + 1 + length])
        cursor += length + 1
    if cursor + 5 > len(message):
        return None
    query_type, query_class = struct.unpack_from("!HH", message, cursor + 1)
    name = b".".join(labels).lower()
    matched = name == HOST.encode() and query_class == 1
    addresses = order if matched and query_type == 1 else []
    code = 0 if matched else 3
    reply = struct.pack("!6H", txid, 0x8480 | (flags & 0x100) | code, 1, len(addresses), 0, 0)
    reply += message[12:cursor + 5]
    for address in addresses:
        reply += struct.pack("!HHHIH4s", 0xC00C, 1, 1, 0, 4, socket.inet_aton(address))
    return reply, {"name": name.decode("ascii", errors="replace"), "type": query_type, "addresses": addresses}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--order", choices=("ab", "ba"), required=True)
    opts = parser.parse_args()
    order = ADDRESSES if opts.order == "ab" else ADDRESSES[::-1]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as service:
        service.bind((ADDRESSES[0], 53))
        print("READY", flush=True)
        while True:
            request, source = service.recvfrom(4096)
            result = response(request, order)
            if result is None:
                continue
            data, reported = result
            service.sendto(data, source)
            print(json.dumps({**reported, "source": source[0]}), flush=True)


if __name__ == "__main__":
    main()
