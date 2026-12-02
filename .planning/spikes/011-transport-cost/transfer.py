#!/usr/bin/env python3
"""Use fixed synthetic high-entropy chunks and measure a two-way TCP transfer."""

import argparse
import hashlib
import json
from pathlib import Path
import socket
import time


CHUNK_SIZE = 1024 * 1024


def fixture_chunks(seed, workload, sender, size):
    for offset in range(0, size, CHUNK_SIZE):
        prefix = f"dpi11/{seed}/{workload}/{sender}/{offset}".encode()
        yield hashlib.shake_256(prefix).digest(min(CHUNK_SIZE, size - offset))


def receive(connection, count):
    digest = hashlib.sha256()
    buffer = memoryview(bytearray(256 * 1024))
    remaining = count
    first = None
    while remaining:
        received = connection.recv_into(buffer, min(len(buffer), remaining))
        if not received:
            raise RuntimeError(f"short payload: {remaining} bytes missing")
        if first is None:
            first = time.monotonic_ns()
        digest.update(buffer[:received])
        remaining -= received
    return {"bytes": count, "sha256": digest.hexdigest(),
            "first_byte_ns": first, "last_byte_ns": time.monotonic_ns()}


def body_chunks(path, size):
    if not path.stat().st_size:
        raise ValueError("the synthetic fixture is empty")
    with path.open("rb") as source:
        remaining = size
        while remaining:
            piece = source.read(min(256 * 1024, remaining))
            if not piece:
                source.seek(0)
                continue
            yield piece
            remaining -= len(piece)


def send(connection, path, size):
    for chunk in body_chunks(path, size):
        connection.sendall(chunk)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("client", "server"))
    parser.add_argument("local")
    parser.add_argument("remote")
    parser.add_argument("port", type=int)
    parser.add_argument("body", type=Path)
    parser.add_argument("size", type=int)
    parser.add_argument("timeout", type=int)
    args = parser.parse_args()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.settimeout(args.timeout)
        if args.role == "server":
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((args.local, args.port))
            listener.listen(1)
            print("READY", flush=True)
            connection, address = listener.accept()
            with connection:
                if address[0] != args.remote:
                    raise RuntimeError("unexpected overlay source")
                connection.settimeout(args.timeout)
                observation = receive(connection, args.size)
                send(connection, args.body, args.size)
        else:
            listener.bind((args.local, 0))
            listener.connect((args.remote, args.port))
            send(listener, args.body, args.size)
            observation = receive(listener, args.size)
    print(json.dumps(observation), flush=True)


if __name__ == "__main__":
    main()
