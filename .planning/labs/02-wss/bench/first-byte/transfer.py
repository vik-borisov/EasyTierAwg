#!/usr/bin/env python3
"""Use the original payload measurement, timestamping only the first client sendall."""
import sys
import time
import original_transfer as old
from original_transfer import fixture_chunks


if __name__ == "__main__":
    if sys.argv[1] == "client":
        original_send, original_receive = old.send, old.receive
        bounds = {}
        def send(conn, body, size):
            class FirstSend:
                def sendall(self, chunk):
                    if not bounds:
                        bounds["first_sendall_begin_ns"] = time.monotonic_ns()
                        try:
                            return conn.sendall(chunk)
                        finally:
                            bounds["first_sendall_end_ns"] = time.monotonic_ns()
                    return conn.sendall(chunk)
            return original_send(FirstSend(), body, size)
        def receive(conn, size):
            return {**original_receive(conn, size), **bounds}
        old.send, old.receive = send, receive
    old.main()
