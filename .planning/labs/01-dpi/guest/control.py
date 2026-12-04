#!/usr/bin/env python3
"""Benign control endpoints and probes, executed in isolated guest namespaces."""

import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import socket
import ssl
import struct

BODY = b"phase-1-echo-response"
DATAGRAM = hashlib.shake_256(b"phase-1-neutral-udp").digest(148)
NAMES = {"tls-match": "wss.dpi.test", "tls-pass": "control.dpi.test",
         "tls-near": "prefix.wss.dpi.test"}
DNS_QUESTION = b"\x07control\x03dpi\x04test\0" + struct.pack("!HH", 1, 1)
DNS_QUERY = struct.pack("!6H", 0x1234, 0x0100, 1, 0, 0, 0) + DNS_QUESTION
DNS_RESPONSE = (struct.pack("!6H", 0x1234, 0x8180, 1, 1, 0, 0) + DNS_QUESTION
                + struct.pack("!HHHIH4s", 0xc00c, 1, 1, 60, 4, socket.inet_aton("192.0.2.77")))


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        data = BODY + self.path.encode("ascii")
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def serve(args):
    addr = (args.address, args.port)
    if args.case in ("udp-pass", "dns-pass"):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(addr)
            print("READY", flush=True)
            data, remote = sock.recvfrom(1024)
            if args.case == "dns-pass" and data == DNS_QUERY:
                sock.sendto(DNS_RESPONSE, remote)
            elif args.case == "udp-pass" and data == DATAGRAM:
                sock.sendto(BODY, remote)
        return
    with HTTPServer(addr, Handler) as srv:
        if args.case in NAMES:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(args.cert, args.key)
            srv.socket = context.wrap_socket(srv.socket, server_side=True)
        print("READY", flush=True)
        srv.serve_forever()


def probe(args):
    if args.case in ("udp-pass", "dns-pass"):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(2)
            sock.connect((args.address, args.port))
            message = DNS_QUERY if args.case == "dns-pass" else DATAGRAM
            sock.send(message)
            try:
                response = sock.recv(256)
            except TimeoutError:
                return {"delivered": False, "error_type": "TimeoutError", "query_hex": message.hex(),
                        "bytes": 0}
            if args.case == "dns-pass":
                if response != DNS_RESPONSE:
                    raise ValueError("unexpected DNS response for control.dpi.test")
                return {"delivered": True, "qname": "control.dpi.test", "qtype": "A", "address": "192.0.2.77",
                        "rcode": 0, "query_hex": message.hex(), "response_hex": response.hex(),
                        "bytes": len(response), "sha256": hashlib.sha256(response).hexdigest()}
            return {"delivered": response == BODY, "bytes": len(response),
                    "sha256": hashlib.sha256(response).hexdigest()}
    name = NAMES.get(args.case, args.address)
    uri = {"http-match": "/dpi-control/match", "http-pass": "/dpi-control/pass"}.get(args.case, "/")
    import http.client
    if args.case in NAMES:
        conn = http.client.HTTPSConnection(name, args.port, timeout=2, context=ssl.create_default_context(cafile=args.ca))
    else:
        conn = http.client.HTTPConnection(name, args.port, timeout=2)
    try:
        conn.request("GET", uri)
        res = conn.getresponse()
        data = res.read()
        return {"delivered": res.status == 200 and data == BODY + uri.encode("ascii"),
                "name": name, "status": res.status, "uri": uri, "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest()}
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("serve", "probe"))
    parser.add_argument("case")
    parser.add_argument("address")
    parser.add_argument("port", type=int)
    parser.add_argument("--cert", type=Path)
    parser.add_argument("--ca", type=Path)
    parser.add_argument("--key", type=Path)
    args = parser.parse_args()
    if args.operation == "serve":
        serve(args)
        return
    try:
        result = probe(args)
    except (TimeoutError, ConnectionError) as error:
        result = {"delivered": False, "error_type": type(error).__name__}
    print(json.dumps(result))


if __name__ == "__main__":
    main()
