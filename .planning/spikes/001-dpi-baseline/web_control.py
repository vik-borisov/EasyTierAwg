#!/usr/bin/env python3
"""Synthetic HTTPS and HTTP/3 controls for an isolated DPI testbed."""

import argparse
from contextlib import closing
import hashlib
import http.client
import http.server
import ipaddress
import json
import math
import selectors
import signal
import socket
import ssl
import subprocess
import time
from pathlib import Path


BODY = b"".join(hashlib.sha256(counter.to_bytes(4, "big")).digest() for counter in range(8192))
BODY_HASH = hashlib.sha256(BODY).hexdigest()
PATH = "/"


def emit(record):
    print(json.dumps(record, separators=(",", ":"), sort_keys=True), flush=True)


class DependencyUnavailable(Exception):
    """The offline HTTP/3 helper is unavailable."""


class HTTPSHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path != PATH:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        try:
            self.wfile.write(BODY)
        except (BrokenPipeError, ConnectionResetError):
            # The traffic cap case deliberately interrupts this transfer.
            pass

    def log_message(self, format, *args):
        pass


class HTTPSv6Server(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6


def tls_context(cert, key=None):
    if key is None:
        context = ssl.create_default_context(cafile=cert)
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
    context.set_alpn_protocols(["http/1.1"])
    return context


def h3_command(args, *tail):
    path = args.h3_bin.resolve()
    if not path.is_file():
        raise DependencyUnavailable(f"offline HTTP/3 helper missing at {path}")
    return [str(path), args.command, args.ip, str(args.port), args.cert, *tail]


def stop(signum, frame):
    raise KeyboardInterrupt


def serve(args):
    h3_child = None
    try:
        if not args.https_only:
            h3_child = subprocess.Popen(h3_command(args, args.key), stdout=subprocess.PIPE)
            with selectors.DefaultSelector() as selector:
                selector.register(h3_child.stdout, selectors.EVENT_READ)
                if not selector.select(timeout=3) or h3_child.stdout.readline() != b"ready\n":
                    raise OSError("the HTTP/3 helper did not become ready")
        context = tls_context(args.cert, args.key)
        server_class = HTTPSv6Server if ":" in args.ip else http.server.ThreadingHTTPServer
        with server_class((args.ip, args.port), HTTPSHandler) as https:
            https.socket = context.wrap_socket(https.socket, server_side=True)
            protocols = ["https", "h3"] if h3_child else ["https"]
            emit({"event": "ready", "ip": args.ip, "port": args.port, "protocols": protocols})
            https.serve_forever()
    finally:
        if h3_child is not None:
            h3_child.stdout.close()
            h3_child.terminate()
            try:
                h3_child.wait(timeout=1)
            except subprocess.TimeoutExpired:
                h3_child.kill()
                h3_child.wait()


def probe_https(args, result, digest):
    context = tls_context(args.cert)
    with closing(http.client.HTTPSConnection(args.ip, args.port, context=context, timeout=args.timeout)) as connection:
        connection.connect()
        result["alpn"] = connection.sock.selected_alpn_protocol()
        connection.request("GET", PATH)
        response = connection.getresponse()
        result["http_version"] = {10: "HTTP/1.0", 11: "HTTP/1.1"}.get(response.version)
        result["status"] = response.status
        deadline = time.monotonic() + args.timeout
        while result["bytes"] <= len(BODY):
            if time.monotonic() >= deadline:
                raise TimeoutError("HTTPS response timed out")
            data = response.read1(min(16384, len(BODY) + 1 - result["bytes"]))
            if not data:
                break
            digest.update(data)
            result["bytes"] += len(data)


def probe_h3(args):
    timeout_ms = max(1, round(args.timeout * 1000))
    child = subprocess.run(
        h3_command(args, str(timeout_ms)),
        capture_output=True,
        text=True,
        timeout=args.timeout + 0.5,
    )
    if not child.stdout.strip():
        raise OSError(child.stderr.strip() or f"HTTP/3 helper exited with status {child.returncode}")
    result = json.loads(child.stdout)
    if child.returncode != 0:
        result["ok"] = False
    return result


def probe(args):
    result = {
        "protocol": args.protocol,
        "http_version": None,
        "alpn": None,
        "status": None,
        "bytes": 0,
        "sha256": None,
        "ok": False,
    }
    digest = hashlib.sha256()
    started = time.monotonic()
    try:
        if args.protocol == "h3":
            result = probe_h3(args)
        else:
            probe_https(args, result, digest)
            result["ok"] = (
                result["http_version"] == "HTTP/1.1"
                and result["alpn"] == "http/1.1"
                and result["status"] == 200
                and result["bytes"] == len(BODY)
                and digest.hexdigest() == BODY_HASH
            )
            if not result["ok"]:
                result["error"] = "unexpected_response"
    except DependencyUnavailable as error:
        result.update(error="dependency_unavailable", detail=str(error))
    except (TimeoutError, subprocess.TimeoutExpired):
        result["error"] = "timeout"
    except (OSError, ValueError, http.client.HTTPException) as error:
        result.update(error=type(error).__name__, detail=str(error))
    if args.protocol == "https" and result["bytes"]:
        result["sha256"] = digest.hexdigest()
    result["elapsed_ms"] = round((time.monotonic() - started) * 1000, 3)
    emit(result)
    return 0 if result["ok"] else 1


def lab_ip(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("use a literal lab IP address") from error
    if address.is_global or address.is_multicast or address.is_unspecified:
        raise argparse.ArgumentTypeError("use a non-global unicast lab IP address")
    return str(address)


def port_number(value):
    port = int(value)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("use a port between 1 and 65535")
    return port


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    server = commands.add_parser("serve")
    client = commands.add_parser("probe")
    for command in (server, client):
        command.add_argument("--ip", type=lab_ip, required=True)
        command.add_argument("--port", type=port_number, default=4433)
        command.add_argument("--cert", required=True)
        command.add_argument("--h3-bin", type=Path, default=Path(__file__).with_name("h3-control"))
    server.add_argument("--key", required=True)
    server.add_argument("--https-only", action="store_true", help="omit H3 when the offline helper is absent")
    client.add_argument("--protocol", choices=("https", "h3"), required=True)
    client.add_argument("--timeout", type=float, default=3.0)
    args = parser.parse_args()
    if args.command == "probe":
        if not math.isfinite(args.timeout) or args.timeout <= 0:
            parser.error("--timeout must be positive and finite")
        return probe(args)
    signal.signal(signal.SIGTERM, stop)
    try:
        serve(args)
    except DependencyUnavailable as error:
        emit({"event": "error", "error": "dependency_unavailable", "detail": str(error)})
        return 1
    except OSError as error:
        emit({"event": "error", "error": type(error).__name__, "detail": str(error)})
        return 1
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
