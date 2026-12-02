#!/usr/bin/env python3
"""Compare genuine TLS-validated HTTP/3 over QUIC versions 1 and 2 on loopback."""

import argparse
import asyncio
import datetime
import hashlib
import json
import platform
import random
import ssl
import time
from functools import partial
from importlib.metadata import version
from pathlib import Path

from aioquic.asyncio import QuicConnectionProtocol, connect, serve
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated, HandshakeCompleted, ProtocolNegotiated
from aioquic.quic.packet import QuicProtocolVersion
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


HOST = "127.0.0.1"
NAME = "dpi008.lab.test"
BODY = b"".join(hashlib.sha256(i.to_bytes(4, "big")).digest() for i in range(8192))
BODY_HASH = hashlib.sha256(BODY).hexdigest()
VERSION_WORDS = {1: int(QuicProtocolVersion.VERSION_1), 2: int(QuicProtocolVersion.VERSION_2)}


def issue_certificates():
    now = datetime.datetime.now(datetime.timezone.utc)
    issuer_key = ec.generate_private_key(ec.SECP256R1())
    service_key = ec.generate_private_key(ec.SECP256R1())
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "DPI 008 lab CA")])
    service = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, NAME)])

    def certificate(subject, public_key, is_ca):
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=1))
            .not_valid_after(now + datetime.timedelta(hours=1))
            .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
        )
        if not is_ca:
            builder = (
                builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(NAME)]), critical=False)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            )
        return builder.sign(issuer_key, hashes.SHA256())

    ca = certificate(issuer, issuer_key.public_key(), True)
    leaf = certificate(service, service_key.public_key(), False)
    return ca.public_bytes(serialization.Encoding.PEM), leaf, service_key


def parse_wire_header(data):
    """Read the plain invariant header at the start of one UDP datagram."""
    if len(data) < 7 or not data[0] & 0x80:
        return None
    wire_version = int.from_bytes(data[1:5], "big")
    destination_length = data[5]
    source_offset = 6 + destination_length
    if destination_length > 20 or source_offset >= len(data):
        return None
    source_length = data[source_offset]
    end = source_offset + 1 + source_length
    if source_length > 20 or end > len(data):
        return None
    header = {
        "version": f"0x{wire_version:08x}",
        "first_five_hex": data[:5].hex(),
        "dcid": data[6:source_offset].hex(),
        "scid": data[source_offset + 1:end].hex(),
        "udp_bytes": len(data),
    }
    if wire_version == 0:
        header["kind"] = "version_negotiation"
        header["offered_versions"] = [
            f"0x{int.from_bytes(data[i:i + 4], 'big'):08x}"
            for i in range(end, len(data) - 3, 4)
        ]
    else:
        types = {
            VERSION_WORDS[1]: ("initial", "zero_rtt", "handshake", "retry"),
            VERSION_WORDS[2]: ("retry", "initial", "zero_rtt", "handshake"),
        }
        header["kind"] = types.get(wire_version, ("unknown",) * 4)[(data[0] >> 4) & 3]
    return header


class WireRelay(asyncio.DatagramProtocol):
    def start_trial(self, upstream):
        self.upstream = upstream
        self.client = None
        self.wire = {key: {"udp_datagrams": 0, "long_headers": []} for key in ("c2s", "s2c")}

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, address):
        if address == self.upstream:
            direction, target = "s2c", self.client
        else:
            if self.client is not None and address != self.client:
                return
            self.client = address
            direction, target = "c2s", self.upstream
        if target is None:
            return
        stream = self.wire[direction]
        stream["udp_datagrams"] += 1
        header = parse_wire_header(data)
        if header is not None:
            stream["long_headers"].append(header)
        self.transport.sendto(data, target)


class H3Peer(QuicConnectionProtocol):
    def __init__(self, *args, evidence, is_server, **kwargs):
        super().__init__(*args, **kwargs)
        self.evidence = evidence
        self.is_server = is_server
        self.http = None
        self.response = None
        self.body = bytearray()

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated):
            self.http = H3Connection(self._quic)
        if isinstance(event, HandshakeCompleted):
            self.evidence["alpn"] = event.alpn_protocol
            # The relay attests the version independently from this stack field.
            self.evidence["quic_version"] = f"0x{self._quic._version:08x}"
            self.evidence["session_resumed"] = event.session_resumed
            if not self.is_server:
                certificate = self._quic.tls._peer_certificate
                self.evidence["verified_peer_leaf_sha256"] = certificate.fingerprint(hashes.SHA256()).hex()
        if isinstance(event, ConnectionTerminated):
            self.evidence["termination"] = {
                "error_code": event.error_code,
                "frame_type": event.frame_type,
                "reason": event.reason_phrase,
            }
            if self.response is not None and not self.response.done():
                self.response.set_exception(ConnectionError(event.reason_phrase))
        if self.http is not None:
            for http_event in self.http.handle_event(event):
                if self.is_server:
                    self.handle_request(http_event)
                else:
                    self.handle_response(http_event)

    def handle_request(self, event):
        if not isinstance(event, HeadersReceived) or not event.stream_ended:
            return
        headers = dict(event.headers)
        valid = headers.get(b":method") == b"GET" and headers.get(b":path") == b"/payload"
        body = BODY if valid else b""
        self.evidence["http_requests"] = self.evidence.get("http_requests", 0) + 1
        self.http.send_headers(
            stream_id=event.stream_id,
            headers=[
                (b":status", b"200" if valid else b"404"),
                (b"content-type", b"application/octet-stream"),
                (b"content-length", str(len(body)).encode()),
            ],
        )
        self.http.send_data(stream_id=event.stream_id, data=body, end_stream=True)
        self.transmit()

    def handle_response(self, event):
        if self.response is None or self.response.done() or event.stream_id != self.stream_id:
            return
        if isinstance(event, HeadersReceived):
            self.evidence["http_status"] = int(dict(event.headers)[b":status"])
        if isinstance(event, DataReceived):
            self.body.extend(event.data)
            if len(self.body) > len(BODY):
                self.response.set_exception(ValueError("response exceeds expected body size"))
                return
        if event.stream_ended:
            self.evidence["payload_bytes"] = len(self.body)
            self.evidence["payload_sha256"] = hashlib.sha256(self.body).hexdigest()
            self.response.set_result(None)

    async def get(self):
        self.response = asyncio.get_running_loop().create_future()
        self.stream_id = self._quic.get_next_available_stream_id()
        self.http.send_headers(
            stream_id=self.stream_id,
            headers=[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", NAME.encode()), (b":path", b"/payload")],
            end_stream=True,
        )
        self.transmit()
        await self.response


async def probe(relay_address, quic_version, ca, client_evidence):
    config = QuicConfiguration(
        is_client=True,
        alpn_protocols=["h3"],
        supported_versions=[VERSION_WORDS[quic_version]],
        server_name=NAME,
        cadata=ca,
        verify_mode=ssl.CERT_REQUIRED,
    )
    protocol = partial(H3Peer, evidence=client_evidence, is_server=False)
    async with connect(*relay_address, configuration=config, create_protocol=protocol) as client:
        await client.get()


def assert_trial(row, leaf_hash):
    client_version = f"0x{VERSION_WORDS[row['client_requested']]:08x}"
    server_version = f"0x{VERSION_WORDS[row['server_configured']]:08x}"
    c2s = row["wire"]["c2s"]["long_headers"]
    s2c = row["wire"]["s2c"]["long_headers"]
    initial = next((p for p in c2s if p["kind"] == "initial"), None)
    if initial is None or initial["version"] != client_version or initial["udp_bytes"] < 1200:
        return False
    if client_version != server_version:
        return (
            bool(row.get("error"))
            and not row["client"].get("alpn")
            and not row["client"].get("payload_bytes")
            and not row["server"].get("http_requests")
            and all(item["version"] == client_version for item in c2s)
            and all(item["version"] == "0x00000000" for item in s2c)
            and any(
                item["kind"] == "version_negotiation"
                and item["dcid"] == initial["scid"]
                and item["scid"] == initial["dcid"]
                and server_version in item["offered_versions"]
                and client_version not in item["offered_versions"]
                for item in s2c
            )
        )
    return (
        row.get("error") is None
        and row["client"].get("alpn") == row["server"].get("alpn") == "h3"
        and row["client"].get("quic_version") == row["server"].get("quic_version") == client_version
        and row["client"].get("verified_peer_leaf_sha256") == leaf_hash
        and row["client"].get("session_resumed") is row["server"].get("session_resumed") is False
        and row["client"].get("http_status") == 200
        and row["client"].get("payload_bytes") == len(BODY)
        and row["client"].get("payload_sha256") == BODY_HASH
        and row["server"].get("http_requests") == 1
        and any(packet["kind"] == "initial" and packet["dcid"] == initial["scid"] for packet in s2c)
        and all(packet["version"] == client_version for packet in c2s + s2c)
    )


async def run(trials, seed):
    ca, leaf, service_key = issue_certificates()
    leaf_hash = leaf.fingerprint(hashes.SHA256()).hex()
    transport, relay = await asyncio.get_running_loop().create_datagram_endpoint(
        WireRelay, local_addr=(HOST, 0)
    )
    relay_address = transport.get_extra_info("sockname")
    upstream_port = 0
    order = [(wire, wire) for _ in range(trials) for wire in (1, 2)] + [(1, 2), (2, 1)]
    random.Random(seed).shuffle(order)
    results = []
    try:
        for attempt, (client_version, server_version) in enumerate(order, 1):
            client_evidence, server_evidence = {}, {}
            config = QuicConfiguration(
                is_client=False,
                alpn_protocols=["h3"],
                supported_versions=[VERSION_WORDS[server_version]],
                certificate=leaf,
                private_key=service_key,
            )
            server = await serve(
                HOST, upstream_port, configuration=config,
                create_protocol=partial(H3Peer, evidence=server_evidence, is_server=True),
            )
            upstream = server._transport.get_extra_info("sockname")
            upstream_port = upstream[1]
            relay.start_trial(upstream)
            row = {
                "attempt": attempt,
                "client_requested": client_version,
                "server_configured": server_version,
                "client": client_evidence,
                "server": server_evidence,
            }
            started = time.monotonic()
            try:
                await asyncio.wait_for(probe(relay_address, client_version, ca, client_evidence), timeout=4)
            except (TimeoutError, ConnectionError, OSError, ValueError) as error:
                row["error"] = {"type": type(error).__name__, "detail": str(error)}
            finally:
                server.close()
                await asyncio.sleep(0)
            row["elapsed_ms"] = round((time.monotonic() - started) * 1000, 3)
            row["wire"] = relay.wire
            row["passed"] = assert_trial(row, leaf_hash)
            results.append(row)
    finally:
        transport.close()
    return {
        "scope": "one offline IPv4 loopback path with a transparent UDP observer",
        "python": platform.python_version(),
        "platform": platform.platform(),
        "aioquic": version("aioquic"),
        "trials_per_matching_arm": trials,
        "seed": seed,
        "relay_address": relay_address,
        "server_address": [HOST, upstream_port],
        "tls_server_name": NAME,
        "tls_leaf_sha256": leaf_hash,
        "expected_payload_bytes": len(BODY),
        "expected_payload_sha256": BODY_HASH,
        "results": results,
        "all_passed": all(row["passed"] for row in results),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trials", type=int, default=12)
    parser.add_argument("--seed", type=int, default=20261202)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if not 1 <= args.trials <= 100:
        parser.error("--trials must be between 1 and 100")
    result = asyncio.run(run(args.trials, args.seed))
    data = json.dumps(result, indent=2) + "\n"
    if args.output is None:
        print(data, end="")
    else:
        args.output.write_text(data, encoding="utf-8")
    return 0 if result["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
