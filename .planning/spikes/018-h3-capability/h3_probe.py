#!/usr/bin/env python3
"""Check local HTTP/3 primitives with a fixed lab peer that forwards nothing."""

import asyncio
from functools import partial
from importlib.metadata import version
import json
from pathlib import Path
import ssl
import sys

from aioquic.asyncio import QuicConnectionProtocol, connect, serve
from aioquic.h3.connection import H3Connection, Setting
from aioquic.h3.events import DatagramReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "008-http3-quic-versions"))
from compare import HOST, NAME, VERSION_WORDS, issue_certificates


REQUEST_DATA = b"gsd018-local-request"
RESPONSE_DATA = b"gsd018-local-response"


class Fixture(QuicConnectionProtocol):
    def __init__(self, *args, enabled, server_result=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.enabled = enabled
        self.server_result = server_result
        self.events = asyncio.Queue()
        self.http = None
        self.datagram_stream = None
        self.negotiated = None

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated):
            self.negotiated = {"alpn": event.alpn_protocol, "quic_version": f"0x{self._quic._version:08x}"}
            if self.server_result is not None:
                self.server_result["negotiated"] = self.negotiated
            self.http = H3Connection(self._quic, enable_webtransport=self.enabled)
        if self.http is None:
            return
        for item in self.http.handle_event(event):
            if self.server_result is None:
                self.events.put_nowait(item)
            else:
                self.handle_request(item)

    def handle_request(self, event):
        if isinstance(event, HeadersReceived):
            headers = dict(event.headers)
            self.server_result["settings"] = observed_settings(self.http)
            extended = (headers.get(b":method"), headers.get(b":protocol")) == (b"CONNECT", b"connect-udp")
            if extended:
                self.server_result["extended_connect_headers"] = True
                self.http.send_headers(event.stream_id, [(b":status", b"501")], end_stream=True)
            elif headers.get(b":path") == b"/lab" and self.enabled:
                self.datagram_stream = event.stream_id
                self.http.send_headers(event.stream_id, [(b":status", b"200")], end_stream=False)
            else:
                self.http.send_headers(event.stream_id, [(b":status", b"404")], end_stream=True)
        if isinstance(event, DatagramReceived) and event.stream_id == self.datagram_stream:
            self.server_result["received_lab_datagram"] = event.data == REQUEST_DATA
            if event.data == REQUEST_DATA:
                self.http.send_datagram(event.stream_id, RESPONSE_DATA)
        self.transmit()

    def request(self, method, path, *, protocol=None):
        stream_id = self._quic.get_next_available_stream_id()
        headers = [(b":method", method), (b":scheme", b"https"), (b":authority", NAME.encode()), (b":path", path)]
        if protocol is not None:
            headers.append((b":protocol", protocol))
        self.http.send_headers(stream_id, headers, end_stream=protocol is not None)
        self.transmit()
        return stream_id

    async def receive(self, event_type, stream_id):
        while True:
            event = await self.events.get()
            if isinstance(event, event_type) and event.stream_id == stream_id:
                return event


def observed_settings(http):
    peer = http.received_settings or {}
    return {
        "extended_connect": peer.get(Setting.ENABLE_CONNECT_PROTOCOL, 0) == 1,
        "h3_datagram": peer.get(Setting.H3_DATAGRAM, 0) == 1,
    }


async def probe(quic_version, enabled, certs):
    ca, certificate, key = certs
    server_result = {}
    options = {
        "alpn_protocols": ["h3"],
        "supported_versions": [quic_version],
        "max_datagram_frame_size": 1200 if enabled else None,
    }
    server = await serve(
        HOST, 0,
        configuration=QuicConfiguration(is_client=False, certificate=certificate, private_key=key, **options),
        create_protocol=partial(Fixture, enabled=enabled, server_result=server_result),
    )
    try:
        address = server._transport.get_extra_info("sockname")
        client_config = QuicConfiguration(
            is_client=True, server_name=NAME, cadata=ca, verify_mode=ssl.CERT_REQUIRED, **options,
        )
        async with connect(*address, configuration=client_config,
                           create_protocol=partial(Fixture, enabled=enabled)) as client:
            datagram_received = False
            if enabled:
                stream_id = client.request(b"GET", b"/lab")
                response = await client.receive(HeadersReceived, stream_id)
                if dict(response.headers).get(b":status") != b"200":
                    raise ValueError("lab datagram stream did not open")
                client.http.send_datagram(stream_id, REQUEST_DATA)
                client.transmit()
                item = await client.receive(DatagramReceived, stream_id)
                datagram_received = item.data == RESPONSE_DATA
            stream_id = client.request(b"CONNECT", b"/lab", protocol=b"connect-udp")
            response = await client.receive(HeadersReceived, stream_id)
            status = int(dict(response.headers)[b":status"])
            settings = observed_settings(client.http)
            client_negotiated = client.negotiated
    finally:
        server.close()
    expected = {"extended_connect": True, "h3_datagram": enabled}
    expected_protocol = {"alpn": "h3", "quic_version": f"0x{quic_version:08x}"}
    if (client_negotiated != expected_protocol or server_result.get("negotiated") != expected_protocol
            or settings != expected or server_result.get("settings") != expected or status != 501
            or server_result.get("extended_connect_headers") is not True
            or datagram_received is not enabled
            or server_result.get("received_lab_datagram", False) is not enabled):
        raise ValueError("H3 settings, lab datagrams, or deliberate extended CONNECT rejection disagreed")
    return {
        "quic_version": f"0x{quic_version:08x}",
        "datagram_option": enabled,
        "client_negotiated": client_negotiated,
        "server_negotiated": server_result["negotiated"],
        "client_observed_settings": settings,
        "server_observed_settings": server_result["settings"],
        "extended_connect_fixture_status": status,
        "stream_associated_datagrams_verified_both_ways": datagram_received,
        "udp_forwarding": "not-implemented",
    }


async def main():
    certs = issue_certificates()
    runs = [
        await asyncio.wait_for(probe(VERSION_WORDS[number], enabled, certs), 8)
        for number in (1, 2) for enabled in (False, True)
    ]
    print(json.dumps({"aioquic": version("aioquic"), "results": runs}, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
