"""aioquic peer for the phase 06 loopback flow."""

import asyncio
import sys
from pathlib import Path

from aioquic.asyncio import connect, serve
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.packet import QuicProtocolVersion

ALPN = ["quinn-phase06"]
REQUEST = bytes(range(256)) * 256
REPLY = bytes(reversed(range(256))) * 256
VERSIONS = {
    "1": QuicProtocolVersion.VERSION_1,
    "2": QuicProtocolVersion.VERSION_2,
}


def passed():
    print(f"PASS {len(REQUEST)} {len(REPLY)}", flush=True)


async def server(config, retry):
    completion = asyncio.get_running_loop().create_future()

    async def exchange(reader, writer):
        try:
            if await reader.readexactly(len(REQUEST)) != REQUEST:
                raise ValueError("unexpected client stream bytes")
            writer.write(REPLY)
            writer.write_eof()
            if await reader.readexactly(1) != b"\x01":
                raise ValueError("missing client receipt")
            passed()
            completion.set_result(None)
        except Exception as error:
            completion.set_exception(error)

    def start_stream(reader, writer):
        asyncio.create_task(exchange(reader, writer))

    peer = await serve(
        "127.0.0.1", 0, configuration=config, retry=retry, stream_handler=start_stream
    )
    try:
        # aioquic 1.2.0 exposes no public accessor for the ephemeral UDP port.
        print(f"READY {peer._transport.get_extra_info('sockname')[1]}", flush=True)
        await completion
        peer.close()
        await asyncio.sleep(0.10)
    finally:
        peer.close()


async def client(config, port):
    async with connect("127.0.0.1", port, configuration=config) as peer:
        reader, writer = await peer.create_stream()
        writer.write(REQUEST)
        if await reader.readexactly(len(REPLY)) != REPLY:
            raise ValueError("unexpected server stream bytes")
        writer.write(b"\x01")
        writer.write_eof()
        passed()
        await peer.wait_closed()


async def main():
    role, supported, initial, retry, relay_port, cert_dir = sys.argv[1:]
    config = QuicConfiguration(
        is_client=role == "client",
        supported_versions=[VERSIONS[value] for value in supported.split(",")],
        alpn_protocols=ALPN,
        server_name="localhost",
    )
    cert_dir = Path(cert_dir)
    if role == "server":
        config.load_cert_chain(cert_dir / "cert.pem", cert_dir / "key.pem")
        await server(config, retry == "yes")
    else:
        config.load_verify_locations(cafile=str(cert_dir / "cert.pem"))
        if initial != "default":
            config.original_version = VERSIONS[initial]
        await client(config, int(relay_port))


if __name__ == "__main__":
    asyncio.run(asyncio.wait_for(main(), timeout=10))
