#!/usr/bin/env python3
"""Exercise RFC 9369 vectors and both client/server directions with aioquic on loopback."""

import argparse
import asyncio
from functools import partial
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import ssl
import sys
import tempfile

from aioquic.asyncio import QuicConnectionProtocol, connect, serve
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import HandshakeCompleted
from cryptography import x509
from cryptography.hazmat.primitives import serialization

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[3] / "spikes/008-http3-quic-versions"))
import compare as fixture

V2 = 0x6B3343CF
REQUEST = b"RFC9369 interoperability request"
RESPONSE = b"RFC9369 interoperability response"


class Observation(QuicConnectionProtocol):
    def __init__(self, *args, observed, **kwargs):
        super().__init__(*args, **kwargs)
        self.observed = observed

    def quic_event_received(self, event):
        if isinstance(event, HandshakeCompleted):
            self.observed.update(version=f"0x{self._quic._version:08x}", alpn=event.alpn_protocol)
        super().quic_event_received(event)


async def run(binpath, work):
    ca, cert, key = fixture.issue_certificates()
    (work / "ca.der").write_bytes(x509.load_pem_x509_certificate(ca).public_bytes(serialization.Encoding.DER))
    (work / "cert.der").write_bytes(cert.public_bytes(serialization.Encoding.DER))
    (work / "key.der").write_bytes(key.private_bytes(serialization.Encoding.DER,
                                                    serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

    async def start(role, *extra):
        return await asyncio.create_subprocess_exec(str(binpath), role, str(work), *extra,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)

    async def finish(proc):
        stdout, stderr = await proc.communicate()
        if proc.returncode:
            raise RuntimeError(f"Quinn exited {proc.returncode}: {stderr.decode()}")
        return stdout.decode().strip()

    results = {"aioquic": importlib.metadata.version("aioquic"), "quinn_proto": "0.11.18",
               "rustls": "0.23.46", "payloads_sha256": [hashlib.sha256(data).hexdigest()
                  for data in (REQUEST, RESPONSE)], "vectors": await finish(await start("vectors")), "exchanges": []}
    for quinn_role in ("client", "server"):
        observed = {"quinn_role": quinn_role, "retry_required": True,
                    "verified_server_name": fixture.NAME}
        protocol = partial(Observation, observed=observed)
        if quinn_role == "client":
            received = asyncio.get_running_loop().create_future()

            async def exchange(reader, writer):
                try:
                    request = await reader.read()
                    if request != REQUEST:
                        raise ValueError("wrong request from Quinn")
                    writer.write(RESPONSE)
                    writer.write_eof()
                    await writer.drain()
                    received.set_result(request)
                except Exception as exc:
                    received.set_exception(exc)

            server = await serve(fixture.HOST, 0,
                    configuration=QuicConfiguration(is_client=False, supported_versions=[V2],
                                                      certificate=cert, private_key=key),
                    create_protocol=protocol, retry=True,
                    stream_handler=lambda r, w: asyncio.create_task(exchange(r, w)))
            try:
                port = server._transport.get_extra_info("sockname")[1]
                proc = await start("client", str(port))
                observed["quinn"] = await finish(proc)
                await received
            finally:
                server.close()
        else:
            proc = await start("server")
            try:
                ready = (await proc.stdout.readline()).decode().strip().split()
                if len(ready) != 2 or ready[0] != "READY":
                    raise ValueError(f"Quinn server failed to start: {ready}")
                async with connect(fixture.HOST, int(ready[1]),
                        configuration=QuicConfiguration(is_client=True, supported_versions=[V2],
                              server_name=fixture.NAME, verify_mode=ssl.CERT_REQUIRED, cadata=ca),
                        create_protocol=protocol) as client:
                    reader, writer = await client.create_stream()
                    writer.write(REQUEST)
                    writer.write_eof()
                    if await reader.read() != RESPONSE:
                        raise ValueError("wrong response from Quinn")
                    observed["quinn"] = await finish(proc)
            finally:
                if proc.returncode is None:
                    proc.kill()
                    await proc.wait()
        if observed.get("version") != f"0x{V2:08x}" or observed.get("alpn", "missing") is not None:
            raise ValueError(f"unexpected independent handshake result: {observed}")
        if f"role={quinn_role}" not in observed["quinn"]:
            raise ValueError("missing finished native stream")
        results["exchanges"].append(observed)
    return results


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binary", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    options = p.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as temp:
        result = asyncio.run(asyncio.wait_for(run(options.binary.resolve(), Path(temp)), timeout=25))
    with options.output.open("x") as stream:
        json.dump(result, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(result["vectors"], "mutual QUICv2", len(result["exchanges"]))
