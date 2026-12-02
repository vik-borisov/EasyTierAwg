"""One TLS endpoint for Chromium WebSocket echo and the local EasyTier WS peer."""
import asyncio
import base64
import hashlib
import json
from pathlib import Path
import ssl
import sys

from tls_capture import find_hello

GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
PAGE = b"""<!doctype html><script>
const [group, count] = location.pathname.slice(1).split('/');
function exchange(i) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket('wss://' + location.host + '/echo/' + group + '/' + i);
    ws.binaryType = 'arraybuffer';
    const size = group === 'matched' ? 48 : 16 + ((i * 137 + (group === 'test' ? 41 : 0)) % 2048);
    const data = new Uint8Array(size).fill(i % 251);
    ws.onopen = () => ws.send(data);
    ws.onerror = reject;
    ws.onmessage = event => {
      const answer = new Uint8Array(event.data);
      if (answer.length !== size || !answer.every(b => b === i % 251)) reject();
      else { ws.close(); resolve(); }
    };
  });
}
(async () => {
  for (let i=0; i<Number(count); i++) await exchange(i);
  await fetch('/done/' + group);
})().catch(() => fetch('/error/' + group));
</script>"""


async def copy_stream(reader, writer):
    while data := await reader.read(65536):
        writer.write(data)
        await writer.drain()


async def duplex(first, second):
    tasks = [asyncio.create_task(coro) for coro in (first, second)]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def forward(reader, writer):
    upstream, backend = await asyncio.open_connection("192.0.2.2", 4433)
    try:
        await duplex(copy_stream(reader, backend), copy_stream(upstream, writer))
    finally:
        writer.close()
        backend.close()


async def echo(reader, writer, key, group, index):
    accept = base64.b64encode(hashlib.sha1(key + GUID).digest())
    writer.write(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
                 b"Upgrade: websocket\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n")
    await writer.drain()
    opcode, length = await reader.readexactly(2)
    if opcode != 0x82 or length < 128:
        raise ValueError("expected one masked binary message")
    length &= 127
    if length == 126:
        length = int.from_bytes(await reader.readexactly(2), "big")
    expected = 48 if group == "matched" else 16 + ((index * 137 + (41 if group == "test" else 0)) % 2048)
    if length != expected:
        raise ValueError("unexpected message size")
    mask = await reader.readexactly(4)
    data = bytes(b ^ mask[i % 4] for i, b in enumerate(await reader.readexactly(length)))
    if data != bytes([index % 251]) * expected:
        raise ValueError("wrong control message")
    size = bytes([length]) if length < 126 else b"\x7e" + length.to_bytes(2, "big")
    writer.write(b"\x82" + size + data)
    await writer.drain()
    return length


class Ingress:
    def __init__(self, output):
        self.output = output
        self.connections = {}
        self.backend_tls = None
        if sys.argv[5:] == ["wss"]:
            # The isolated loopback peer generates its own ephemeral certificate.
            self.backend_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            self.backend_tls.check_hostname = False
            self.backend_tls.verify_mode = ssl.CERT_NONE

    async def relay(self, reader, writer):
        upstream, backend = await asyncio.open_connection("127.0.0.1", self.inner_port)
        port = backend.get_extra_info("sockname")[1]
        row = {"records": [], "after_upgrade": []}
        self.connections[port] = row

        async def pump(source, destination, direction):
            while True:
                header = await source.readexactly(5)
                size = int.from_bytes(header[3:5], "big")
                payload = await source.readexactly(size)
                if len(row["records"]) < 24:
                    row["records"].append([direction, header[0], size])
                if header[0] == 22 and direction == "c" and "hello" not in row:
                    row["hello"] = find_hello(header + payload, 1)
                if row.get("upgraded") and header[0] == 23 and len(row["after_upgrade"]) < 6:
                    # The first server record carries HTTP 101.
                    row["after_upgrade"].append([direction, size])
                destination.write(header + payload)
                await destination.drain()

        try:
            await duplex(pump(reader, backend, "c"), pump(upstream, writer, "s"))
        finally:
            self.connections.pop(port, None)
            backend.close()
            writer.close()

    async def handle(self, reader, writer):
        row = self.connections[writer.get_extra_info("peername")[1]]
        backend = None
        try:
            tls = writer.get_extra_info("ssl_object")
            row.update(tls=tls.version(), resumed=tls.session_reused)
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 8)
            path = head.split(b" ", 2)[1].decode()
            if path == "/peer":
                row.update(kind="easytier", trial=(self.output / "current").read_text())
                replies, backend = await asyncio.open_connection("127.0.0.1", 31123, ssl=self.backend_tls)
                backend.write(head)
                await backend.drain()
                upgrade = await replies.readuntil(b"\r\n\r\n")
                if not upgrade.startswith(b"HTTP/1.1 101 "):
                    raise ValueError("backend rejected WSS upgrade")
                row["upgraded"] = True
                writer.write(upgrade)
                await writer.drain()
                await duplex(copy_stream(reader, backend), copy_stream(replies, writer))
            elif path.startswith("/echo/"):
                _, _, group, index = path.split("/")
                key = next(line.split(b":", 1)[1].strip() for line in head.splitlines()
                           if line.lower().startswith(b"sec-websocket-key:"))
                row.update(kind="browser", group=group, index=int(index), upgraded=True)
                row["echo_bytes"] = await echo(reader, writer, key, group, int(index))
                await asyncio.wait_for(reader.read(64), 3)
            else:
                if path in ("/done/train", "/done/test", "/done/matched", "/error/train", "/error/test", "/error/matched"):
                    (self.output / path[1:].replace("/", "-")).touch()
                body = PAGE if path.startswith(("/train/", "/test/", "/matched/")) else b""
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n"
                             + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
                await writer.drain()
        finally:
            if "kind" in row:
                with (self.output / "sessions.jsonl").open("a") as stream:
                    print(json.dumps(row, sort_keys=True), file=stream)
            if backend:
                backend.close()
            writer.close()


async def main():
    if sys.argv[1] == "forward":
        service = await asyncio.start_server(forward, "10.0.2.15", 4433)
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.num_tickets = 0
        context.load_cert_chain(sys.argv[2], sys.argv[3])
        ingress = Ingress(Path(sys.argv[4]))
        inner = await asyncio.start_server(ingress.handle, "127.0.0.1", 0, ssl=context)
        ingress.inner_port = inner.sockets[0].getsockname()[1]
        service = await asyncio.start_server(ingress.relay, sys.argv[1], 4433)
    print("READY", flush=True)
    await service.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
