#!/usr/bin/env python3
"""Measure fresh Chromium WSS application controls on a pinned loopback edge."""

import argparse
import asyncio
import base64
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import platform
import runpy
import shutil
import ssl
import subprocess
import sys
import tempfile
import time

from corpus import PATTERNS, payload, sizes


HERE = Path(__file__).resolve().parent
SPIKES = HERE.parent
sys.path.insert(0, str(SPIKES / "002-wss-https-edge"))
SPEC = importlib.util.spec_from_file_location("edge009", SPIKES / "009-browser-wss/edge.py")
EDGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EDGE)
HOST = "dpi-edge.localhost"
PORT = 4433
PAGE = """<!doctype html><script>
const plan = PLAN;
const group = location.pathname.split('/')[1];
const cases = plan[group].messages;
function value(i, m, p) { return (i * 17 + m * 29 + p * 7) % 251; }
function exchange(i, lengths) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket('wss://' + location.host + '/echo/' + group + '/' + i);
    ws.binaryType = 'arraybuffer';
    let message = 0;
    function send() {
      const data = Uint8Array.from({length: lengths[message]}, (_, p) => value(i, message, p));
      ws.send(data);
    }
    ws.onopen = send;
    ws.onerror = () => reject(new Error('WebSocket failure'));
    ws.onmessage = event => {
      const answer = new Uint8Array(event.data);
      if (answer.length !== lengths[message] || !answer.every((b,p) => b === value(i,message,p))) {
        reject(new Error('echo differs')); ws.close(); return;
      }
      message++;
      if (message === lengths.length) ws.close(); else send();
    };
    ws.onclose = () => message === lengths.length ? resolve() : reject(new Error('early close'));
  });
}
(async () => {
  for (let i=0; i<cases.length; i++) await exchange(i, cases[i]);
  await fetch('/done/' + group);
})().catch(error => fetch('/error/' + group));
</script>"""


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def freeze_rules():
    original = SPIKES / "009-browser-wss"
    audit = runpy.run_path(str(original / "verify.py"))["audit"]
    frozen = {"kind": "prior-fixed-rules", "training": "GSD 009 historical train cohorts", "rules": {}}
    for role, name in (("baseline", "main"), ("variant", "privacy")):
        _, metrics = audit(original / role, name)
        frozen["rules"][role] = {}
        for stage, groups in metrics.items():
            train = groups["train"]
            frozen["rules"][role][stage] = sorted(set(train["easytier"]) - set(train["browser"]))
    frozen["source_sha256"] = {str(path.relative_to(SPIKES)): sha(path) for path in (
        original / "verify.py", original / "baseline/evidence/sessions.jsonl",
        original / "variant/evidence/sessions.jsonl", original / "comparison.json")}
    return frozen


async def frame(reader):
    opcode, length = await reader.readexactly(2)
    if not length & 128:
        raise ValueError("unmasked browser frame")
    length &= 127
    if length == 126:
        length = int.from_bytes(await reader.readexactly(2), "big")
    elif length == 127:
        raise ValueError("unexpected large frame")
    mask = await reader.readexactly(4)
    data = await reader.readexactly(length)
    return opcode, bytes(value ^ mask[index % 4] for index, value in enumerate(data))


async def reply(writer, opcode, data):
    length = bytes([len(data)]) if len(data) < 126 else b"\x7e" + len(data).to_bytes(2, "big")
    writer.write(bytes([opcode]) + length + data)
    await writer.drain()


class Ingress(EDGE.Ingress):
    def __init__(self, output, plan):
        super().__init__(output)
        self.plan = plan
        self.errors = []

    async def handle(self, reader, writer):
        row = self.connections[writer.get_extra_info("peername")[1]]
        try:
            tls = writer.get_extra_info("ssl_object")
            row.update(tls=tls.version(), resumed=tls.session_reused)
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 8)
            path = head.split(b" ", 2)[1].decode()
            if path.startswith("/echo/"):
                _, _, group, index_text = path.split("/")
                index = int(index_text)
                group_plan = self.plan[group]
                row.update(kind="browser", group=group, index=index, pattern=group_plan["pattern"],
                           messages=[], started_monotonic_ns=time.monotonic_ns(), upgraded=True,
                           tls_connection_peer=writer.get_extra_info("peername"),
                           started_at=datetime.now(timezone.utc).isoformat())
                key = next(line.split(b":", 1)[1].strip() for line in head.splitlines()
                           if line.lower().startswith(b"sec-websocket-key:"))
                accept = base64.b64encode(hashlib.sha1(key + EDGE.GUID).digest())
                writer.write(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
                             b"Upgrade: websocket\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n")
                await writer.drain()
                for message, size in enumerate(group_plan["messages"][index]):
                    opcode, data = await asyncio.wait_for(frame(reader), 8)
                    if opcode != 0x82 or data != payload(index, message, size):
                        raise ValueError("browser application payload differs")
                    row["messages"].append({"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
                    await reply(writer, 0x82, data)
                opcode, data = await asyncio.wait_for(frame(reader), 8)
                if opcode != 0x88:
                    raise ValueError("expected close after application messages")
                await reply(writer, opcode, data)
                row.update(completed=True, finished_monotonic_ns=time.monotonic_ns())
            else:
                pieces = path.strip("/").split("/")
                if pieces[0] in ("done", "error") and len(pieces) == 2 and pieces[1] in self.plan:
                    (self.output / f"{pieces[0]}-{pieces[1]}").touch()
                body = PAGE.replace("PLAN", json.dumps(self.plan)).encode() if pieces[0] in self.plan else b""
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n"
                             + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
                await writer.drain()
        except Exception as error:
            row["error"] = str(error)
            self.errors.append(str(error))
        finally:
            if row.get("kind") == "browser":
                with (self.output / "sessions.jsonl").open("a") as stream:
                    print(json.dumps(row, sort_keys=True), file=stream)
            writer.close()


async def measure(args, work, cert, key, pin, plan):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.num_tickets = 0
    context.load_cert_chain(cert, key)
    ingress = Ingress(args.output, plan)
    inner = await asyncio.start_server(ingress.handle, "127.0.0.1", 0, ssl=context)
    ingress.inner_port = inner.sockets[0].getsockname()[1]
    service = await asyncio.start_server(ingress.relay, "127.0.0.1", PORT)
    versions = {}
    try:
        for group, cohort in plan.items():
            binary = Path(cohort["binary"])
            profile = work / f"profile-{group}"
            log = args.output / f"browser-{group}.log"
            command = [str(binary), "--headless", "--no-first-run", "--disable-background-networking",
                       "--enable-logging=stderr", "--disable-component-update", "--disable-sync",
                       "--disable-default-apps", "--disable-extensions", "--disable-gpu",
                       "--no-proxy-server", "--disable-quic", f"--user-data-dir={profile}",
                       f"--ignore-certificate-errors-spki-list={pin}",
                       "--host-resolver-rules=MAP dpi-edge.localhost 127.0.0.1",
                       f"https://{HOST}:{PORT}/{group}/{args.sessions}"]
            with log.open("wb") as stream:
                process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 30 + args.sessions
                while not (args.output / f"done-{group}").exists():
                    if process.poll() is not None or (args.output / f"error-{group}").exists() or time.monotonic() > deadline:
                        raise RuntimeError(f"browser cohort failed {group}")
                    await asyncio.sleep(0.1)
                versions[group] = {"sha256": sha(binary), "sessions": args.sessions,
                                   "pattern": cohort["pattern"], "fresh_profile": True}
            finally:
                process.terminate()
                try:
                    process.wait(5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
        await asyncio.sleep(0.2)
        if ingress.errors:
            raise RuntimeError(str(ingress.errors))
        (args.output / "browsers.json").write_text(json.dumps(versions, indent=2, sort_keys=True) + "\n")
    finally:
        service.close()
        inner.close()
        await service.wait_closed()
        await inner.wait_closed()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--browser-1208", type=Path, required=True)
    parser.add_argument("--browser-1248", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--sessions", type=int, default=12)
    args = parser.parse_args()
    if not ssl.HAS_TLSv1_3:
        parser.error("requires a Python interpreter with TLS 1.3")
    if args.sessions != 12:
        parser.error("this bounded corpus requires exactly 12 sessions per pattern")
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=False)
    plan = {f"b{build}-{pattern}": {"pattern": pattern, "binary": str(binary.resolve(strict=True)),
            "messages": [sizes(pattern, index) for index in range(args.sessions)]}
            for build, binary in ((1208, args.browser_1208), (1248, args.browser_1248)) for pattern in PATTERNS}
    # Freeze historical detectors and message lengths before creating browser processes.
    (args.output / "fixed-rules.json").write_text(json.dumps(freeze_rules(), indent=2, sort_keys=True) + "\n")
    (args.output / "plan.json").write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n")
    with tempfile.TemporaryDirectory(prefix="easytier-dpi020-") as temporary:
        work = Path(temporary)
        cert, key = work / "leaf.pem", work / "leaf.key"
        subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", f"/CN={HOST}", "-addext", f"subjectAltName=DNS:{HOST}",
                        "-out", str(cert), "-keyout", str(key)], check=True, capture_output=True)
        public = subprocess.check_output(["openssl", "x509", "-in", str(cert), "-pubkey", "-noout"])
        spki = subprocess.check_output(["openssl", "pkey", "-pubin", "-outform", "DER"], input=public)
        pin = base64.b64encode(hashlib.sha256(spki).digest()).decode()
        shutil.copyfile(cert, args.output / "leaf.pem")
        manifest = {"schema": 1, "kind": "loopback-control-corpus", "hostname": HOST, "port": PORT,
                    "platform": platform.platform(), "python": platform.python_version(), "ssl": ssl.OPENSSL_VERSION,
                    "started_at": datetime.now(timezone.utc).isoformat(),
                    "sessions_per_cohort": args.sessions, "cohorts": len(plan), "session_tickets": 0,
                    "cert_sha256": sha(cert), "certificate_spki_pin": pin,
                    "runner_sha256": sha(Path(__file__)), "corpus_sha256": sha(HERE / "corpus.py"),
                    "edge009_sha256": sha(SPIKES / "009-browser-wss/edge.py"),
                    "tls_capture_sha256": sha(SPIKES / "002-wss-https-edge/tls_capture.py"),
                    "plan_sha256": sha(args.output / "plan.json"), "rules_sha256": sha(args.output / "fixed-rules.json")}
        (args.output / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        asyncio.run(measure(args, work, cert, key, pin, plan))
    print(f"Measured {len(plan) * args.sessions} browser WSS sessions at {args.output}")


if __name__ == "__main__":
    main()
