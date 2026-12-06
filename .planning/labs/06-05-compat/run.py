"""Check compatible QUIC version negotiation against ngtcp2 on UDP loopback."""

import argparse
import asyncio
import copy
import hashlib
import importlib.metadata
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
import time
from dataclasses import dataclass, replace
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from decode import decode_trace

LAB = Path(__file__).resolve().parent
QUINN = LAB.parents[4] / ".worktrees" / "quinn-upstream-quic-v2-06-05"
BASE = "7dff5e3ac390a10d70ad11fdc32b99fa5edf0469"
NGTCP2 = "6a22a4d7a111f6b52391910e40ad3681a09cfb9c"
VERSIONS = {1: 1, 2: 0x6B3343CF}
LATENCY = 0.005
PASS = b"PASS 65536 65536"


@dataclass(frozen=True)
class Case:
    role: str
    start: int
    end: int
    mode: str = "plain"

    @property
    def name(self):
        return f"q-{self.role[0]}-{self.start}{self.end}-{self.mode}"

    @property
    def switched(self):
        return self.start != self.end and self.mode != "vn"

    def versions(self, role):
        if self.mode == "vn" and role == "server":
            return str(self.end)
        return f"{self.start},{3 - self.start}" if role == "client" else f"{self.end},{3 - self.end}"


def matrix():
    cases = []
    for role in ("client", "server"):
        for initial in (1, 2):
            for final in (initial, 3 - initial):
                cases += [Case(role, initial, final, mode) for mode in ("plain", "retry")]
            cases.append(Case(role, initial, 3 - initial, "early"))
        cases += [Case(role, 1, 2, "hrr"), Case(role, 2, 2, "hrr")]
    cases.append(Case("server", 1, 2, "vn"))
    return cases


def command(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pinned_rustls(lockfile):
    packages = re.split(r"(?m)^\[\[package\]\]$", lockfile.read_text(encoding="utf-8"))
    rustls = [package for package in packages[1:] if re.search(r'(?m)^name = "rustls"$', package)]
    require(len(rustls) == 1, "Cargo.lock must contain exactly one rustls package")
    match = re.search(r'(?m)^version = "([^"]+)"\nsource = "(git\+[^"]+)"$', rustls[0])
    require(match is not None, "Cargo.lock must resolve rustls from Git")
    version, source = match.groups()
    url = urlsplit(source[4:])
    require(
        re.fullmatch(r"[0-9a-f]{40}", url.fragment)
        and parse_qs(url.query).get("rev") == [url.fragment],
        "Cargo.lock must pin rustls to its full resolved Git commit",
    )
    return {"rustls": version, "rustls_source": source, "quinn_cargo_lock_sha256": digest(lockfile)}


def create_certificate(scratch):
    config = scratch / "openssl.cnf"
    config.write_text(
        "[req]\nprompt=no\ndistinguished_name=subject\nx509_extensions=ext\n"
        "[subject]\nCN=localhost\n"
        "[ext]\nsubjectAltName=DNS:localhost\nbasicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n"
    )
    command(
        "openssl", "req", "-new", "-x509", "-newkey", "ec",
        "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
        "-config", config, "-keyout", "key.pem", "-out", "cert.pem", cwd=scratch,
    )
    command("openssl", "x509", "-in", "cert.pem", "-outform", "DER", "-out", "cert.der", cwd=scratch)
    command("openssl", "pkcs8", "-topk8", "-nocrypt", "-in", "key.pem", "-outform", "DER",
            "-out", "key.der", cwd=scratch)


def build_quinn(checkout, patched, scratch, backend, source):
    if not source.exists():
        shutil.copytree(checkout, source, ignore=shutil.ignore_patterns(".git", "target"))
        shutil.copyfile(LAB / "quinn_peer.rs", source / "quinn/examples/quinn_0605_peer.rs")
    target = Path(os.environ.get("CARGO_TARGET_DIR", scratch / "target")).resolve()
    cargo = ["cargo", "build", "--locked"]
    if patched is not None:
        cargo += ["--offline", "--config", f"patch.crates-io.rustls.path={json.dumps(str(patched))}"]
    command(
        *cargo, "--quiet", "-p", "quinn", "--example", "quinn_0605_peer",
        "--no-default-features", "--features", f"runtime-tokio,{backend}", "--target-dir", target,
        cwd=source,
    )
    binary = scratch / f"quinn-{backend}"
    shutil.copy2(target / "debug/examples/quinn_0605_peer", binary)
    return binary


class Relay(asyncio.DatagramProtocol):
    def __init__(self, server_port, barrier):
        self.server = ("127.0.0.1", server_port)
        self.client = None
        self.barrier = barrier
        self.release_boundary = None
        self.held = []
        self.traces = []
        self.error = None
        self.release_handle = None

    def connection_made(self, transport):
        self.transport = transport
        self.port = transport.get_extra_info("sockname")[1]

    def error_received(self, error):
        self.error = error

    def forward(self, payload, destination):
        asyncio.get_running_loop().call_later(LATENCY, self.transport.sendto, payload, destination)

    def release(self):
        self.release_boundary = len(self.traces)
        for data in self.held:
            self.forward(data, self.server)
        self.held.clear()

    def complete_client_flight(self):
        decoded = decode_trace(
            [(direction, ns / 1e9, payload) for direction, ns, _, payload in self.traces], [],
        )
        last_index = len(self.traces) - 1
        if self.barrier == "retry":
            return any(p["type"] == "retry" for p in decoded["packets"]) and any(
                p["datagram_index"] == last_index and p["type"] == "initial"
                and p["token"] and p["crypto"] for p in decoded["packets"]
            )
        hellos = [message for message in decoded["tls"] if message["type"] == "client_hello"]
        return len(hellos) == (2 if self.barrier == "hrr" else 1) and hellos[-1][
            "datagram_index"
        ] == last_index

    def datagram_received(self, payload, source):
        now = time.time_ns()
        if source == self.server:
            direction, destination = "s2c", self.client
            if destination is None:
                self.error = ValueError("server response before client Initial")
                return
        else:
            if self.client is not None and source != self.client:
                self.error = ValueError(f"unexpected sender {source}")
                return
            self.client = source
            direction, destination = "c2s", self.server

        self.traces.append((direction, now, source[1], payload))
        if (self.barrier and direction == "c2s" and self.release_handle is None
                and self.complete_client_flight()):
            self.release_handle = asyncio.get_running_loop().call_later(0.100, self.release)
            held = False
        else:
            held = (direction == "c2s" and self.release_handle is not None
                    and self.release_boundary is None)
        if held:
            self.held.append(payload)
        else:
            self.forward(payload, destination)

    def write_pcap(self, path):
        # The relay records original UDP payloads. Wrap them in raw IPv4 with the observed ports.
        loopback = b"\x7f\x00\x00\x01"
        with path.open("wb") as file:
            file.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
            for _, timestamp, source, payload in self.traces:
                header = struct.pack(
                    "!BBHHHBBH4s4s", 0x45, 0, 28 + len(payload), 0, 0, 64, 17, 0,
                    loopback, loopback,
                )
                checksum = sum(struct.unpack("!10H", header))
                while checksum >> 16:
                    checksum = (checksum & 0xFFFF) + (checksum >> 16)
                header = header[:10] + struct.pack("!H", checksum ^ 0xFFFF) + header[12:]
                udp = struct.pack("!4H", source, self.port, 8 + len(payload), 0)
                packet = header + udp + payload
                seconds, nanoseconds = divmod(timestamp, 1_000_000_000)
                file.write(struct.pack("<4I", seconds, nanoseconds // 1000, len(packet), len(packet)))
                file.write(packet)


class Peer:
    def __init__(self, process, log, keylog):
        self.process = process
        self.log = log
        self.keylog = keylog

    async def until(self, condition):
        async def read():
            while line := await self.process.stdout.readline():
                self.log.write(line)
                self.log.flush()
                if condition(line.strip()):
                    return line.strip()
            raise ValueError(f"{self.log.name} closed before expected output")
        return await asyncio.wait_for(read(), 15)

    async def finish(self):
        async def drain():
            remaining = await self.process.stdout.read()
            self.log.write(remaining)
            self.log.flush()
            return await self.process.wait()
        code = await asyncio.wait_for(drain(), 8)
        require(code == 0, f"{self.log.name} exited {code}")

    async def stop(self):
        if self.process.returncode is None:
            self.process.kill()
            await self.process.wait()
        self.log.close()


async def start_peer(case, role, binaries, cert, evidence, keys, relay_port, seed_mode=None):
    quinn = role == case.role
    name = f"{role}-{'quinn' if quinn else 'ngtcp2'}"
    if seed_mode and not quinn:
        name += f"-{seed_mode}"
    binary = binaries["quinn" if quinn else "ngtcp2"]
    initial = "default" if quinn and role == "client" and case.start == 1 else str(case.start)
    supported = case.versions(role)
    if seed_mode == "seed" and role == "server" and not quinn:
        supported = f"{case.start},{3 - case.start}"
    key_update = case.mode == "plain" and case.switched
    log = (evidence / f"{name}.log").open("wb")
    keylog = keys / (name + ".keylog")
    env = os.environ.copy()
    env["SSLKEYLOGFILE"] = str(keylog)
    env["QLOGFILE"] = str(evidence / f"{name}.qlog")
    if case.mode == "hrr":
        env["QUINN_FORCE_HRR" if quinn else "NGTCP2_FORCE_HRR"] = "yes"
    if seed_mode:
        if quinn:
            env["QUINN_SEED_AND_RESUME"] = "yes"
        else:
            env["NGTCP2_SESSION_MODE"] = seed_mode
            env["NGTCP2_SESSION_DIR"] = str(keys)
    args = [
        binary, role, supported, initial, "yes" if case.mode == "retry" else "no",
        str(relay_port or 0), cert, "yes" if key_update else "no",
    ]
    try:
        process = await asyncio.create_subprocess_exec(
            *args, env=env, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=log,
        )
    except BaseException:
        log.close()
        raise
    return Peer(process, log, keylog)


async def server_relay(server, barrier):
    ready = await server.until(lambda line: line.startswith(b"READY "))
    port = int(ready.split()[1])
    return await asyncio.get_running_loop().create_datagram_endpoint(
        lambda: Relay(port, barrier), local_addr=("127.0.0.1", 0),
    )


async def complete_exchange(server, client):
    await asyncio.gather(server.until(lambda line: line == PASS), client.until(lambda line: line == PASS))


def verify(case, relay, keylogs, evidence):
    require(relay.error is None, f"UDP relay error: {relay.error}")
    relay.write_pcap(evidence / "trace.pcap")
    decoded = decode_trace(
        [(direction, ns / 1e9, payload) for direction, ns, _, payload in relay.traces], keylogs,
    )
    (evidence / "decoded.json").write_text(json.dumps(decoded, indent=2))
    require(not relay.barrier or relay.release_handle is not None, "client flight barrier did not arm")
    result = verify_trace(case, decoded, relay.release_boundary)
    if case == Case("client", 1, 2):
        verify_detector(case, decoded, relay.release_boundary)
        result["detector_negative_controls"] = ["missing_finished", "wrong_version", "extra_flight", "vn"]
    result.update(datagrams=len(relay.traces), pcap_sha256=digest(evidence / "trace.pcap"))
    return result


def verify_trace(case, decoded, release_boundary=None):
    packets, messages = decoded["packets"], decoded["tls"]
    initial, final = VERSIONS[case.start], VERSIONS[case.end]
    client_initials = [p for p in packets if p["type"] == "initial" and p["direction"] == "c2s"]
    require(client_initials and client_initials[0]["version"] == initial, "wrong first Initial version")
    vn = [p for p in packets if p["type"] == "vn"]
    retries = [p for p in packets if p["type"] == "retry"]
    if case.mode == "vn":
        require(len(vn) == 1, "VN detector control did not emit exactly one VN")
        second = next((p for p in client_initials if p["version"] == final), None)
        require(second and second["index"] > vn[0]["index"]
                and second["dcid"] != client_initials[0]["dcid"]
                and second["scid"] != client_initials[0]["scid"],
                "VN detector control did not create an independent Initial")
    else:
        require(not vn, "unexpected VN on a compatible connection")
        require(len({p["attempt"] for p in client_initials}) == 1
                and len({p["scid"] for p in client_initials}) == 1,
                "compatible negotiation started a second connection")
    if case.mode == "retry":
        require(len(retries) == 1 and retries[0]["version"] == initial
                and retries[0]["retry_integrity_valid"], "wrong Retry wire version or tag")
        subsequent = next((p for p in client_initials if p["index"] > retries[0]["index"]), None)
        require(subsequent and subsequent["version"] == initial
                and subsequent["scid"] == client_initials[0]["scid"]
                and subsequent["pn"] > client_initials[0]["pn"]
                and subsequent["dcid"] == retries[0]["scid"]
                and subsequent["token"] == retries[0]["retry_token"],
                "Retry did not preserve the first attempt")
    else:
        require(not retries, "unexpected Retry")

    client_hello = [m for m in messages if m["type"] == "client_hello"]
    hrr = [m for m in messages if m["type"] == "hello_retry_request"]
    server_hello = [m for m in messages if m["type"] == "server_hello"]
    extensions = [m for m in messages if m["type"] == "encrypted_extensions"]
    server_finished = [m for m in messages if m["type"] == "finished" and m["direction"] == "s2c"]
    client_finished = [m for m in messages if m["type"] == "finished" and m["direction"] == "c2s"]
    require(len(client_hello) == (2 if case.mode in ("hrr", "vn") else 1), "wrong ClientHello count")
    require(len(hrr) == (1 if case.mode == "hrr" else 0), "wrong HelloRetryRequest count")
    require(len(server_hello) == len(extensions) == len(server_finished) == len(client_finished) == 1,
            "incomplete TLS transcript")
    require(client_hello[0].get("chosen_version") == initial
            or case.mode == "vn" and client_hello[0].get("chosen_version") is None,
            "ClientHello Chosen Version does not match initial")
    require(extensions[0].get("chosen_version") == final, "EncryptedExtensions Chosen Version mismatch")
    if case.switched:
        require(final in client_hello[0].get("available_versions", ()),
                "client did not offer selected version")
    if hrr:
        require(client_hello[1]["client_random"] == client_hello[0]["client_random"]
                and client_hello[0]["packet_index"] < hrr[0]["packet_index"] < client_hello[1]["packet_index"],
                "HRR did not continue the original TLS transcript")
        require(client_hello[1].get("chosen_version") == initial,
                "HRR changed the client's Chosen Version")
    if vn:
        require(client_hello[1]["client_random"] != client_hello[0]["client_random"],
                "incompatible VN did not start new TLS transcript")

    require(client_hello[-1]["packet_index"] < server_hello[0]["packet_index"]
            < server_finished[0]["packet_index"] < client_finished[0]["packet_index"],
            "unexpected causal TLS flight sequence")
    if release_boundary is not None:
        require(server_finished[0]["datagram_index"] < release_boundary,
                "server Finished arrived after release of a possible additional client UDP flight")

    server_crypto = [p for p in packets if p["direction"] == "s2c"
                     and p["type"] in ("initial", "handshake") and p["crypto"]]
    require(server_crypto and all(p["version"] == final for p in server_crypto),
            "server sent CRYPTO in an unexpected version")
    handshake = [p for p in packets if p["type"] == "handshake"]
    require(handshake and all(p["version"] == final and not p.get("decryption_error") for p in handshake),
            "wrong Handshake packet protection")
    accepted = extensions[0].get("early_data", False)
    for direction in ("c2s", "s2c"):
        application = [p for p in packets if p["type"] == "1rtt" and p["direction"] == direction
                       and p["stream_bytes"]]
        minimum = 65504 if case.mode == "early" and direction == "c2s" and accepted else 65536
        require(sum(p["stream_bytes"] for p in application) >= minimum,
                f"incomplete decrypted 1-RTT stream in {direction}")
        require(all(p["version"] == final and p["wrong_version_rejected"] for p in application),
                f"1-RTT keys do not uniquely identify the selected version in {direction}")
        quinn_direction = "c2s" if case.role == "client" else "s2c"
        if case.switched and case.mode == "plain" and direction == quinn_direction:
            require(any(p["key_generation"] > 0 for p in application),
                    "no stream data after Quinn initiated its first key update")

    if case.mode == "early":
        early = [p for p in packets if p["type"] == "0rtt"]
        require(early and all(p["direction"] == "c2s" and p["version"] == initial for p in early),
                "no 0-RTT packets in the starting version")
        if accepted:
            require(sum(p["stream_bytes"] for p in early) >= 32,
                    "accepted 0-RTT payload could not be decoded")
    events = [(message["packet_index"], message["direction"]) for message in
              client_hello + hrr + server_hello + server_finished + client_finished]
    if retries:
        events += [(retries[0]["index"], "s2c"), (subsequent["index"], "c2s")]
    if vn:
        events.append((vn[0]["index"], "s2c"))
    flights = []
    for _, direction in sorted(events):
        if not flights or flights[-1] != direction:
            flights.append(direction)
    require(len(flights) == 3 + 2 * (bool(retries) + bool(vn) + bool(hrr)),
            "unexpected number of causal flights")
    return {
        "name": case.name,
        "quinn_role": case.role,
        "start": initial,
        "end": final,
        "mode": case.mode,
        "tls_client_hellos": len(client_hello),
        "retry_packets": len(retries),
        "vn_packets": len(vn),
        "role_flights": flights,
        "restrained_client_udp": case.mode in ("plain", "retry", "hrr"),
        "server_finished_datagram": server_finished[0]["datagram_index"],
        "client_release_datagram_boundary": release_boundary,
        "early_data_accepted": extensions[0].get("early_data"),
        "status": "PASS",
    }


def verify_detector(case, trace, release_boundary):
    def rejected(decoded, verdict, barrier=release_boundary):
        try:
            verify_trace(case, decoded, barrier)
        except ValueError as error:
            require(verdict in str(error), f"detector rejected wrong condition: {error}")
        else:
            raise ValueError(f"detector accepted trace with {verdict}")

    missing = copy.deepcopy(trace)
    missing["tls"].remove(next(message for message in missing["tls"] if message["type"] == "finished"))
    rejected(missing, "incomplete TLS transcript")

    wrong = copy.deepcopy(trace)
    next(packet for packet in wrong["packets"] if packet["type"] == "1rtt"
         and packet["stream_bytes"])["version"] = VERSIONS[case.start]
    rejected(wrong, "1-RTT keys do not uniquely identify")

    finished = next(message for message in trace["tls"]
                    if message["type"] == "finished" and message["direction"] == "s2c")
    rejected(trace, "possible additional client UDP flight", finished["datagram_index"])
    vn = copy.deepcopy(trace)
    vn["packets"].append({"type": "vn"})
    rejected(vn, "unexpected VN")


async def run_case(case, binaries, cert, evidence, key_workspace):
    evidence.mkdir()
    keys = key_workspace / case.name
    keys.mkdir()
    peers = []
    transports = []
    relay = None

    async def peer(role, port=None, seed_mode=None):
        value = await start_peer(case, role, binaries, cert, evidence, keys, port, seed_mode)
        peers.append(value)
        return value

    async def relay_to(server, barrier=False):
        transport, capture = await server_relay(server, barrier)
        transports.append(transport)
        return capture

    try:
        if case.mode == "early":
            server = await peer("server", seed_mode="seed")
            relay = await relay_to(server)
            client = await peer("client", relay.port, "seed")
            await complete_exchange(server, client)
            if case.role == "server":
                await client.finish()
                relay = await relay_to(server)
                client = await peer("client", relay.port, "resume")
            else:
                await server.finish()
                server = await peer("server", seed_mode="resume")
                relay = await relay_to(server)
                client.process.stdin.write(f"{relay.port}\n".encode())
                await client.process.stdin.drain()
        else:
            server = await peer("server")
            relay = await relay_to(server, case.mode if case.mode != "vn" else None)
            client = await peer("client", relay.port)
        await complete_exchange(server, client)
        await asyncio.gather(server.finish(), client.finish())
        (evidence / "processes.json").write_text(json.dumps(
            {Path(p.log.name).stem: p.process.pid for p in peers}, indent=2,
        ))
        return verify(case, relay, [client.keylog, server.keylog], evidence)
    except BaseException:
        if relay is not None and relay.traces:
            relay.write_pcap(evidence / "trace.pcap")
        raise
    finally:
        for transport in transports:
            transport.close()
        await asyncio.gather(*(p.stop() for p in peers))


async def run_matrix(cases, quinn, ngtcp2, cert, evidence, secret_dir):
    records = []
    for case in cases:
        print(f"Running {case.name}", flush=True)
        try:
            records.append(await run_case(
                case, {"quinn": quinn, "ngtcp2": ngtcp2}, cert, evidence / case.name, secret_dir,
            ))
        except (ValueError, asyncio.TimeoutError) as error:
            records.append({"name": case.name, "status": "FAIL", "reason": str(error)})
            print(f"{case.name}: FAIL {error}", flush=True)
    by_name = {record["name"]: record for record in records}
    for case in cases:
        if not case.switched or case.mode == "early":
            continue
        direct = replace(case, start=case.end)
        record, baseline = by_name[case.name], by_name.get(direct.name)
        if record["status"] == "PASS":
            if baseline and baseline["status"] == "PASS":
                if record["role_flights"] != baseline["role_flights"]:
                    record.update(status="FAIL", reason="extra flight compared to direct control")
            else:
                record.update(status="BLOCKED", reason=f"missing passing direct control {direct.name}")
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--checkout", type=Path, default=QUINN)
    rustls = parser.add_mutually_exclusive_group()
    rustls.add_argument("--rustls-source", type=Path)
    rustls.add_argument(
        "--pinned-rustls", action="store_true",
        help="use the Git-pinned rustls in the Quinn checkout's Cargo.lock",
    )
    parser.add_argument("--ngtcp2-peer", type=Path)
    parser.add_argument("--backend", choices=("rustls-ring", "rustls-aws-lc-rs"), action="append")
    parser.add_argument("--case", action="append", help="run named cases plus their direct controls")
    args = parser.parse_args()
    evidence = args.evidence.resolve()
    evidence.mkdir(parents=True, exist_ok=True)
    require(not any(evidence.iterdir()), "evidence directory must be empty")
    checkout = args.checkout.resolve()
    require(command("git", "-C", checkout, "merge-base", "--is-ancestor", BASE, "HEAD").returncode == 0,
            "Quinn checkout is not based on the pinned revision")
    head = command("git", "-C", checkout, "rev-parse", "HEAD", capture_output=True, text=True).stdout.strip()
    uncommitted = command("git", "-C", checkout, "diff", "--binary", "HEAD", capture_output=True).stdout
    (evidence / "quinn.diff").write_bytes(uncommitted)
    cases = matrix()
    if args.case:
        selected = set(args.case)
        require(selected <= {case.name for case in cases}, "unrecognized case")
        for case in cases:
            if case.name in selected and case.switched and case.mode != "early":
                selected.add(replace(case, start=case.end).name)
        cases = [case for case in cases if case.name in selected]
    metadata = {
        "quinn_base": BASE, "quinn_head": head, "quinn_diff_sha256": digest(evidence / "quinn.diff"),
        "ngtcp2": NGTCP2, "relay_delay_ms": LATENCY * 1000, "backends": {},
        "cryptography": importlib.metadata.version("cryptography"),
    }
    if args.pinned_rustls:
        metadata.update(pinned_rustls(checkout / "Cargo.lock"))
    else:
        metadata.update(rustls="0.23.48", rustls_patch_sha256=digest(LAB / "rustls-quic-version.patch"))
    with tempfile.TemporaryDirectory(prefix="quinn-0605-udp-") as directory:
        scratch = Path(directory)
        create_certificate(scratch)
        patched = None
        if not args.pinned_rustls:
            patched = args.rustls_source.resolve() if args.rustls_source else scratch / "rustls"
            if not args.rustls_source:
                command("bash", LAB / "check-provider.sh", "--materialize", patched)
        ngtcp2 = args.ngtcp2_peer.resolve() if args.ngtcp2_peer else scratch / "ngtcp2-peer"
        if not args.ngtcp2_peer:
            command("bash", LAB / "build-ngtcp2-peer.sh", scratch, ngtcp2)
        metadata["ngtcp2_binary_sha256"] = digest(ngtcp2)
        version = command(ngtcp2, "--version", capture_output=True, text=True).stdout.strip()
        require(version.startswith("1.26.0 GnuTLS "), f"unexpected ngtcp2 build {version}")
        metadata["ngtcp2_build"] = version
        for backend in args.backend or ("rustls-ring", "rustls-aws-lc-rs"):
            destination = evidence / backend
            destination.mkdir()
            secrets = scratch / backend
            secrets.mkdir()
            binary = build_quinn(checkout, patched, scratch, backend, scratch / "quinn")
            records = asyncio.run(run_matrix(cases, binary, ngtcp2, scratch, destination, secrets))
            metadata["backends"][backend] = {"binary_sha256": digest(binary), "cases": records}
            has_failure = any(case["status"] != "PASS" for data in metadata["backends"].values()
                              for case in data["cases"])
            full = not args.case and len(metadata["backends"]) == 2
            metadata["AC-07"] = "FAIL" if has_failure else ("PASS" if full else "INCOMPLETE")
            (evidence / "summary.json").write_text(json.dumps(metadata, indent=2) + "\n")

    require(all(record["status"] == "PASS" for data in metadata["backends"].values()
                for record in data["cases"]), "some UDP scenarios did not pass")


if __name__ == "__main__":
    main()
