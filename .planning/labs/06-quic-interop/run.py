"""Rebuild and check direct QUICv2 and incompatible VN on UDP loopback."""

import argparse
import asyncio
import hashlib
import importlib.metadata
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import NamedTuple

from aioquic.buffer import Buffer
from aioquic.quic.packet import pull_quic_header

LAB = Path(__file__).resolve().parent
QUINN = LAB.parents[4] / ".worktrees" / "quinn-upstream-quic-v2"
VERSIONS = {1: 1, 2: 0x6B3343CF}
LATENCY = 0.005
PASS_LINE = b"PASS 65536 65536"
KEY_UPDATE_LINE = b"KEY_UPDATE received"
REQUIRED_AIOQUIC = "1.7.1"


class Case(NamedTuple):
    name: str
    client: str
    server: str
    client_versions: str
    server_versions: str
    client_initial: str
    initial: int
    final: int
    retry: bool = False
    vn: bool = False
    drop: bool = False
    key_update: bool = False


def command(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def build_peer(checkout, revision, scratch):
    source = scratch / "quinn"
    source.mkdir()
    with tempfile.TemporaryFile() as archive:
        command("git", "-C", checkout, "archive", revision, stdout=archive)
        archive.seek(0)
        command("tar", "-xf", "-", "-C", source, stdin=archive)
    shutil.copyfile(LAB / "quinn_peer.rs", source / "quinn/examples/phase06_peer.rs")
    target = scratch / "target"
    command(
        "cargo", "build", "--locked", "--offline", "--quiet",
        "-p", "quinn", "--example", "phase06_peer", "--target-dir", target,
        cwd=source,
    )
    return target / "debug/examples/phase06_peer"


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


def packets(data):
    buf = Buffer(data=data)
    while not buf.eof():
        offset = buf.tell()
        if data[offset] & 0x80 == 0:
            yield {"kind": "ONE_RTT"}
            break
        header = pull_quic_header(buf, host_cid_length=0)
        yield {
            "kind": header.packet_type.name,
            "version": int(header.version or 0),
            "dcid": header.destination_cid.hex(),
            "scid": header.source_cid.hex(),
            "token_bytes": len(header.token),
            "versions": list(header.supported_versions),
        }
        next_offset = offset + header.packet_length
        if not offset < next_offset <= len(data):
            raise ValueError(f"invalid coalesced packet boundary {next_offset}")
        buf.seek(next_offset)


class Relay(asyncio.DatagramProtocol):
    def __init__(self, server_port, drop_initial):
        self.server = ("127.0.0.1", server_port)
        self.client = None
        self.drop_initial = drop_initial
        self.traces = []
        self.failure = None

    def connection_made(self, transport):
        self.transport = transport
        self.port = transport.get_extra_info("sockname")[1]

    def error_received(self, error):
        self.failure = error

    def datagram_received(self, data, source):
        if source == self.server:
            direction, destination = "server", self.client
        else:
            if self.client is not None and source != self.client:
                self.failure = ValueError(f"unexpected sender {source}")
                return
            self.client = source
            direction, destination = "client", self.server
        if destination is None:
            self.failure = ValueError("server response before client Initial")
            return

        drop = self.drop_initial and not self.traces and direction == "client"
        self.traces.append((time.time_ns(), direction, source[1], data, drop))
        if not drop:
            asyncio.get_running_loop().call_later(
                LATENCY, self.transport.sendto, data, destination
            )


def write_pcap(path, relay):
    # Link type 101 (raw IP). Reconstruct each observed IPv4/UDP datagram
    # received by the relay. The original UDP payload and arrival time are exact.
    loopback = b"\x7f\x00\x00\x01"
    with path.open("wb") as file:
        file.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
        for timestamp, _, source, payload, _ in relay.traces:
            header = struct.pack(
                "!BBHHHBBH4s4s", 0x45, 0, 28 + len(payload), 0, 0, 64, 17, 0,
                loopback, loopback,
            )
            checksum = sum(struct.unpack("!10H", header))
            while checksum >> 16:
                checksum = (checksum & 0xFFFF) + (checksum >> 16)
            header = header[:10] + struct.pack("!H", checksum ^ 0xFFFF) + header[12:]
            udp = struct.pack("!4H", source, relay.port, 8 + len(payload), 0)
            packet = header + udp + payload
            seconds, nanoseconds = divmod(timestamp, 1_000_000_000)
            file.write(struct.pack("<4I", seconds, nanoseconds // 1000, len(packet), len(packet)))
            file.write(packet)


def require(condition, label):
    if not condition:
        raise ValueError(label)


def verify_trace(relay, initial, agreed, retry, renegotiate, drop_initial):
    first_time = relay.traces[0][0]
    trace = [
        {"datagram": index, "direction": direction, "ms": (timestamp - first_time) / 1e6,
         "dropped": dropped, **packet}
        for index, (timestamp, direction, _, data, dropped) in enumerate(relay.traces)
        for packet in packets(data)
    ]
    initials = [p for p in trace if p["kind"] == "INITIAL" and p["direction"] == "client"]
    require(initials and initials[0]["version"] == initial, "unexpected first Initial")
    require(initials[0]["token_bytes"] == 0, "unexpected first Initial token")
    negotiations = [p for p in trace if p["kind"] == "VERSION_NEGOTIATION"]
    retries = [p for p in trace if p["kind"] == "RETRY"]
    if renegotiate:
        require(len(negotiations) == 1, "expected exactly one Version Negotiation")
        vn = negotiations[0]
        require(vn["direction"] == "server", "unexpected VN source")
        first = initials[0]
        require(vn["dcid"] == first["scid"] and vn["scid"] == first["dcid"], "wrong VN CIDs")
        require(agreed in vn["versions"] and initial not in vn["versions"], "wrong VN list")
        new = [packet for packet in initials if packet["version"] == agreed]
        require(new and new[0]["datagram"] > vn["datagram"], "missing fresh Initial after VN")
        require(new[0]["scid"] != first["scid"] and new[0]["dcid"] != first["dcid"],
                "new Initial reused original CIDs")
        require(new[0]["token_bytes"] == 0, "new Initial reused a cached token")
        require(len({packet["scid"] for packet in new}) == 1, "more than one fresh attempt")
    else:
        require(not negotiations, "direct scenario emitted Version Negotiation")
        require(all(p["version"] == agreed for p in initials), "direct Initial changed version")
    require(len(retries) == int(retry), "unexpected Retry count")
    if retry:
        sent = retries[0]
        require(sent["version"] == agreed and sent["direction"] == "server", "wrong Retry version")
        require(any(
            packet["datagram"] > sent["datagram"] and packet["dcid"] == sent["scid"]
            and packet["version"] == agreed and packet["token_bytes"] > 0
            for packet in initials
        ), "missing Initial with the Retry destination CID and token")
    if drop_initial:
        require(initials[0]["dropped"] and any(
            packet["scid"] == initials[0]["scid"] and not packet["dropped"]
            for packet in initials[1:]
        ), "did not recover from the dropped first Initial")
    for direction in ("client", "server"):
        handshake = [p for p in trace if p["direction"] == direction and p["kind"] == "HANDSHAKE"]
        require(handshake and all(p["version"] == agreed for p in handshake),
                f"{direction} Handshake version")
        require(any(p["direction"] == direction and p["kind"] == "ONE_RTT" for p in trace),
                f"missing {direction} 1-RTT")
    return trace


async def run_case(case, peers, scratch, evidence):
    name = case.name
    processes = []
    transport = None
    key_update = "yes" if case.key_update else "no"

    async def start(peer, *args):
        process = await asyncio.create_subprocess_exec(
            *peers[peer], *args,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        processes.append(process)
        return process

    try:
        acceptor = await start(
            case.server, "server", case.server_versions, "default",
            "yes" if case.retry else "no", "0", str(scratch), key_update,
        )
        line = await asyncio.wait_for(acceptor.stdout.readline(), 10)
        if not line.startswith(b"READY "):
            _, stderr = await acceptor.communicate()
            raise ValueError(f"{name} server failed to start: {line!r} {stderr.decode()}")
        server_port = int(line.split()[1])
        transport, relay = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: Relay(server_port, case.drop), local_addr=("127.0.0.1", 0)
        )
        initiator = await start(
            case.client, "client", case.client_versions, case.client_initial,
            "no", str(relay.port), str(scratch), key_update,
        )
        exits = await asyncio.wait_for(
            asyncio.gather(initiator.communicate(), acceptor.communicate()), timeout=12
        )
        write_pcap(evidence / f"{name}.pcap", relay)
        if relay.failure is not None:
            raise relay.failure
        reports = list(zip(exits, (initiator, acceptor)))
        if any(process.returncode or PASS_LINE not in stdout.splitlines()
               for (stdout, _), process in reports):
            details = "\n".join(
                f"PID {process.pid} exit={process.returncode}: {stdout!r}\n{stderr.decode()}"
                for (stdout, stderr), process in reports
            )
            raise ValueError(f"{name} peer failure:\n{details}")
        if case.key_update:
            aioquic_stdout = exits[0 if case.client == "aioquic" else 1][0]
            require(KEY_UPDATE_LINE in aioquic_stdout.splitlines(), "missing key update receipt")
        trace = verify_trace(
            relay, VERSIONS[case.initial], VERSIONS[case.final], case.retry, case.vn, case.drop
        )
        print(
            f"PASS {name}: v{case.initial} to v{case.final}, {len(relay.traces)} UDP datagrams",
            flush=True,
        )
        return {
            "name": name, "client": case.client, "server": case.server,
            "client_pid": initiator.pid, "server_pid": acceptor.pid,
            "client_port": relay.client[1], "server_port": server_port, "relay_port": relay.port,
            "first_version": case.initial, "version": case.final,
            "retry": case.retry, "version_negotiation": case.vn,
            "key_update_verified": case.key_update,
            "full_stream_bytes_each_direction": 65536,
            "pcap": f"{name}.pcap",
            "pcap_sha256": hashlib.sha256((evidence / f"{name}.pcap").read_bytes()).hexdigest(),
            "packets": trace,
        }
    finally:
        if transport is not None:
            transport.close()
        for process in processes:
            if process.returncode is None:
                process.kill()
                await process.wait()


async def run_matrix(binary, scratch, evidence, selection):
    peers = {"quinn": [str(binary)], "aioquic": [sys.executable, "-B", str(LAB / "aioquic_peer.py")]}
    cases = [
        Case("v2_quinn_client", "quinn", "aioquic", "2", "2", "2", 2, 2),
        Case("v2_quinn_client_retry", "quinn", "aioquic", "2", "2", "2", 2, 2, retry=True),
        Case("v2_quinn_server", "aioquic", "quinn", "2", "2", "2", 2, 2),
        Case("v2_quinn_server_retry", "aioquic", "quinn", "2", "2", "2", 2, 2, retry=True),
        Case("v2_quinn_client_key_update", "quinn", "aioquic", "2", "2", "2", 2, 2, key_update=True),
        Case("v2_quinn_server_key_update", "aioquic", "quinn", "2", "2", "2", 2, 2, key_update=True),
        Case("v2_first_initial_lost", "quinn", "aioquic", "2", "2", "2", 2, 2, drop=True),
        Case("v1_default_with_v2_allowed", "quinn", "aioquic", "1,2", "1", "default", 1, 1),
        Case("vn_v1_to_v2", "quinn", "aioquic", "1,2", "2", "default", 1, 2, vn=True),
        Case("vn_v2_to_v1", "quinn", "aioquic", "1,2", "1", "2", 2, 1, vn=True),
    ]
    chosen = [case for case in cases if not selection or case.name in selection]
    require(len(chosen) == (len(selection) if selection else len(cases)), "unknown or repeated test name")
    return [await run_case(case, peers, scratch, evidence) for case in chosen]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", required=True)
    parser.add_argument("--checkout", type=Path, default=QUINN)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--quinn-bin", type=Path, help="Prebuilt development peer")
    parser.add_argument("--case", action="append", default=[])
    args = parser.parse_args()
    version = importlib.metadata.version("aioquic")
    require(version == REQUIRED_AIOQUIC, f"expected aioquic {REQUIRED_AIOQUIC}, got {version}")
    revision = subprocess.check_output(
        ["git", "-C", args.checkout, "rev-parse", "HEAD"], text=True
    ).strip()
    lock = subprocess.check_output(["git", "-C", args.checkout, "show", f"{revision}:Cargo.lock"])
    require(
        b'name = "rustls"\nversion = "0.23.46"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n'
        b'checksum = "48e13bd8c0e9365c43cfa5c9e8f9ad49d3c8444926c9aac819e0e4dc503c8fdf"' in lock,
        "checkout does not pin the expected official rustls crate",
    )
    with tempfile.TemporaryDirectory(prefix="quinn-phase06-") as tmp:
        scratch = Path(tmp)
        evidence = args.evidence or scratch
        evidence.mkdir(parents=True, exist_ok=True)
        binary = args.quinn_bin or build_peer(args.checkout, revision, scratch)
        create_certificate(scratch)
        cases = asyncio.run(run_matrix(binary.resolve(), scratch, evidence, args.case))
        result = {
            "quinn_commit": revision if not args.quinn_bin else None,
            "quinn_binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
            "aioquic": version, "rustls": "0.23.46",
            "relay_one_way_delay_ms": LATENCY * 1000, "cases": cases,
        }
        (evidence / "result.json").write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
