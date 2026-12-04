#!/usr/bin/env python3
"""Read visible QUIC handshake versions on an independently verified overlay trial."""
import argparse
from collections import defaultdict
from dataclasses import dataclass
import hashlib
from pathlib import Path
import struct
import sys
import tempfile
from urllib.parse import urlsplit

# Reuse the version-aware v1/v2 parser and the classic Ethernet pcap reader.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "spikes/005-udp-http3-controls"))
from inspect_udp import ethernet_ip, pcap_packets, quic_headers, version_text


@dataclass(frozen=True)
class Header:
    port: int
    direction: str
    kind: str
    version: int
    dcid: bytes
    scid: bytes
    digest: str


def read_headers(path, row):
    records = {}
    for number, (frame, truncated) in enumerate(pcap_packets(path), 1):
        if truncated:
            raise ValueError(f"truncated packet in {path.name}")
        ip = ethernet_ip(frame)
        if ip is None or ip.fragment or ip.protocol != 17 or len(ip.body) < 8:
            continue
        sport, dport, size = struct.unpack_from("!HHH", ip.body)
        if size != len(ip.body) or size != ip.wire_body_size:
            raise ValueError(f"invalid UDP length in {path.name}")
        if (ip.source, ip.destination, dport) == (row["client_ip"], row["server_ip"], row["server_port"]):
            origin, port = "client", sport
        elif (ip.source, ip.destination, sport) == (row["server_ip"], row["client_ip"], row["server_port"]):
            origin, port = "server", dport
        else:
            continue
        payload = ip.body[8:]
        start = 0
        for header in quic_headers(payload, origin == "client"):
            if header.kind in ("initial", "handshake"):
                packet_hash = hashlib.sha256(payload[start:header.end]).hexdigest()
                key = Header(port, origin, header.kind, header.version, header.destination_cid,
                             header.source_cid, packet_hash)
                records.setdefault(key, (number, start))
            start = header.end
    return records


def cli_port(row):
    """Match both peer views to the pinned directed UDP tuple."""
    app = row["application"]
    if len(app.get("tunnels", [])) != 2 or any(len(side) != 1 for side in app["tunnels"]):
        return None
    left, right = (side[0] for side in app["tunnels"])
    if any(t.get("tunnel_type") != "quic" for t in (left, right)):
        return None

    def addr(peer, field):
        url = urlsplit(peer.get(field, {}).get("url", ""))
        return (url.hostname, url.port) if url.scheme == "quic" else (None, None)

    host, port = addr(left, "local_addr")
    server = row["server_ip"], row["server_port"]
    if (not port or host not in (row["client_ip"], "0.0.0.0") or
            addr(left, "resolved_remote_addr") != server or
            addr(right, "resolved_remote_addr") != (row["client_ip"], port) or
            addr(right, "local_addr") not in (server, ("0.0.0.0", row["server_port"]))):
        return None
    return port


def confirmed_chains(left, right, port):
    # The same protected long packets must cross both capture points. Match
    # CIDs as well as ports so a later connection on a reused socket is distinct.
    groups = defaultdict(list)
    for packet in left:
        if packet.port == port and packet in right:
            groups[packet.direction, packet.kind].append(packet)
    chains = {}
    for initial in groups["client", "initial"]:
        for reply in groups["server", "initial"]:
            if reply.dcid != initial.scid:
                continue
            if any(side[initial] >= side[reply] for side in (left, right)):
                continue
            for finished_server in groups["server", "handshake"]:
                if (finished_server.version, finished_server.scid, finished_server.dcid) != (reply.version, reply.scid, initial.scid):
                    continue
                for finished_client in groups["client", "handshake"]:
                    if (finished_client.version, finished_client.scid, finished_client.dcid) != (reply.version, initial.scid, reply.scid):
                        continue
                    if any(side[reply] >= side[finished_client] or side[reply] >= side[finished_server]
                           for side in (left, right)):
                        continue
                    key = (reply.version, initial.scid, reply.scid)
                    chains.setdefault(key, (initial, reply, finished_server, finished_client))
    return chains


def read_version(trial_dir, row, port=None):
    """Return client proposals, the proven negotiated version (or None), and evidence.

    The caller verifies the trial's application receipts independently before
    consuming the result. A supplied client UDP port narrows the search only.
    Record numbers are one-based; byte offsets count from the UDP payload.
    """
    if row["protocol"] != "quic" or row["l4"].upper() != "UDP" or row["case"] != "overlay":
        raise ValueError("expected an EasyTier QUIC overlay trial")
    evidence = {"client_port": port, "records": [], "reason": "incomplete capture"}
    result = {"proposed_versions": [], "negotiated_version": None, "evidence": evidence}
    folder = Path(trial_dir)
    try:
        left = read_headers(folder / "left.pcap", row)
        right = read_headers(folder / "right.pcap", row)
    except (OSError, ValueError) as error:
        evidence["reason"] = str(error)
        return result

    active = cli_port(row)
    if active is not None and port is not None and port != active:
        evidence["reason"] = "requested port disagrees with active peer"
        return result
    selected = active if active is not None else port
    evidence["client_port"] = selected
    proposals = [h for h in left if h.direction == "client" and h.kind == "initial"
                 and selected in (None, h.port)]
    result["proposed_versions"] = sorted({version_text(h.version) for h in proposals})
    evidence["proposal_records"] = [{"client_port": h.port, "left": list(left[h]), "version": version_text(h.version)}
                                    for h in proposals]
    if row["application"].get("delivered") is not True:
        evidence["reason"] = "no confirmed overlay delivery"
        return result
    if active is None:
        evidence["reason"] = "active QUIC peer tuple unavailable"
        return result
    chains = confirmed_chains(left, right, active)
    if len(chains) != 1:
        evidence["reason"] = "ambiguous handshakes" if chains else "incomplete reciprocal handshake"
        return result
    ((chosen, _, _), packets), = chains.items()
    result["negotiated_version"] = version_text(chosen)
    evidence["reason"] = "reciprocal handshake corroborated by delivered CLI-bound flow"
    evidence["records"] = [{
        "sender": h.direction, "kind": h.kind, "version": version_text(h.version),
        "scid": h.scid.hex(), "dcid": h.dcid.hex(), "packet_sha256": h.digest,
        "left": list(left[h]), "right": list(right[h]),
    } for h in packets]
    return result


def self_test():
    import json
    from socket import inet_aton
    from inspect_udp import QUIC_TYPES
    import tarfile

    def header(version, kind, dcid, scid, pad=False):
        first = 0xc0 | (QUIC_TYPES[version].index(kind) << 4)
        head = bytes([first]) + version.to_bytes(4, "big") + bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid
        if kind == "initial":
            head += b"\0"
        n = 1200 - len(head) - 2 if pad else 32
        return head + (0x4000 | n).to_bytes(2, "big") + bytes(n)

    client, server = "192.0.2.1", "198.51.100.2"
    sport = 43007
    def frame(from_client, data, port=sport):
        a, b = (client, server) if from_client else (server, client)
        p, q = (port, 443) if from_client else (443, port)
        udp = struct.pack("!HHHH", p, q, len(data) + 8, 0) + data
        ip = struct.pack("!BBHHHBBH", 0x45, 0, len(udp) + 20, 1, 0, 64, 17, 0)
        return bytes(12) + b"\x08\x00" + ip + inet_aton(a) + inet_aton(b) + udp

    def views(a, b):
        return {"tunnel_type": "quic", "local_addr": {"url":a}, "resolved_remote_addr": {"url":b}}
    ca, sa = f"quic://{client}:{sport}", f"quic://{server}:443"
    row = {"protocol":"quic", "case":"overlay", "l4":"UDP", "client_ip":client, "server_ip":server,
           "server_port":443, "application":{"delivered":True, "tunnels":[[views(ca, sa)], [views(sa, ca)]]}}

    def sequence(version, port=sport, other_client=b"client"):
        return [
            frame(True, header(version, "initial", b"original", b"client", True), port),
            frame(False, header(version, "initial", other_client, b"server") +
                  header(version, "handshake", other_client, b"server"), port),
            frame(True, header(version, "handshake", b"server", b"client"), port),
        ]

    with tempfile.TemporaryDirectory() as work:
        def run(a, b=None):
            for name, frames in (("left", a), ("right", a if b is None else b)):
                with (Path(work) / (name + ".pcap")).open("wb") as stream:
                    stream.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
                    for i, payload in enumerate(frames):
                        stream.write(struct.pack("<IIII", 1, i, len(payload), len(payload)) + payload)
            return read_version(work, row)
        for version in QUIC_TYPES:
            train = sequence(version)
            result = run(train)
            if result["negotiated_version"] != version_text(version) or len(result["evidence"]["records"]) != 4:
                raise AssertionError(result)
            for partial in (train[:1], train[:2], sequence(version, sport+1), sequence(version, other_client=b"wrong")):
                if run(partial)["negotiated_version"] is not None:
                    raise AssertionError("unbound handshake accepted")
            if run(train, train[:2])["negotiated_version"] is not None:
                raise AssertionError("missing far-side handshake accepted")
        train = sequence(1)
        if run(train + sequence(0x6b3343cf))["negotiated_version"] is not None:
            raise AssertionError("contradictory handshakes accepted")
        row["application"]["delivered"] = False
        result = run(train[:1], [])
        if result["proposed_versions"] != ["0x00000001"] or result["negotiated_version"] is not None:
            raise AssertionError(result)
        # Exercise the same parser with a real, previously validated EasyTier
        # connection and its two original endpoint observations from spike 005.
        archive = Path(__file__).resolve().parents[2] / "spikes/005-udp-http3-controls/evidence/full-capture.tar.gz"
        with tarfile.open(archive, "r:gz") as saved:
            for name, old in (("left", "a"), ("right", "b")):
                data = saved.extractfile(f"evidence/quic-open-{old}.pcap").read()
                (Path(work) / (name + ".pcap")).write_bytes(data)
            source = json.loads(saved.extractfile("evidence/quic-open.jsonl").readline())
        row.update(server_ip="192.0.2.2", server_port=31123)
        row["application"] = {"delivered": source["outcome"] == "delivered", "tunnels": source["tunnels"]}
        result = read_version(work, row)
        if result["negotiated_version"] != "0x00000001":
            raise AssertionError(result)
    print("QUIC version evidence self-test and archived EasyTier flow passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", required=True)
    parser.parse_args()
    self_test()
