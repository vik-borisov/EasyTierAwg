#!/usr/bin/env python3
"""Verify passive ClientHello observations against accepted native WSS connections."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
WSS = HERE.parents[1]
PHASE1 = WSS.parent / "01-dpi"
sys.path.insert(0, str(PHASE1))
sys.path.insert(0, str(WSS.parents[1] / "spikes/002-wss-https-edge"))
import tls_capture as tls
from check import evidence_directory, file_digest, read, require, verify_files

spec = importlib.util.spec_from_file_location("open_link_interop", HERE.parent / "verify.py")
interop = importlib.util.module_from_spec(spec)
spec.loader.exec_module(interop)
INNER, OUTER = "wss.dpi.test", "public.dpi.test"


def first_hello(data):
    offset = 0
    clear = bytearray()
    while offset + 5 <= len(data):
        size = int.from_bytes(data[offset + 3:offset + 5], "big")
        require(data[offset:offset + 2] == b"\x16\x03" and 0 < size <= 18432 and offset + 5 + size <= len(data),
                "incomplete initial TLS handshake record")
        clear.extend(data[offset + 5:offset + 5 + size])
        offset += 5 + size
        if len(clear) >= 4:
            require(clear[0] == 1, "initial TLS handshake is not a ClientHello")
            end = 4 + int.from_bytes(clear[1:4], "big")
            if end <= len(clear):
                return bytes(clear[4:end])
    raise ValueError("ClientHello incomplete")


def observe(path, client, server):
    streams = (tls.TcpStream(), tls.TcpStream())
    for frame in tls.pcap_packets(path):
        tcp = tls.tcp_packet(frame)
        if tcp is None:
            continue
        sender, target, seq, flags, payload, length = tcp
        if (sender, target) == (client, server):
            stream = streams[0]
        elif (sender, target) == (server, client):
            stream = streams[1]
        else:
            continue
        syn = bool(flags & 2)
        require(not syn or stream.syn_sequence in (None, seq), "ambiguous TCP tuple reuse")
        stream.add(seq, syn, payload, length)
    require(all(s.syn_sequence is not None for s in streams), "capture did not include both TCP handshakes")
    body = first_hello(streams[0].contiguous_prefix())
    server_hello = tls.find_hello(streams[1].contiguous_prefix(), 2)
    require(server_hello and not server_hello["hello_retry_request"], "missing selected ServerHello")
    fields = tls.TlsFields(body)
    fields.take(34)
    for width in (1, 2, 1):
        fields.vector(width)
    extensions = tls.TlsFields(fields.vector(2))
    require(not fields, "trailing ClientHello bytes")
    values = {}
    while extensions:
        kind = extensions.number(2)
        require(kind not in values, "duplicate TLS extension")
        values[kind] = extensions.vector(2)
    ech = None
    if 0xfe0d in values:
        ext = tls.TlsFields(values[0xfe0d])
        ech = {"codepoint": "0xfe0d", "type": ext.number(1), "kdf": ext.number(2), "aead": ext.number(2),
               "config_id": ext.number(1), "encapsulated_key_bytes": len(ext.vector(2)),
               "ciphertext_bytes": len(ext.vector(2))}
        require(not ext, "trailing ECH extension bytes")
    return {"visible_sni": tls.client_names(values.get(0)), "inner_name_in_clear_hello": INNER.encode() in body,
            "tls_version": server_hello["negotiated_version"], "ech": ech,
            "client_hello_sha256": hashlib.sha256(body).hexdigest()}


def endpoint(tunnel, name):
    addr = urlsplit(tunnel[name]["url"])
    require(addr.scheme == "wss", "wrong connected transport")
    return (addr.hostname, addr.port or 443)


def trial(raw, variant, inputs, pin):
    name = f"interop-{variant}-valid"
    folder = raw / name
    app = read(folder / "delivery.json")
    require(app["delivered"] and len(app["routes"]) == 2 and all("dev dpitun" in route for route in app["routes"]),
            "no bidirectional admitted route")
    require(len(app["tunnels"]) == 2 and all(len(ts) == 1 and ts[0]["tunnel_type"] == "wss" for ts in app["tunnels"]),
            "expected one WSS tunnel per peer")
    left, right = (role[0] for role in app["tunnels"])
    client, server = endpoint(right, "resolved_remote_addr"), endpoint(left, "resolved_remote_addr")
    require(client == endpoint(left, "local_addr") and server == endpoint(right, "local_addr") == ("198.51.100.2",443)
            and client[0] == "198.51.100.1" and urlsplit(left["remote_addr"]["url"]).fragment == "easytier-tls=verify",
            "CLI endpoints differ")
    peers = read(folder / "native-wss.json")["processes"]
    require(peers["client"]["netns_inode"] != peers["server"]["netns_inode"] and
            peers["client"]["ca_sha256"] == file_digest(raw / "public/ca.pem") and
            peers["server"]["leaf_sha256"] == file_digest(raw / "public/leaf.pem") and
            peers["client"]["network_secret_sha256"] == peers["server"]["network_secret_sha256"], "peer trust mismatch")
    for role, local, remote in (("client",client,server), ("server",server,client)):
        live = peers[role]
        binary = "candidate-core" if variant == "candidate" else "core"
        require(live["samefile"] and live["pin_sha256"] == pin and live["secure_mode"] and live["binary"] == binary
                and live["sha256"] == inputs["staged_sha256"][binary] and live["namespace_inode"] == live["netns_inode"],
                f"incorrect {role} process or Noise key")
        expected_config = ("ech-config-list.bin" if role == "client" else "ech-config.bin") if variant == "candidate" else None
        expected_hash = file_digest(raw / "public" / expected_config) if expected_config else None
        require(live["ech_config_sha256"] == expected_hash, f"{role} used a different ECH configuration")
        marker = f"wss_ech=accepted role={role} local_addr={tls.endpoint_text(local)} peer_addr={tls.endpoint_text(remote)} inner_name={INNER}"
        lines = (folder / f"tls-{role}.log").read_text().splitlines()
        require(any(line.endswith(marker) for line in lines) == (variant == "candidate"), f"{role} ECH confirmation")
        interop.receipt(folder, role, name)
    sides = {}
    counts = {}
    for side in ("a", "b"):
        capture = folder / f"underlay-{side}.pcap"
        counters = capture.with_suffix(".tcpdump.log").read_text()
        captured = re.search(r"(?m)^(\d+) packets captured$", counters)
        require(captured and int(captured[1]) > 0 and "0 packets dropped by kernel" in counters.splitlines(), "incomplete capture")
        counts["client" if side == "a" else "server"] = int(captured[1])
        sides[side] = observe(capture, client, server)
    require(sides["a"] == sides["b"], "two endpoints captured different ClientHello or negotiated TLS versions")
    observed = sides["a"]
    require(observed["tls_version"] == "TLS1.3", "unexpected negotiated TLS version")
    if variant == "candidate":
        ext = observed["ech"]
        advertised = (raw / "public/ech-config.bin").read_bytes()
        config_list = (raw / "public/ech-config-list.bin").read_bytes()
        require(config_list == len(advertised).to_bytes(2, "big") + advertised
                and len(advertised) >= 5 and advertised[:2] == b"\xfe\x0d", "invalid advertised ECHConfigList")
        require(observed["visible_sni"] == [OUTER] and not observed["inner_name_in_clear_hello"] and ext
                and ext["type"] == 0 and ext["kdf"] == ext["aead"] == 1 and ext["config_id"] == advertised[4]
                and ext["encapsulated_key_bytes"] == 32 and ext["ciphertext_bytes"] > 0,
                "invalid ECHClientHelloOuter, advertised name, suite or key ID")
    else:
        require(observed["visible_sni"] == [INNER] and observed["inner_name_in_clear_hello"] and observed["ech"] is None,
                "unexpected baseline ClientHello")
    return {"variant": variant, "client": tls.endpoint_text(client), "server": tls.endpoint_text(server),
            "captured_packets": counts, "ech_accepted_both": variant == "candidate",
            "bytes_per_direction": interop.SIZE, **observed}


def verify(root):
    with evidence_directory(root) as raw:
        verify_files(raw, read(raw / "manifest.json")["sha256"])
        inputs = read(raw / "inputs.json")
        base = WSS.parents[1] / "spikes/014-merged-wss/evidence/merged-build.json"
        candidate = WSS / "build.json"
        staged = inputs["staged_sha256"]
        require(inputs["candidate_build_sha256"] == file_digest(candidate) and inputs["baseline_build_sha256"] == file_digest(base)
                and inputs["image_sha256"] == read(PHASE1 / "provision/provision.json")["image_sha256"]
                and staged["interop_guest.py"] == file_digest(HERE / "guest.py")
                and staged["core"] == read(base)["executables"]["easytier-core"]
                and staged["candidate-core"] == read(candidate)["executables"]["easytier-core"] and
                staged["cli"] == read(base)["executables"]["easytier-cli"], "unregistered build, image or guest")
        pin = read(raw / "interop-baseline-valid/native-wss.json")["processes"]["server"]["pin_sha256"]
        return {"verified": True, "path": "open-veth", "trials": [trial(raw, v, inputs, pin) for v in ("baseline","candidate")]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    print(json.dumps(verify(parser.parse_args().evidence), indent=2))
