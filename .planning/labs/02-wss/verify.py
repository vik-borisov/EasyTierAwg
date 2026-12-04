#!/usr/bin/env python3
"""Verify recorded native WSS/TLS observations from the isolated phase 2 guest."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import tarfile
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
PHASE1 = HERE.parent / "01-dpi"
sys.path.insert(0, str(PHASE1))
sys.path.insert(0, str(HERE.parents[1] / "spikes/002-wss-https-edge"))
import check
import tls_capture as tls
import host

INNER, OUTER = "wss.dpi.test", "public.dpi.test"
ROLES = ("client", "server")
ACCEPT = re.compile(r"\bwss_ech=accepted role=(client|server) local_addr=([0-9.]+:\d+) "
                    r"peer_addr=([0-9.]+:\d+) inner_name=([a-z0-9.-]+)\b")
ERRORS = (OSError, ValueError, KeyError, TypeError, IndexError, struct.error, tarfile.TarError, EOFError)
require, read, sha = check.require, check.read, check.file_digest


def decode_client(body):
    fields = tls.TlsFields(body)
    fields.take(34)
    for width in (1, 2, 1):
        fields.vector(width)
    ext = tls.TlsFields(fields.vector(2))
    require(not fields, "trailing ClientHello bytes")
    values = {}
    while ext:
        kind = ext.number(2)
        require(kind not in values, "duplicate ClientHello extension")
        values[kind] = ext.vector(2)
    result = {"sni": tls.client_names(values.get(0)), "ech": 0xfe0d in values}
    if result["ech"]:
        # ECHClientHelloOuter, including the HPKE suite, encapsulated key and encrypted payload.
        config = tls.TlsFields(values[0xfe0d])
        require(config.number(1) == 0, "wire does not contain an outer ECH extension")
        config.take(4)
        result["config_id"] = config.number(1)
        config.vector(2)  # may be empty in a second ClientHello after retry
        require(len(config.vector(2)) > 0 and not config, "invalid ECH ciphertext vector")
    return result


def client_hellos(prefix):
    messages = bytearray()
    hellos = []
    offset = 0
    while offset + 5 <= len(prefix):
        kind, major, _, length = struct.unpack_from("!BBBH", prefix, offset)
        require(major == 3 and length <= 18432 and kind in (20, 21, 22, 23), "unexpected clear TCP payload")
        start = offset + 5
        offset = start + length
        if offset > len(prefix) or kind in (21, 23):
            break
        if kind != 22:
            continue
        messages.extend(prefix[start:offset])
        while len(messages) >= 4:
            end = 4 + int.from_bytes(messages[1:4], "big")
            if end > len(messages):
                break
            if messages[0] == 1:
                body = bytes(messages[4:end])
                hellos.append({**decode_client(body), "sha256": hashlib.sha256(body).hexdigest()})
            del messages[:end]
    return hellos


def captured(path, row, *, allow_partial=False):
    connections = {}
    server = row["server_ip"], row["server_port"]
    for frame in tls.pcap_packets(path):
        packet = tls.tcp_packet(frame)
        if not packet:
            continue
        sender, receiver, seq, flags, payload, length = packet
        if sender[0] != row["client_ip"] or receiver != server:
            continue
        syn = bool(flags & 0x02)
        stream = connections.setdefault(sender[1], tls.TcpStream())
        require(not syn or stream.syn_sequence in (None, seq), "client reused the same port for a second connection")
        stream.add(seq, syn, payload, length)
    results = {}
    for port, stream in connections.items():
        if stream.first_lengths:
            hellos = client_hellos(stream.contiguous_prefix())
            if hellos:
                results[port] = hellos
            else:
                require(allow_partial, f"{path.name}: incomplete ClientHello for port {port}")
    return results


def marker_ports(directory, row, role):
    ports = set()
    server = f"{row['server_ip']}:{row['server_port']}"
    for line in (directory / f"tls-{role}.log").read_text().splitlines():
        if "wss_ech=accepted" not in line:
            continue
        found = ACCEPT.findall(line)
        require(len(found) == 1, f"{role}: malformed TLS acceptance record")
        observed_role, local, peer, inner = found[0]
        client, service = (local, peer) if role == "client" else (peer, local)
        ip, port = client.rsplit(":", 1)
        require(observed_role == role and inner == INNER and service == server and ip == row["client_ip"]
                and 0 < int(port) < 65536, f"{role}: TLS event belongs to another role or endpoint")
        ports.add(int(port))
    return ports


def check_wire(ingress, egress, accepted, variant, active_port):
    require(ingress, "no complete client-side ClientHello")
    for port, hellos in ingress.items():
        for hello in hellos:
            candidate = variant == "candidate"
            require(hello["sni"] == [OUTER if candidate else INNER], f"unexpected wire SNI on port {port}")
            if candidate:
                require(hello["ech"], f"candidate omitted the ECH extension on port {port}")
    for port, hellos in egress.items():
        require(port in ingress and all(h in ingress[port] for h in hellos), "captures disagree on ClientHello")
    for role, ports in accepted.items():
        require(ports <= egress.keys(), f"{role}: accepted port lacks a forwarded ClientHello")
    if variant == "baseline":
        require(not any(accepted.values()), "baseline reported ECH acceptance")
    if active_port is not None:
        require(active_port in egress, "delivered socket lacks a forwarded ClientHello")
        if variant == "candidate":
            require(all(active_port in ports for ports in accepted.values()),
                    "native ECH acceptance on both ends is missing for the delivered socket")


def public_key(config_list):
    wrapper = tls.TlsFields(config_list)
    configs = tls.TlsFields(wrapper.vector(2))
    require(not wrapper and configs.number(2) == 0xfe0d, "invalid ECHConfigList")
    fields = tls.TlsFields(configs.vector(2))
    require(not configs and fields.number(1) == 7 and fields.number(2) == 0x20, "unexpected ECH config ID or KEM")
    public = bytes(fields.vector(2))
    require(len(public) == 32 and bytes(fields.vector(2)) == b"\x00\x01\x00\x01" and
            fields.number(1) == 64 and bytes(fields.vector(1)) == OUTER.encode() and
            len(fields.vector(2)) == 0 and not fields, "unexpected ECH config key, suite, name or extension")
    return public


def public_inputs(root, wrong_ca):
    public = root / "public"
    files = ["ca.pem", "leaf.pem", "ech-config.bin", "ech-config-list.bin", "stale-ech-config-list.bin"]
    if wrong_ca:
        files.append("wrong-ca.pem")
    hashes = {name: sha(public / name) for name in files}
    require(hashes["ca.pem"] != hashes.get("wrong-ca.pem"), "untrusted CA is identical to trusted CA")
    raw = (public / "ech-config.bin").read_bytes()
    actual = (public / "ech-config-list.bin").read_bytes()
    stale = (public / "stale-ech-config-list.bin").read_bytes()
    require(actual == len(raw).to_bytes(2, "big") + raw and raw.startswith(b"\xfe\x0d")
            and raw.endswith(bytes([len(OUTER)]) + OUTER.encode() + b"\0\0"), "invalid public ECH material")
    require(public_key(stale) != public_key(actual), "stale ECH control reuses active public key")
    return hashes


def process_proofs(directory, row, inputs, public):
    proof = read(directory / "native-wss.json")
    variant, negative = row["variant"], row.get("negative")
    require(proof["inner_name"] == INNER and proof["outer_name"] == (OUTER if variant == "candidate" else INNER) and
            proof["variant"] == variant and proof.get("negative") == negative, "native profile differs")
    peers = proof["processes"]
    require(set(peers) == set(ROLES), "missing native peer process")
    candidate = variant == "candidate"
    binary = "candidate-core" if candidate else "core"
    for role in ROLES:
        process = peers[role]
        require(process["samefile"] is True and process["binary"] == binary
                and process["sha256"] == inputs["staged_sha256"][binary]
                and type(process["pid"]) is int and process["pid"] > 0, f"{role}: wrong live core")
        config = None
        if candidate:
            config = "ech-config.bin" if role == "server" else (
                "stale-ech-config-list.bin" if negative == "stale" else "ech-config-list.bin")
        require(process["ech_config_sha256"] == (public[config] if config else None), f"{role}: wrong ECH input")
        flags = process["flags"]
        require(process["secure_mode"] is True and flags.get("enable_encryption") is True
                and flags.get("disable_p2p") is True and flags.get("no_tun") is False
                and flags.get("mtu") == 1280, f"{role}: changed secure mode, TUN or transport flags")
        expected_env = [] if not candidate else (
            ["EASYTIER_LAB_WSS_ECH_CONFIG"] if role == "client" else ["EASYTIER_WSS_ECH_SERVER_CONFIG", "EASYTIER_WSS_ECH_SERVER_KEY"])
        require(process["env_names"] == expected_env, f"{role}: wrong ECH opt-in")
        require(process["namespace_inode"] == process["netns_inode"] and process["namespace_inode"] > 0
                and Path(process["exe"]).name == binary and Path(process["argv0"]).name == binary,
                f"{role}: process did not execute the expected core in the assigned namespace")
        members = read(directory / f"namespace-{role}.json")
        require(any(m == {"pid": process["pid"], "exe": process["exe"], "netns_inode": process["netns_inode"]}
                    for m in members), f"{role}: missing process in independent netns inventory")
        listeners = (directory / f"listeners-{role}.txt").read_text().splitlines()
        for line in listeners:
            parts = line.split()
            require(len(parts) >= 6, f"{role}: invalid listener inventory")
            # The payload receiver may bind the overlay address. Underlay services must belong to this core.
            if parts[4].startswith(("127.", "10.203.42.", "[::1]:")):
                continue
            require(set(re.findall(r"\bpid=(\d+)", line)) == {str(process["pid"])}, f"{role}: extra external listener")
        if role == "server":
            bound = [s for s in listeners if s.split()[0] == "tcp" and
                     re.sub(r"%dpi-link(?=:\d+$)", "", s.split()[4]) in
                     (f"{row['server_ip']}:443", "0.0.0.0:443", "*:443", "[::]:443")]
            require(len(bound) == 1 and f"pid={process['pid']}," in bound[0], "native server does not own TCP 443")
    require(peers["client"]["ca_sha256"] == public["wrong-ca.pem" if negative == "wrong-ca" else "ca.pem"]
            and peers["server"]["leaf_sha256"] == public["leaf.pem"], "incorrect CA or leaf")
    for role in ROLES:
        require(re.fullmatch(r"[a-f0-9]{64}", peers[role]["pin_sha256"]), f"{role}: missing peer key hash")
    require((peers["client"]["pin_sha256"] == peers["server"]["pin_sha256"]) == (negative != "wrong-peer"),
            "wrong-peer control or normal key pin differs")
    require(peers["server"]["pin_sha256"] == row["profile"]["peer_pubkey_sha256"], "responder key differs from profile")
    require(peers["client"]["pid"] != peers["server"]["pid"] and
            peers["client"]["netns_inode"] != peers["server"]["netns_inode"], "peers are not distinct")
    require(peers["client"]["listeners"] == [] and peers["server"]["peers"] == [] and
            peers["client"]["peers"] == [f"wss://{INNER}:443/peer#easytier-tls=verify"] and
            peers["server"]["listeners"] == [f"wss://{row['server_ip']}:443/peer"] and
            peers["client"]["network_secret_sha256"] == peers["server"]["network_secret_sha256"] and
            re.fullmatch(r"[a-f0-9]{64}", peers["server"]["network_secret_sha256"]),
            "unexpected listener, peer URI or network identity")
    return peers


def native(directory, row, trial, inputs, public):
    variant, negative = row["variant"], row.get("negative")
    require(variant in ("baseline", "candidate"), "unknown native TLS variant")
    require(negative in (None, "stale", "wrong-ca", "wrong-peer"), "unexpected negative control")
    processes = process_proofs(directory, row, inputs, public)
    app = read(directory / "endpoint.json")
    ingress = captured(directory / "left.pcap", row)
    egress = captured(directory / "right.pcap", row, allow_partial=True)
    accepted = {role: marker_ports(directory, row, role) for role in ROLES}
    for role in ROLES:
        log = (directory / f"tls-{role}.log").read_text()
        observed = Counter(ACCEPT.findall(log))
        typed = Counter((e["role"], e["local_addr"], e["peer_addr"], e["inner_name"])
                        for e in processes[role]["events"] if e["kind"] == "accepted")
        require(typed == observed, f"{role}: endpoint event inventory and raw log differ")
    active_port = None
    if trial["delivered"]:
        active_port = urlsplit(app["tunnels"][0][0]["local_addr"]["url"]).port
    check_wire(ingress, egress, accepted, variant, active_port)
    if variant == "candidate":
        require(all(hello.get("config_id") == 7 for group in ingress.values() for hello in group),
                "wire ECH config ID differs from the native test configuration")
    shared = accepted["client"] & accepted["server"]
    receipts = [side for side in ROLES if (directory / f"rx-{side}.json").exists()]
    if negative:
        require(variant == "candidate" and row["arm"] == "off" and not trial["delivered"] and not receipts
                and app["tunnels"] == [[], []] and not trial["drop_proved"],
                f"{negative}: payload, admission, or IPS action contradicts the negative control")
        if negative == "wrong-peer":
            require(shared, "wrong peer: no confirmed TLS handshake on the same socket before overlay rejection")
        else:
            require(not accepted["client"], f"{negative}: the client accepted ECH")
        failures = {"wrong-peer": ("peer-pin", r"(pinned remote static pubkey mismatch|peer static pubkey mismatch)"),
                    "wrong-ca": ("tls-certificate", r"(UnknownIssuer|BadSignature|invalid peer certificate|certificate verify failed)"),
                    "stale": ("ech-rejected", r"(ServerRejectedEncryptedClientHello|server rejected encrypted client hello)")}
        kind, pattern = failures[negative]
        text = (directory / "tls-client.log").read_text()
        require(any(e.get("kind") == kind and re.search(pattern, e.get("text", ""), re.I) and e["text"] in text
                    for e in processes["client"]["events"]), f"{negative}: missing specific client failure")
    return {"accepted_client_ports": sorted(accepted["client"]), "accepted_server_ports": sorted(accepted["server"]),
            "delivered_port": active_port, "receivers": receipts, "stage": app["stage"],
            "wire_client_ports": sorted(ingress), "wire_server_ports": sorted(egress),
            "visible_sni": sorted({s for hellos in ingress.values() for h in hellos for s in h["sni"]}),
            "core_sha256": processes["client"]["sha256"]}


def build_inputs(raw, inputs):
    base = read(host.baseline.BUILD)
    candidate = inputs["candidate_build"]
    require(inputs["build"] == base and candidate["source"] == inputs["source"] == base["source"] and
            candidate["target"] == base["target"] and candidate["profile"] == base["profile"] and
            candidate["executables"]["easytier-cli"] == base["executables"]["easytier-cli"],
            "baseline or candidate provenance differs from the declared build")
    pinned = HERE / "build.json"
    require(pinned.is_file() and read(pinned) == candidate, "candidate differs from canonical build.json")
    require(candidate["patches_sha256"], "missing candidate source hashes")
    for name, wanted in candidate["patches_sha256"].items():
        path = (HERE / name).resolve()
        require(path.is_relative_to(HERE) and sha(path) == wanted, f"candidate source changed: {name}")
    staged = inputs["staged_sha256"]
    require(staged["candidate-core"] == candidate["executables"]["easytier-core"] != staged["core"],
            "candidate core equals baseline or differs from build")
    for directory in (PHASE1 / "guest", HERE / "guest"):
        for path in directory.glob("*.py"):
            require(staged[path.name] == sha(path), f"staged guest script changed: {path.name}")
    for name, path in (("dpi0_lab.py", host.baseline.BASELINE / "run_lab.py"),
                       ("dpi1_lab.py", host.baseline.SPIKES / "002-wss-https-edge/run_lab.py")):
        require(staged[name] == sha(path), f"underlying guest fixture changed: {name}")
    return {"core_sha256": staged["core"], "candidate_sha256": staged["candidate-core"],
            "cli_sha256": staged["cli"], "image_sha256": inputs["image_sha256"]}


def outcome(slot, directory, inputs, material):
    row = read(directory / "row.json")
    require(all(row.get(key) == value for key, value in slot.items()) and
            row.get("negative") == slot.get("negative"), "attempt differs from preregistered slot")
    trial = check.check_trial(directory, slot)
    out = {"delivered": trial["delivered"], "matched": trial["matched"], "drop_proved": trial["drop_proved"],
           "rule_id": trial["rule_id"], "classes": trial["classes"]}
    if slot["case"] == "overlay":
        profile = row["profile"]
        require(profile["strict_tls"] is True and profile["sni"] == INNER and profile["path"] == "/peer" and
                profile["ca_sha256"] == material["ca.pem"] and profile["leaf_sha256"] == material["leaf.pem"] and
                re.fullmatch(r"[a-f0-9]{64}", profile["peer_pubkey_sha256"]), "unexpected overlay profile")
        out["native"] = native(directory, row, trial, inputs, material)
    return out


def read_run(raw, mode, promotion=None):
    slots = host.schedule(mode)
    errors = []
    manifest = {}
    inputs = {}
    material = {}
    identities = {}
    try:
        host.registration()
        manifest = read(raw / "manifest.json")
        inputs = read(raw / "inputs.json")
        require(slots == read(raw / "schedule.json") == manifest["schedule"] and inputs == manifest["inputs"],
                "observed schedule or inputs differ from frozen registration/manifest")
        material = public_inputs(raw, any(s.get("negative") == "wrong-ca" for s in slots))
        require(manifest["engine"]["test_ca_sha256"] == material["ca.pem"] and
                manifest["engine"]["test_leaf_sha256"] == material["leaf.pem"], "engine recorded another leaf or CA")
        identities = build_inputs(raw, inputs)
        if promotion is not None:
            require(promotion["inputs"] == inputs, "candidate, image or staged guest differs from the accepted pilot")
            for key in ("version", "config_sha256", "stock_config_sha256", "binary_sha256"):
                require(manifest["engine"][key] == promotion["engine"][key], f"IPS {key} differs from accepted pilot")
    except ERRORS as error:
        errors.append(str(error))
    try:
        # Also checks inventory, every raw file digest, frozen rules, QEMU image,
        # engine executable and configuration, NFQ capability and baseline provenance.
        check.verify_run(raw)
    except ERRORS as error:
        errors.append(str(error))
    attempts = []
    for slot in slots:
        item = dict(slot)
        path = raw / "trials" / slot["id"]
        if not path.is_dir():
            item.update(status="unrun", reasons=["missing trial directory"])
        else:
            try:
                item.update(outcome(slot, path, inputs, material), status="valid")
            except ERRORS as error:
                item.update(status="invalid", reasons=[str(error)])
        attempts.append(item)
    if mode == "pilot":
        for item in attempts:
            if item["status"] != "valid" or item["case"] != "overlay" or item.get("negative"):
                continue
            # Pilot readiness includes native acceptance and active-policy controls.
            if item["variant"] == "baseline":
                expected_drop = item["arm"] == "on"
                if not item["matched"] or item["drop_proved"] != expected_drop or item["delivered"] == expected_drop:
                    errors.append("pilot baseline did not reproduce the registered OFF/ON response: " + item["id"])
            elif item["arm"] == "off" and not item["delivered"]:
                errors.append("pilot candidate failed its clean native ECH capability test: " + item["id"])
    totals = {}
    for a in attempts:
        group = (f"{a['variant']}/{a.get('negative') or a['arm']}" if a["case"] == "overlay" else "controls")
        counts = totals.setdefault(group, {k: 0 for k in ("registered", "valid", "invalid", "unrun", "delivered",
                                                           "drop_proved", "undelivered")})
        counts["registered"] += 1
        counts[a["status"]] += 1
        if a["status"] == "valid":
            counts["delivered" if a["delivered"] else "undelivered"] += 1
            counts["drop_proved"] += a["drop_proved"]
    pairs = Counter()
    if mode != "pilot":
        overlays = [a for a in attempts if a["case"] == "overlay"]
        for left, right in zip(overlays[::2], overlays[1::2]):
            if left["status"] != "valid" or right["status"] != "valid":
                pairs["incomplete"] += 1
                continue
            base, candidate = sorted((left, right), key=lambda a: a["variant"])
            key = {(True, True): "both", (False, False): "neither",
                   (True, False): "baseline_only", (False, True): "candidate_only"}[base["delivered"], candidate["delivered"]]
            pairs[key] += 1
    valid = not errors and all(a["status"] == "valid" for a in attempts)
    return {"mode": mode, "verified": valid, "scope": "isolated native WSS laboratory",
            "service_observations": "Both peer namespace inventories and listeners sampled at the end of each overlay trial. "
                                    "Traffic and TLS events are scoped to the registered service.",
            "errors": errors, "identities": identities, "counts": totals, "pairs": dict(pairs), "attempts": attempts}


def run_evidence(path, pilot, reference=None):
    promotion = None
    gate_error = None
    if reference:
        try:
            with check.evidence_directory(reference) as raw:
                result = read_run(raw, "pilot")
                require(result["verified"], "reference pilot did not pass independent verification")
                promotion = read(raw / "manifest.json")
        except ERRORS as error:
            gate_error = str(error)
    with check.evidence_directory(path) as raw:
        if pilot:
            mode = "pilot"
        else:
            registered = read(raw / "schedule.json") if (raw / "schedule.json").is_file() else []
            modes = [m for m in ("block-1", "block-2") if registered == host.schedule(m)]
            if not modes:
                # Preserve all preregistered slots for a damaged or incomplete run.
                for m in ("block-1", "block-2"):
                    if any(str(s.get("id", "")).startswith(m + "-") for s in registered) or path.name == m:
                        modes.append(m)
            require(len(modes) == 1, "cannot identify the preregistered block")
            mode = modes[0]
        result = read_run(raw, mode, promotion)
        if gate_error:
            result["errors"].append(gate_error)
            result["verified"] = False
        return result


def self_test():
    def vector(data, size):
        return len(data).to_bytes(size, "big") + data
    def hello(name, ech=True):
        sni = vector(b"\x00" + vector(name.encode(), 2), 2)
        extensions = b"\x00\x00" + vector(sni, 2)
        if ech:
            extensions += b"\xfe\x0d" + vector(b"\x00\x00\x01\x00\x01\x07" + vector(b"k", 2) + vector(b"tag", 2), 2)
        contents = b"\x03\x03" + bytes(32) + b"\x00\x00\x02\x13\x01\x01\x00" + vector(extensions, 2)
        handshake = b"\x01" + vector(contents, 3)
        return client_hellos(b"\x16\x03\x03" + vector(handshake[:13], 2) + b"\x16\x03\x03" + vector(handshake[13:], 2))
    require(len(host.schedule("pilot")) == 17 and all(len(host.schedule(m)) == 40 for m in ("block-1", "block-2")),
            "unexpected number of preregistered slots")
    host.registration()
    require(host.schedule("block-1") != host.schedule("block-2"), "repeated comparison schedule")
    port = 44000
    good = {port: hello(OUTER)}
    accepted = {role: {port} for role in ROLES}
    check_wire(good, good, accepted, "candidate", port)
    baseline = {port: hello(INNER, False)}
    check_wire(baseline, {}, {role: set() for role in ROLES}, "baseline", None)
    for ingress, egress, markers in (
            (baseline, baseline, accepted), ({port: hello(OUTER, False)}, {port: hello(OUTER, False)}, accepted),
            (good, {}, accepted), (good, good, {"client": {port}, "server": set()}),
            (good | {port + 1: baseline[port]}, good, accepted), (good, good, {"client": {port+1}, "server": {port}})):
        try:
            check_wire(ingress, egress, markers, "candidate", port)
        except ValueError:
            continue
        raise ValueError("invalid wire/endpoint control accepted")
    # Replay real baseline captures as an independent check of TCP reassembly on
    # a delivered WSS connection and a blocked multi-packet ClientHello.
    with check.evidence_directory(PHASE1 / "evidence/pilot") as raw:
        controls = [s for s in read(raw / "schedule.json") if s["protocol"] == "wss" and s["case"] == "overlay"]
        require({s["arm"] for s in controls} == {"off", "on"}, "missing phase 1 baseline controls")
        for slot in controls:
            directory = raw / "trials" / slot["id"]
            row = read(directory / "row.json")
            measured = check.check_trial(directory, slot)
            active = (urlsplit(row["application"]["tunnels"][0][0]["local_addr"]["url"]).port
                      if measured["delivered"] else None)
            check_wire(captured(directory / "left.pcap", row), captured(directory / "right.pcap", row, allow_partial=True),
                       {role: set() for role in ROLES}, "baseline", active)
    print(json.dumps({"verified": True, "checks": ["frozen schedules", "reassembled fragmented handshake",
          "real Phase 1 baseline OFF/ON pcaps", "plain fallback", "missing ECH extension", "wrong connection", "missing endpoint acceptance",
          "missing downstream ClientHello"]}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--self-test", action="store_true")
    mode.add_argument("--pilot", type=Path)
    mode.add_argument("--block", type=Path)
    parser.add_argument("--reference-pilot", type=Path, help="override the canonical accepted pilot for --block")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if args.pilot and args.reference_pilot:
        parser.error("--reference-pilot applies only to --block")
    reference = (args.reference_pilot or HERE / "evidence/pilot") if args.block else None
    result = run_evidence(args.pilot or args.block, args.pilot is not None, reference)
    print(json.dumps(result, sort_keys=True))
    return int(not result["verified"])


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ERRORS as error:
        print(json.dumps({"verified": False, "errors": [str(error)]}))
        sys.exit(1)
