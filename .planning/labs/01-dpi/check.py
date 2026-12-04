#!/usr/bin/env python3
"""Verify lab evidence independently of the guest's verdicts and JSONL totals."""

import argparse
from collections import Counter
from contextlib import contextmanager
import copy
import hashlib
import json
from pathlib import Path
import re
import shutil
import tarfile
import tempfile
from urllib.parse import urlsplit

from policy.render import canonical, check_policy

HERE = Path(__file__).resolve().parent
REVISION = "f3aae41ab55964847e90047597aa58452755aed6"
SID = {"wss": 9901002, "quic": 9901003, "awg": 9901004}
CASES = {"wss": ("tls-match", "tls-pass", "tls-near"),
         "quic": ("quic-match", "udp-pass"), "awg": ("wg-match", "udp-pass")}
SIZE = 262144
DEADLINE = 4_000_000_000


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read(path):
    def unique(pairs):
        fields = {}
        for key, value in pairs:
            require(key not in fields, f"{path}: duplicate key {key}")
            fields[key] = value
        return fields
    return json.loads(path.read_text(), object_pairs_hook=unique)


def file_digest(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_files(root, index):
    require(isinstance(index, dict) and index, "missing file checksums")
    for name, digest in index.items():
        path = root / name
        require(Path(name).as_posix() == name and not Path(name).is_absolute() and
                ".." not in Path(name).parts and path.resolve().is_relative_to(root.resolve()) and
                not path.is_symlink() and path.is_file(), f"invalid evidence path {name}")
        require(file_digest(path) == digest, f"wrong SHA-256 for {name}")
    actual = {p.relative_to(root).as_posix() for p in root.rglob("*")
              if p.is_file() and p not in (root / "manifest.json", root / "serial.log")}
    require(set(index) == actual, "evidence file inventory is incomplete")


@contextmanager
def evidence_directory(root):
    root = Path(root)
    if not (root / "raw.tar.gz").exists():
        yield root
        return
    require(not (root / "manifest.json").exists(), "mixed packed and unpacked evidence")
    archive = root / "raw.tar.gz"
    require((root / "SHA256SUMS").read_text().split() == [file_digest(archive), archive.name],
            "packed evidence checksum differs")
    with tempfile.TemporaryDirectory(prefix="dpi-evidence-") as work:
        raw = Path(work)
        with tarfile.open(archive, "r:gz") as source:
            for entry in source:
                relative = Path(entry.name)
                require(entry.isfile() and relative.parts and not relative.is_absolute() and
                        ".." not in relative.parts and relative.as_posix() == entry.name,
                        "unexpected evidence archive member")
                path = raw / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                with source.extractfile(entry) as incoming, path.open("xb") as dest:
                    shutil.copyfileobj(incoming, dest)
        yield raw


def pack(root, output):
    root, output = root.resolve(), output.resolve()
    require(not output.exists() and not output.is_relative_to(root), "need a fresh external output directory")
    index = read(root / "manifest.json")["sha256"]
    verify_files(root, index)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as work:
        packed = Path(work) / "packed"
        packed.mkdir()
        archive = packed / "raw.tar.gz"
        with tarfile.open(archive, "w:gz", compresslevel=4) as sink:
            for name in sorted([*index, "manifest.json"]):
                sink.add(root / name, arcname=name, recursive=False)
        digest = file_digest(archive)
        (packed / "SHA256SUMS").write_text(f"{digest}  {archive.name}\n")
        with evidence_directory(packed) as extracted:
            require(read(extracted / "manifest.json") == read(root / "manifest.json"), "manifest differs")
            verify_files(extracted, index)
        packed.rename(output)
    return {"files": len(index) + 1, "archive_sha256": digest}


def expected_hash(side, nonce):
    payload = hashlib.shake_256(f"dpi-baseline/{nonce}/{side}".encode()).digest(SIZE)
    return hashlib.sha256(payload).hexdigest()


def verify_overlay(directory, row, endpoint):
    t0 = row["t0_ns"]
    nonce = endpoint["nonce"]
    finished = []
    for field, role, raw in (("a_to_b", "client", "rx-server.json"),
                             ("b_to_a", "server", "rx-client.json")):
        observation = endpoint.get(field)
        raw_path = directory / raw
        if not observation:
            require(not raw_path.exists(), f"{raw}: unreported receiver")
            continue
        require(read(raw_path) == observation, f"{raw}: receiver and trial disagree")
        require(observation["bytes"] == SIZE and observation["sha256"] == expected_hash(role, nonce),
                f"{raw}: wrong byte count or payload SHA")
        first = observation["first_byte_monotonic_ns"]
        last = observation["last_byte_monotonic_ns"]
        require(t0 <= first <= last <= row["end"]["mono_ns"] + row["end"]["error_ns"],
                f"{raw}: receiver time is outside recorded application window")
        finished.append((first, last))
    if len(finished) != 2:
        require(not endpoint["delivered"], "delivery claimed without both receivers")
        return False
    require(finished[0][1] <= finished[1][0], "reply arrived before request completed")
    tunnels = [[peer["tunnel_type"] for peer in node] for node in endpoint["tunnels"]]
    require(tunnels == [[row["protocol"]], [row["protocol"]]], "wrong observed peer transports")
    routes = endpoint["routes"]
    require(len(routes) == 2, "missing TUN routes")
    inner = ("10.203.42.1", "10.203.42.2")
    for route, src, dst in zip(routes, inner, reversed(inner)):
        require(route.split()[0] == dst and re.search(r"\bdev dpitun\b", route) and
                re.search(rf"\bsrc {re.escape(src)}\b", route), "wrong TUN route")
    return finished[-1][1] <= t0 + DEADLINE


def check_queue(directory, name="queue"):
    before = read(directory / f"{name}-before.json")
    after = read(directory / f"{name}-after.json")
    require(after["forward_packets"] > before["forward_packets"], "no traffic through inline queue")
    for key in ("queue_dropped", "user_dropped"):
        require(after[key] == before[key] and before[key] >= 0, f"NFQUEUE lost packets: {key}")


def check_control_delivery(case, app, protocol):
    if case == "wg-match":
        handshakes = app["handshakes"]
        require(len(handshakes) == 2 and all(
            len(lines.split()) == 2 and int(lines.split()[1]) > 0 for lines in handshakes
        ), "stock WireGuard failed to complete both handshakes")
        require(re.search(r"1 (?:packets? )?received", app["ping"]), "stock WireGuard lacks inner reply")
    elif case == "quic-match":
        require((app["alpn"], app["http_version"], app["status"], app["bytes"]) ==
                ("h3", "HTTP/3", 200, SIZE), "wrong HTTP/3 control protocol or body size")
        expected = b"".join(hashlib.sha256(i.to_bytes(4, "big")).digest() for i in range(SIZE // 32))
        require(app["sha256"] == hashlib.sha256(expected).hexdigest(), "wrong HTTP/3 response")
    else:
        body = b"phase-1-echo-response"
        if case == "udp-pass" and protocol == "quic":
            question = b"\x07control\x03dpi\x04test\x00\x00\x01\x00\x01"
            query = bytes.fromhex("123401000001000000000000") + question
            response = bytes.fromhex("123481800001000100000000") + question + bytes.fromhex(
                "c00c000100010000003c0004c000024d")
            require(bytes.fromhex(app["query_hex"]) == query and bytes.fromhex(app["response_hex"]) == response,
                    "wrong DNS transaction, question or A answer")
            require(app["bytes"] == len(response) and app["sha256"] == hashlib.sha256(response).hexdigest(),
                    "wrong DNS response digest")
            return
        if case == "udp-pass":
            require(app["bytes"] == len(body), "wrong UDP response size")
        else:
            uri = {"http-match": "/dpi-control/match", "http-pass": "/dpi-control/pass"}.get(case, "/")
            name = {"tls-match": "wss.dpi.test", "tls-pass": "control.dpi.test",
                    "tls-near": "prefix.wss.dpi.test"}.get(case)
            require(app["status"] == 200 and app["uri"] == uri and (name is None or app["name"] == name),
                    "wrong HTTP control target or status")
            body += uri.encode("ascii")
        require(app["sha256"] == hashlib.sha256(body).hexdigest(), "unexpected control response")


def check_active_flow(row, app, wire):
    proto = row["protocol"]
    def endpoint(peer, key):
        url = urlsplit(peer[key]["url"])
        port = 443 if proto == "wss" and url.port is None else url.port
        require(url.scheme == proto and port is not None, f"invalid {key} for {proto}")
        return url.hostname, port
    left, right = [peers[0] for peers in app["tunnels"]]
    client, port = endpoint(left, "local_addr")
    server = row["server_ip"], row["server_port"]
    require(client in (row["client_ip"], "0.0.0.0") and port in wire["crossed_ports"],
            "active CLI client port lacks forwarded EVE/pcap flow")
    require(endpoint(left, "resolved_remote_addr") == server and
            endpoint(right, "resolved_remote_addr") == (row["client_ip"], port) and
            endpoint(right, "local_addr") in (server, ("0.0.0.0", row["server_port"])),
            "active CLI endpoints disagree with the observed flow")
    if proto == "wss":
        uri = urlsplit(left["remote_addr"]["url"])
        require(uri.hostname == "wss.dpi.test" and uri.fragment == "easytier-tls=verify",
                "WSS peer lacks pinned hostname/strict TLS")


def check_trial(directory, scheduled):
    from wire_evidence import observe
    row = read(directory / "row.json")
    require(all(row.get(k) == scheduled[k] for k in ("id", "protocol", "arm", "case")),
            "trial metadata differ from schedule")
    require(directory.name == row["id"], "trial id differs from directory")
    protocol, arm, case = row["protocol"], row["arm"], row["case"]
    ndpi = row.get("classifier") == "ndpi"
    rules = canonical(protocol, arm)
    if ndpi:
        require(protocol == "quic" and row["ndpi_arm"] == arm, "wrong secondary classifier profile")
        rules = rules.splitlines(keepends=True)[0]
    require(row["policy_sha256"] == hashlib.sha256(rules).hexdigest(),
            "observed policy differs from frozen bytes")
    check_queue(directory)
    app = read(directory / "endpoint.json")
    require(app == row["application"], "raw endpoint and trial disagree")
    require(type(app.get("delivered")) is bool, "missing application verdict")
    sid = 9901001 if case.startswith("http-") else SID[protocol]
    if ndpi and row["l4"] == "UDP":
        from ndpi_evidence import observe as observe_ndpi
        lock = read(HERE / "quic-dpi/classifier-lock.json")
        require(row["adapter_sha256"] == lock["adapter_sha256"] and
                row["ndpi_policy_sha256"] == lock["policy_sha256"], "wrong classifier adapter or policy")
        check_queue(directory, "queue1")
        wire = observe_ndpi(directory, row, lock)
        rule_id = lock["rule_id"]
    else:
        if ndpi:
            require(not (directory / "ndpi.jsonl").read_text().strip(), "unexpected UDP classifier on TCP probe")
        wire = observe(directory, row, sid)
        rule_id = sid
    require(not wire["unknown_reasons"], f"{case}/{arm}: unresolved evidence {wire['unknown_reasons']}")
    if case == "overlay":
        require(app["nonce"] == scheduled["pair"], "wrong registered payload identity")
        delivered = verify_overlay(directory, row, app)
        require(delivered == app["delivered"], "raw receiver times disagree with recorded delivery")
        if delivered:
            check_active_flow(row, app, wire)
        if wire["drop_proved"] and not delivered:
            require(wire["earliest_drop_upper_ns"] <= min(row["t0_ns"] + DEADLINE, app["failure_ns"]),
                    "drop not attributable before the observed failure")
    else:
        positive = case.endswith("-match")
        should_deliver = arm == "off" or not positive
        delivered = app["delivered"]
        require(delivered == should_deliver, f"{case}/{arm}: unexpected control delivery")
        require(wire["matched"] == positive, f"{case}/{arm}: unexpected control classification")
        require(wire["drop_proved"] == (positive and arm == "on"), f"{case}/{arm}: wrong IPS action")
        if positive and arm == "off":
            require(wire["matched_crossed"], f"{case}/{arm}: matched packet did not cross")
        if delivered:
            check_control_delivery(case, app, protocol)
            require(wire["crossed"], f"{case}/{arm}: no corroborating two-sided capture")
    return {"id": row["id"], "protocol": protocol, "arm": arm, "case": case,
            "delivered": delivered, "backend": "ndpi" if ndpi and row["l4"] == "UDP" else "suricata",
            "rule_id": rule_id, **wire}


def verify_inventory(schedule, row_ids):
    ids = [row["id"] for row in schedule]
    require(len(ids) == len(set(ids)) and set(ids) == set(row_ids), "duplicate or missing trial")
    for id_ in ids:
        require(re.fullmatch(r"[a-zA-Z0-9_-]+", id_), "invalid trial id")


def verify_inputs(inputs):
    build = inputs["build"]
    reference = read(HERE.parents[1] / "spikes/014-merged-wss/evidence/merged-build.json")
    require(inputs["source"] == REVISION and
            all(build.get(key) == reference[key] for key in
                ("source", "git_tree", "cargo_lock_sha256", "target", "features", "profile", "locked")),
            "wrong EasyTier revision or build")
    require(re.fullmatch(r"[0-9a-f]{64}", inputs["image_sha256"]), "missing VM image identity")
    for tool in ("core", "cli"):
        require(inputs["staged_sha256"][tool] == build["executables"]["easytier-" + tool],
                "binary mismatch")
    for protocol in SID:
        for arm in ("off", "on"):
            require(inputs["staged_sha256"][f"{protocol}-{arm}.rules"] ==
                    hashlib.sha256(canonical(protocol, arm)).hexdigest(), "staged rule differs")


def verify_run(root):
    check_policy()
    manifest = read(root / "manifest.json")
    verify_files(root, manifest["sha256"])
    verify_inputs(manifest["inputs"])
    schedules = manifest["schedule"]
    require(schedules == read(root / "schedule.json") and manifest["inputs"] == read(root / "inputs.json"),
            "manifest disagrees with staged schedule or inputs")
    engine = manifest["engine"]
    ndpi = manifest["inputs"].get("classifier") == "ndpi"
    provision_source = HERE / ("quic-dpi/provision.json" if ndpi else "provision/provision.json")
    provision = read(provision_source)
    require(manifest["inputs"]["image_sha256"] == provision["image_sha256"] and
            engine["binary_sha256"] == provision["guest"]["engine_sha256"] and
            engine["stock_config_sha256"] == provision["guest"]["config_sha256"],
            "runtime differs from verified guest image or package")
    if ndpi:
        target = engine["ndpi"]
        lock = read(HERE / "quic-dpi/classifier-lock.json")
        require(provision["base_sha256"] == read(HERE / "provision/provision.json")["image_sha256"] and
                target["binary_sha256"] == lock["adapter_sha256"] == provision["guest"]["adapter_sha256"] and
                target["lib_sha256"] == lock["lib_sha256"] == provision["guest"]["lib_sha256"] and
                target["version"] == lock["engine_version"] and target["lib_path"] == provision["guest"]["lib_path"] and
                lock["target_protocol"] == "QUIC" and lock["accepted_confidence"] == ["DPI"] and
                target["provision_sha256"] == manifest["inputs"]["ndpi_provision_sha256"] ==
                file_digest(root / "ndpi-provision.json") == file_digest(provision_source),
                "independent engine or matching policy differs from its registration")
        require(lock["policy_sha256"] == file_digest(root / "policy.json") == target["policy_sha256"] and
                manifest["inputs"]["staged_sha256"]["classifier-lock.json"] ==
                target["classifier_lock_sha256"] == file_digest(root / "classifier-lock.json") ==
                file_digest(HERE / "quic-dpi/classifier-lock.json"),
                "installed nDPI policy or preregistration digest differs")
    require(engine["version"] == "8.0.8" and re.fullmatch(r"[a-f0-9]{64}", engine["binary_sha256"]),
            "missing pinned engine identity")
    require(engine["config_sha256"] == file_digest(root / "suricata.yaml"), "wrong IPS config hash")
    require(re.search(r"(?im)NFQ[^\n]*:\s*yes\b", (root / "build-info.txt").read_text()) and
            re.search(r"(?im)^\s*quic\s*$", (root / "parsers.txt").read_text()),
            "missing NFQUEUE support or QUIC parser")
    verify_inventory(schedules, [p.name for p in (root / "trials").iterdir() if p.is_dir()])
    for protocol in SID:
        for arm in ("off", "on"):
            require((root / f"{protocol}-{arm}.rules").read_bytes() == canonical(protocol, arm),
                    f"{protocol}/{arm}: saved policy differs")
    return manifest


def verify_pilot(root, protocols=None):
    with evidence_directory(root) as directory:
        return verify_raw_pilot(directory, protocols)


def verify_raw_pilot(root, protocols=None):
    schedules = verify_run(root)["schedule"]
    profiles = set(CASES if protocols is None else protocols)
    require(profiles and profiles <= CASES.keys(), "unknown or empty pilot profile")
    schedules = [s for s in schedules if s["protocol"] in profiles]
    expected = {(proto, arm, case) for proto, cases in CASES.items() if proto in profiles for arm in ("off", "on")
                for case in ("http-match", "http-pass", *cases)}
    overlay = "wss" if "wss" in profiles else "quic" if profiles == {"quic"} else None
    expected.update({(overlay, arm, "overlay") for arm in ("off", "on")} if overlay else set())
    actual = Counter((s["protocol"], s["arm"], s["case"]) for s in schedules)
    require(actual == Counter(expected), "pilot lacks complete paired controls")
    trials = [check_trial(root / "trials" / item["id"], item) for item in schedules]
    require(all(t["delivered"] for t in trials if t["case"] == "overlay" and t["arm"] == "off"),
            "baseline OFF pilot failed")
    return {"verified": True, "protocols": sorted(profiles), "attempts": len(trials),
            "controls": sum(t["case"] != "overlay" for t in trials),
            "overlay": [t for t in trials if t["case"] == "overlay"]}


def self_test():
    from shutil import copytree
    check_policy()
    def rejects(fn):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError("invalid input was accepted")
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp)
        copied = copytree(HERE / "policy", path / "policy")
        target = copied / "wss-on.rules"
        target.write_bytes(target.read_bytes().replace(b"bsize:12", b"bsize:13"))
        rejects(lambda: check_policy(copied))
        rejects(lambda: verify_inventory([{"id": "test"}, {"id": "test"}], {"test"}))
        evidence = path / "raw"
        evidence.mkdir()
        (evidence / "trial").write_text("ok")
        verify_files(evidence, {"trial": file_digest(evidence / "trial")})
        rejects(lambda: verify_files(evidence, {"trial": "0"*64}))
        row = {"t0_ns": 10, "end": {"mono_ns": DEADLINE*2, "error_ns": 0}, "protocol": "wss"}
        app = {"nonce": "selftest", "delivered": True, "routes": [
            "10.203.42.2 dev dpitun src 10.203.42.1", "10.203.42.1 dev dpitun src 10.203.42.2"],
               "tunnels": [[{"tunnel_type": "wss"}], [{"tunnel_type": "wss"}]]}
        for i, (key, role, name) in enumerate((("a_to_b", "client", "rx-server.json"),
                                                ("b_to_a", "server", "rx-client.json"))):
            app[key] = {"bytes": SIZE, "sha256": expected_hash(role, "selftest"),
                        "first_byte_monotonic_ns": 20+2*i, "last_byte_monotonic_ns": 21+2*i}
            (path / name).write_text(json.dumps(app[key]))
        require(verify_overlay(path, row, app), "healthy fixture failed")
        endpoints = ("wss://192.0.2.1:42001/", "wss://198.51.100.2:443/")
        for i in (0, 1):
            app["tunnels"][i][0].update(local_addr={"url": endpoints[i]},
                                        resolved_remote_addr={"url": endpoints[1-i]},
                                        remote_addr={"url": "wss://wss.dpi.test:443/#easytier-tls=verify"})
        row.update(client_ip="192.0.2.1", server_ip="198.51.100.2", server_port=443)
        check_active_flow(row, app, {"crossed_ports": [42001]})
        rejects(lambda: check_active_flow(row, app, {"crossed_ports": [52001]}))
        bad = copy.deepcopy(app)
        bad.pop("b_to_a")
        rejects(lambda: verify_overlay(path, row, bad))
        bad = copy.deepcopy(app)
        bad["a_to_b"]["sha256"] = "0"*64
        (path / "rx-server.json").write_text(json.dumps(bad["a_to_b"]))
        rejects(lambda: verify_overlay(path, row, bad))
        (path / "rx-server.json").write_text(json.dumps(app["a_to_b"]))
        app["b_to_a"]["last_byte_monotonic_ns"] = row["t0_ns"] + DEADLINE + 1
        (path / "rx-client.json").write_text(json.dumps(app["b_to_a"]))
        require(not verify_overlay(path, row, app), "late delivery passed")
    return {"self_test": "passed"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--self-test", action="store_true")
    mode.add_argument("--controls", type=Path)
    parser.add_argument("--profiles", nargs="+", choices=sorted(CASES), help="independently accepted pilot profiles")
    mode.add_argument("--pack", type=Path, help="directory containing a complete raw run")
    parser.add_argument("--output", type=Path, help="new directory for the losslessly verified archive")
    args = parser.parse_args()
    if bool(args.pack) != bool(args.output):
        parser.error("--pack requires --output")
    if args.profiles and not args.controls:
        parser.error("--profiles requires --controls")
    if args.pack:
        result = pack(args.pack, args.output)
    elif args.self_test:
        result = self_test()
    else:
        result = verify_pilot(args.controls, args.profiles)
    print(json.dumps(result, indent=2))
