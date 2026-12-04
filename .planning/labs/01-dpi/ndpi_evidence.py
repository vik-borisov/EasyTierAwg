"""Corroborate the independent QUIC classifier's packet verdicts offline."""

import base64
from collections import Counter
import hashlib
import json
from pathlib import Path
import socket
import struct
import tempfile

from wire_evidence import capture, clock_bounds, event_tuple, packet, require, route


def observe(directory, row, lock):
    sides = [capture(directory, name, row) for name in ("left", "right")]
    lo, hi, stable = clock_bounds(row)
    require(stable, "clock offsets disagree")
    start = row["t0_ns"]
    cutoff = min(start + 4_000_000_000, row["end"]["mono_ns"])
    arrivals = Counter()
    accepted = Counter()
    ids = set()
    crossed_ports = set()
    flows = {}
    classes = set()
    drops = []
    matched = matched_crossed = False
    for line in (directory / "ndpi.jsonl").read_text().splitlines():
        e = json.loads(line)
        require(e["engine"] == "nDPI" and e["rule_id"] == lock["rule_id"] and e["arm"] == row["arm"] and
                e["engine_version"] == lock["engine_version"] and e["queue"] == 1, "wrong classifier/arm/queue")
        id_ = e["packet_id"]
        require(type(id_) is int and id_ not in ids, "duplicate classifier packet id")
        ids.add(id_)
        data = base64.b64decode(e["packet"], validate=True)
        require(hashlib.sha256(data).hexdigest() == e["packet_sha256"], "raw NFQUEUE packet digest differs")
        pkt = packet(data, 101)
        require(pkt is not None and pkt[0] == event_tuple(e), "queue metadata and raw tuple differ")
        loc = route(pkt[0], row)
        require(loc is not None, "foreign UDP flow in isolated queue")
        port, ingress = loc
        seen = e["mono_ns"]
        verdict_time = e["verdict_mono_ns"]
        require(seen <= verdict_time and lo <= e["realtime_ns"] - seen <= hi,
                "invalid classifier clock samples")
        detection = ("QUIC" in (e["master_protocol"], e["app_protocol"]) and
                     e["confidence"] in lock["accepted_confidence"] and e["confidence_id"] == 4)
        require(e["matched"] is detection, "reported match differs from registered classification")
        should_drop = detection and row["arm"] == "on"
        require(e["verdict"] == ("drop" if should_drop else "accept"), "wrong kernel verdict for classification")
        arrivals[ingress, pkt] += 1
        require(pkt in sides[ingress], "classifier packet lacks ingress capture")
        if not should_drop:
            accepted[ingress, pkt] += 1
        flow = flows.setdefault(port, {"tuple": [row["client_ip"], port, row["server_ip"], row["server_port"], "UDP"],
                                      "decisions": Counter(), "classifications": Counter()})
        flow["decisions"][e["verdict"]] += 1
        flow["classifications"][f"{e['master_protocol']}/{e['app_protocol']} ({e['confidence']})"] += 1
        for cls in (e["master_protocol"], e["app_protocol"]):
            if cls:
                classes.add(cls)
        if not (start <= seen <= verdict_time <= cutoff):
            continue
        def in_window(side):
            return any(start <= ts-hi and ts+tick-1-lo <= cutoff for ts,tick in side.get(pkt, ()))
        if not in_window(sides[ingress]):
            continue
        matched |= detection
        if should_drop:
            if len(sides[ingress][pkt]) == 1 and not sides[1-ingress].get(pkt):
                drops.append(verdict_time)
        elif in_window(sides[1-ingress]):
            crossed_ports.add(port)
            matched_crossed |= detection
    for pkt in sides[0].keys() | sides[1].keys():
        _, ingress = route(pkt[0], row)
        require(arrivals[ingress, pkt] == len(sides[ingress].get(pkt, ())),
                "queue journal misses captured ingress")
        require(accepted[ingress, pkt] == len(sides[1-ingress].get(pkt, ())),
                "wire disagrees with accept/drop action")
    require(ids and flows, "classifier journal has no correlated packets")
    return {"matched": matched, "matched_crossed": matched_crossed, "crossed": bool(crossed_ports),
            "crossed_ports": sorted(crossed_ports), "drop_proved": bool(drops),
            "earliest_drop_upper_ns": min(drops, default=None), "flows": list(flows.values()),
            "classes": sorted(classes), "unknown_reasons": []}


def self_test():
    host = ["192.0.2.1", "198.51.100.2"]
    row = {"client_ip": host[0], "server_ip": host[1], "server_port": 443, "l4": "UDP", "arm": "on",
           "t0_ns": 10**9, "start": {"real_ns": 10**9, "mono_ns": 10**9, "error_ns": 100},
           "end": {"real_ns": 3*10**9, "mono_ns": 3*10**9, "error_ns": 100}}
    body = b"control-data"
    udp = struct.pack("!HHHH", 54400, 443, 8+len(body), 0) + body
    data = struct.pack("!BBHHHBBH", 0x45, 0, 20+len(udp), 7, 0, 64, 17, 0)
    data += socket.inet_aton(host[0]) + socket.inet_aton(host[1]) + udp
    lock = {"engine_version": "test-version", "rule_id": "test-rule", "accepted_confidence": ["DPI"]}
    event = {"engine": "nDPI", "rule_id": "test-rule", "engine_version": "test-version", "queue": 1, "arm": "on",
             "packet_id": 71, "packet": base64.b64encode(data).decode(), "packet_sha256": hashlib.sha256(data).hexdigest(),
             "src_ip": host[0], "src_port": 54400, "dest_ip": host[1], "dest_port": 443, "proto": "UDP",
             "mono_ns": 2*10**9, "realtime_ns": 2*10**9, "verdict_mono_ns": 2*10**9+1000,
             "master_protocol": "QUIC", "app_protocol": "Unknown", "confidence": "DPI",
             "confidence_id": 4, "matched": True, "verdict": "drop"}
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        def capture_file(side, present):
            with (root / f"{side}.pcap").open("wb") as stream:
                stream.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
                if present:
                    frame = bytes(12) + bytes.fromhex("0800") + data
                    stream.write(struct.pack("<IIII", 2, 0, len(frame), len(frame)) + frame)
            (root / f"{side}.tcpdump.log").write_text(f"{int(present)} packets captured\n"
                f"{int(present)} packets received by filter\n0 packets dropped by kernel\n")
        def check_event(entry):
            (root / "ndpi.jsonl").write_text(json.dumps(entry)+"\n")
            return observe(root, row, lock)
        def reject(entry):
            try:
                check_event(entry)
            except ValueError:
                return
            raise AssertionError("inconsistent evidence accepted")
        capture_file("left", True)
        capture_file("right", False)
        require(check_event(event)["drop_proved"], "missing valid drop")
        reject(dict(event, confidence="Port"))
        reject(dict(event, packet_sha256="f"*64))
        capture_file("right", True)
        reject(event)
        row["arm"] = "off"
        result = check_event(dict(event, verdict="accept", arm="off"))
        require(result["matched_crossed"] and result["crossed_ports"] == [54400], "missing forwarded flow")
        capture_file("right", False)
        reject(dict(event, verdict="accept", arm="off"))


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", required=True)
    parser.parse_args()
    self_test()
    print("PASS: classifier decisions, confidence, packet bytes and two-sided captures")
