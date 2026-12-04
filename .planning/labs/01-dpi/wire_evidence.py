#!/usr/bin/env python3
"""Correlate per-attempt live EVE records with both outer IPv4 packet captures."""

import argparse
import base64
import calendar
from collections import defaultdict
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import socket
import struct
import tempfile


NSEC = 1_000_000_000
PCAP = {bytes.fromhex(magic): (order, tick) for magic, order, tick in (
    ("d4c3b2a1", "<", 1000), ("a1b2c3d4", ">", 1000),
    ("4d3cb2a1", "<", 1), ("a1b23c4d", ">", 1))}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def packet(data, linktype):
    if linktype == 1:  # Ethernet; frame padding is outside the IPv4 datagram.
        require(len(data) >= 14, "short Ethernet frame")
        if data[12:14] != b"\x08\x00":
            return None
        data = data[14:]
    else:
        require(linktype in (12, 101, 228), "unsupported EVE packet linktype")
        if data and data[0] >> 4 == 6:
            return None
    require(len(data) >= 20 and data[0] >> 4 == 4, "short or invalid IPv4 header")
    ihl = (data[0] & 15) * 4
    size = int.from_bytes(data[2:4], "big")
    require(20 <= ihl <= size <= len(data), "partial IPv4 datagram")
    proto = {6: "TCP", 17: "UDP"}.get(data[9])
    if not proto:
        return None
    require(not int.from_bytes(data[6:8], "big") & 0x3fff, "fragmented transport evidence")
    segment = data[ihl:size]
    if proto == "TCP":
        require(len(segment) >= 20 and 20 <= (segment[12] >> 4) * 4 <= len(segment), "invalid TCP segment")
    else:
        require(len(segment) >= 8 and int.from_bytes(segment[4:6], "big") == len(segment), "invalid UDP length")
    sport, dport = struct.unpack_from("!HH", segment)
    key = (socket.inet_ntoa(data[12:16]), sport, socket.inet_ntoa(data[16:20]), dport, proto)
    # Routing decrements TTL and updates the IP checksum. Transport checksum can
    # be offloaded at capture time. Preserve ID, sequence, flags and all payload.
    canonical = bytearray(data[:size])
    canonical[8] = 0
    canonical[10:12] = b"\0\0"
    checksum_pos = ihl + (16 if proto == "TCP" else 6)
    canonical[checksum_pos:checksum_pos+2] = b"\0\0"
    # These are the fields written by Suricata 8.0.8 output-json-drop.c.
    fields = (size, data[1], int.from_bytes(data[4:6], "big"))
    if proto == "TCP":
        fields += struct.unpack_from("!II", segment, 4)
    else:
        fields += (len(segment),)
    return key, hashlib.sha256(canonical).digest(), fields


def route(key, row):
    a, aport, b, bport, proto = key
    if proto != row["l4"].upper():
        return None
    if a == row["client_ip"] and b == row["server_ip"] and bport == row["server_port"]:
        return aport, 0
    if b == row["client_ip"] and a == row["server_ip"] and aport == row["server_port"]:
        return bport, 1
    return None


def capture(directory, side, row):
    seen = defaultdict(list)
    count = 0
    with (directory / (side + ".pcap")).open("rb") as stream:
        header = stream.read(24)
        require(len(header) == 24 and header[:4] in PCAP, "invalid pcap header")
        order, tick = PCAP[header[:4]]
        major, minor = struct.unpack_from(order + "HH", header, 4)
        snaplen, linktype = struct.unpack_from(order + "II", header, 16)
        require((major, minor) == (2, 4) and linktype == 1, "expected classic Ethernet pcap")
        while record := stream.read(16):
            require(len(record) == 16, "partial pcap record")
            seconds, fraction, incl, original = struct.unpack(order + "IIII", record)
            require(incl == original and 0 < incl <= min(snaplen, 1 << 20), "truncated capture")
            require(fraction * tick < NSEC, "invalid pcap timestamp")
            data = stream.read(incl)
            require(len(data) == incl, "incomplete pcap")
            count += 1
            observed = packet(data, linktype)
            if observed and route(observed[0], row):
                seen[observed].append((seconds * NSEC + fraction * tick, tick))
    log = (directory / (side + ".tcpdump.log")).read_text()
    counts = re.findall(r"^(\d+) packets? captured$", log, re.M)
    drops = re.findall(r"^(\d+) packets? dropped by kernel$", log, re.M)
    received = re.findall(r"^(\d+) packets? received by filter$", log, re.M)
    require(counts == received == [str(count)] and drops == ["0"],
            f"{side}: loss, unread packets or incomplete tcpdump log")
    return seen


def clock_bounds(row):
    start, end = row["start"], row["end"]
    t0 = row["t0_ns"]
    require(start["mono_ns"] <= t0 <= end["mono_ns"], "invalid monotonic interval")
    intervals = []
    for pair in (start, end):
        error = pair["error_ns"]
        require(isinstance(error, int) and error >= 0, "invalid clock error")
        offset = pair["real_ns"] - pair["mono_ns"]
        intervals.append((offset - error, offset + error))
    (lo1, hi1), (lo2, hi2) = intervals
    # Allow bounded slew across the measured trial (500 ppm), retaining the
    # entire envelope as uncertainty rather than shifting any observed timestamp.
    guard = (end["mono_ns"] - start["mono_ns"]) // 2000 + 1000
    return min(lo1, lo2)-guard, max(hi1, hi2)+guard, max(lo1, lo2) <= min(hi1, hi2)+guard


def timestamp(text):
    text = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", text)
    moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    require(moment.tzinfo is not None, "EVE timestamp has no timezone")
    # EVE emits microseconds; parsing as float would lose precision.
    return calendar.timegm(moment.utctimetuple()) * NSEC + moment.microsecond * 1000


def event_tuple(event):
    return tuple(event.get(k) for k in ("src_ip", "src_port", "dest_ip", "dest_port", "proto"))


def separate_drop(event, drops, pkt, captured):
    # Same EVE instance, timestamp down to microsecond, flow_id, directed tuple
    # and SID. Also require an unambiguous captured datagram with the recorded
    # IP and transport header fields. A flow-level verdict alone is insufficient.
    key = (event["timestamp"], event["flow_id"], pkt[0], event["alert"]["signature_id"])
    candidates = drops.get(key, [])
    if len(candidates) != 1:
        return False
    observed = candidates[0]
    fields = ["len", "tos", "ipid"] + (["tcpseq", "tcpack"] if pkt[0][-1] == "TCP" else ["udplen"])
    header = tuple(observed["drop"].get(name) for name in fields)
    if header != pkt[2]:
        return False
    return sum(len(instances) for other, instances in captured.items()
               if other[0] == pkt[0] and other[2] == header) == 1


def observe(trial_dir: Path, row: dict, expected_sid: int) -> dict:
    sides = [capture(trial_dir, side, row) for side in ("left", "right")]
    lo, hi, stable = clock_bounds(row)
    t0, end = row["t0_ns"], row["end"]["mono_ns"]
    cutoff = min(t0 + 4*NSEC, end)

    def in_window(stamp, tick, limit):
        return stable and t0 <= stamp-hi and stamp+tick-1-lo <= limit

    keys = sides[0].keys() | sides[1].keys()
    ports = {route(pkt[0], row)[0] for pkt in keys}
    timely_ports = {route(pkt[0], row)[0] for pkt in keys if any(
        in_window(stamp, tick, cutoff) for side in sides for stamp, tick in side.get(pkt, []))}
    crossed_ports = set()
    for pkt in sides[0].keys() & sides[1].keys():
        if all(any(in_window(stamp, tick, cutoff) for stamp, tick in side[pkt]) for side in sides):
            crossed_ports.add(route(pkt[0], row)[0])

    flows = {}
    classes = set()
    reasons = set()
    late_events = []
    matched = matched_crossed = False
    drop_times = []
    if not stable:
        reasons.add("clock offsets disagree")
    eve = trial_dir / "eve.json"
    drops = defaultdict(list)
    with eve.open() as stream:
        for line in stream:
            event = json.loads(line)
            if event["event_type"] == "drop" and event.get("verdict", {}).get("action") == "drop":
                key = (event["timestamp"], event.get("flow_id"), event_tuple(event),
                       event.get("alert", {}).get("signature_id"))
                drops[key].append(event)
    with eve.open() as stream:
        for line in stream:
            event = json.loads(line)
            key = event_tuple(event)
            port_dir = route(key, row)
            if not port_dir or port_dir[0] not in ports:
                continue
            flow_id = event.get("flow_id")
            require(type(flow_id) is int and 0 <= flow_id < 2**64, "invalid EVE flow_id")
            port, ingress = port_dir
            stamp = timestamp(event["timestamp"])
            # Shutdown flow summaries can be written after the attempt ends.
            if event["event_type"] == "flow":
                stamp = timestamp(event["flow"]["start"])
            if (event["event_type"] == "alert" and event["alert"]["signature_id"] == expected_sid
                    and stable and stamp-hi > cutoff):
                late_events.append({"flow_id": flow_id, "timestamp": event["timestamp"],
                                    "sid": expected_sid})
                continue
            if not in_window(stamp, 1000, end):
                if event.get("alert", {}).get("signature_id") == expected_sid:
                    reasons.add("target alert outside provable observation window")
                continue
            flow = flows.setdefault(flow_id, {"flow_id": flow_id, "tuple": [row["client_ip"], port,
                row["server_ip"], row["server_port"], row["l4"].upper()], "app_proto": [], "alerts": []})
            require(flow["tuple"][1] == port, "flow_id reused for a different tuple")
            klass = event.get("app_proto")
            if klass and klass not in flow["app_proto"]:
                flow["app_proto"].append(klass)
                classes.add(klass)
            if event["event_type"] != "alert":
                continue
            alert = event["alert"]
            verdict = event.get("verdict", {}).get("action")
            flow["alerts"].append({"sid": alert["signature_id"], "action": alert["action"],
                                   "verdict": verdict, "timestamp": event["timestamp"]})
            if alert["signature_id"] != expected_sid:
                continue
            if not in_window(stamp, 1000, cutoff):
                reasons.add("target alert outside provable deadline")
                continue
            if not event.get("packet"):
                reasons.add("target alert lacks packet bytes")
                continue
            pkt = packet(base64.b64decode(event["packet"], validate=True), event["packet_info"]["linktype"])
            if not pkt or pkt[0] != key or pkt not in sides[ingress]:
                reasons.add("target alert packet missing on ingress or direction differs")
                continue
            at_ingress = sides[ingress][pkt]
            if not any(in_window(ts, tick, cutoff) for ts, tick in at_ingress):
                reasons.add("packet arrived outside provable deadline")
                continue
            matched = True
            at_egress = sides[1-ingress].get(pkt, [])
            matched_crossed |= any(in_window(ts, tick, cutoff) for ts, tick in at_egress)
            split_verdict = verdict is None and separate_drop(event, drops, pkt, sides[ingress])
            if (verdict == "drop" or split_verdict) and alert["action"] == "blocked":
                if len(at_ingress) == 1 and not at_egress:
                    # Conservative upper bound in the initiator's monotonic clock.
                    drop_times.append(stamp + 999 - lo)
                    if split_verdict:
                        flow["alerts"][-1].update(verdict="drop", verdict_source="drop event")
                else:
                    reasons.add("drop packet repeated or present on egress")
            elif alert["action"] == "blocked":
                reasons.add("alert lacks terminal drop verdict")
    eve_ports = {flow["tuple"][1] for flow in flows.values()}
    if len(flows) != len(eve_ports):
        reasons.add("tuple reused by different EVE flows")
        drop_times.clear()
    if timely_ports - eve_ports:
        reasons.add("captured tuple without in-window EVE flow")
    if not ports:
        reasons.add("no captured packet for requested endpoints")
    elif not timely_ports:
        reasons.add("no captured packet confirmed within trial deadline")
    corroborated_ports = sorted(crossed_ports & eve_ports)
    return {"flows": list(flows.values()), "matched": matched, "drop_proved": bool(drop_times),
            "earliest_drop_upper_ns": min(drop_times, default=None), "matched_crossed": matched_crossed,
            "crossed": bool(corroborated_ports), "crossed_ports": corroborated_ports, "classes": sorted(classes),
            "unknown_reasons": sorted(reasons), "late_events": late_events,
            "clock": {"stable": stable, "offset_min_ns": lo, "offset_max_ns": hi,
                      "slew_allowance_ppm": 500}}


def self_test():
    sid = 9901003
    addr = ("192.0.2.1", "192.0.2.2")
    epoch = 1640995200
    start = {"mono_ns": NSEC, "real_ns": epoch*NSEC, "error_ns": 2000}
    end = {"mono_ns": 6*NSEC, "real_ns": (epoch+5)*NSEC, "error_ns": 2000}
    row = {"client_ip": addr[0], "server_ip": addr[1], "server_port": 443, "l4": "UDP",
           "start": start, "end": end, "t0_ns": NSEC}

    def make_ip(sport):
        udp = struct.pack("!HHHH", sport, 443, 12, 0) + b"test"
        return (struct.pack("!BBHHHBBH", 0x45, 0, 20+len(udp), 7, 0, 64, 17, 0)
                + socket.inet_aton(addr[0]) + socket.inet_aton(addr[1]) + udp)

    def write_capture(folder, side, datagrams):
        with (folder / (side+".pcap")).open("wb") as stream:
            stream.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
            for ip in datagrams:
                frame = bytes(12) + b"\x08\x00" + ip
                stream.write(struct.pack("<IIII", epoch+1, 0, len(frame), len(frame)) + frame)
        (folder / (side+".tcpdump.log")).write_text(
            f"{len(datagrams)} packets captured\n{len(datagrams)} packets received by filter\n"
            "0 packets dropped by kernel\n")

    def make_alert(sport):
        return {"timestamp": "2022-01-01T00:00:01.000000+0000", "flow_id": 2**59+sport,
                "event_type": "alert", "proto": "UDP", "src_ip": addr[0], "src_port": sport,
                "dest_ip": addr[1], "dest_port": 443, "app_proto": "quic",
                "alert": {"signature_id": sid, "action": "blocked"}, "verdict": {"action": "drop"},
                "packet_info": {"linktype": 12}, "packet": base64.b64encode(make_ip(sport)).decode()}

    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        ports = (52200, 52300)
        events = [make_alert(port) for port in ports]
        datagrams = [make_ip(port) for port in ports]
        write_capture(folder, "left", datagrams)
        write_capture(folder, "right", [])

        def verify(events_, trial=row):
            (folder / "eve.json").write_text("".join(json.dumps(e) + "\n" for e in events_))
            return observe(folder, trial, sid)

        result = verify(events)
        require(result["drop_proved"] and not result["crossed"] and not result["unknown_reasons"] and
                {flow["flow_id"] for flow in result["flows"]} == {e["flow_id"] for e in events},
                "failed to corroborate separate flows with 64-bit IDs")
        no_verdict = [dict(e, verdict={}) for e in events]
        require(not verify(no_verdict)["drop_proved"], "alert without drop verdict accepted")
        drop = dict(events[0], event_type="drop", drop={"len":32, "tos":0, "ipid":7, "udplen":12})
        drop.pop("packet")
        split = verify([*no_verdict, drop])
        require(split["drop_proved"] and split["flows"][0]["alerts"][0]["verdict_source"] == "drop event",
                "separate drop with matching packet identity rejected")
        require(not verify([*no_verdict, dict(drop, drop=dict(drop["drop"], ipid=19))])["drop_proved"],
                "separate drop with different IPv4 ID accepted")
        require(not verify([*no_verdict, dict(drop, flow_id=17)])["drop_proved"],
                "separate drop from different flow accepted")
        late_repeat = dict(events[0], timestamp="2022-01-01T00:00:04.500000+0000")
        early_and_late = verify([*events, late_repeat])
        require(early_and_late["drop_proved"] and len(early_and_late["late_events"]) == 1
                and not early_and_late["unknown_reasons"], "late repeat invalidated timely drop evidence")
        small_drift = dict(row, end=dict(end, real_ns=end["real_ns"] + 20_000))
        require(verify(events, small_drift)["drop_proved"], "bounded clock slew rejected")
        missing_raw = [dict(e, packet="") for e in events]
        require(not verify(missing_raw)["drop_proved"], "missing raw bytes accepted")
        different_body = [dict(e, packet=base64.b64encode(make_ip(e["src_port"])[:-1]+b"X").decode())
                          for e in events]
        require(not verify(different_body)["drop_proved"], "unrelated datagram accepted")
        changed_flow = [dict(e, src_port=41111) for e in events]
        require(not verify(changed_flow)["matched"], "unrelated 5-tuple accepted")
        late = [dict(e, timestamp="2022-01-01T00:00:03.999999+0000") for e in events]
        require(not verify(late)["drop_proved"], "deadline uncertainty accepted")
        jump = dict(row, end=dict(end, real_ns=end["real_ns"] + NSEC))
        require(not verify(events, jump)["drop_proved"], "clock step accepted")
        write_capture(folder, "right", [p[:8] + bytes([63]) + p[9:] for p in datagrams])
        forwarded = verify(events)
        require(forwarded["crossed"] and forwarded["matched_crossed"] and not forwarded["drop_proved"],
                "packet forwarded by router counted as dropped")
        require(forwarded["crossed_ports"] == list(ports), "incomplete list of corroborated client ports")
        require(verify(events[:1])["crossed_ports"] == [ports[0]], "client port without EVE included")
        (folder / "left.tcpdump.log").write_text("2 packets captured\n1 packet dropped by kernel\n")
        try:
            verify(events)
        except ValueError as exc:
            require("loss" in str(exc), "unexpected capture failure")
        else:
            raise ValueError("capture with dropped packet accepted")
    print("PASS: packet identity, two-sided forwarding, EVE verdict, timing, capture loss and multiple flows")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", required=True)
    parser.parse_args()
    self_test()
