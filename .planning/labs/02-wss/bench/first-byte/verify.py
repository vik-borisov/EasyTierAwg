#!/usr/bin/env python3
"""Reconstruct clean-path WSS first-byte times from archived observations."""
from collections import Counter
import argparse
from datetime import datetime
from importlib.util import module_from_spec, spec_from_file_location
import json
import math
from pathlib import Path
import re
from statistics import median
import struct

HERE = Path(__file__).resolve().parent
WSS = HERE.parents[1]


def load(name, path):
    spec = spec_from_file_location(name, path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


budget = load("original_buffered_cost", HERE.parent / "buffered-cost/verify.py")
control = load("original_buffer_switch", HERE.parent / "socket-profile/control/verify_control.py")
diag = control.diag
require = budget.require
MS = 1_000_000


def distribution(values):
    ordered = sorted(values)
    require(ordered and all(math.isfinite(x) for x in ordered), "empty or nonfinite measurements")
    return {"n": len(ordered), "min": ordered[0], "p50": median(ordered),
            "p95": ordered[math.ceil(.95 * len(ordered)) - 1], "max": ordered[-1]}


def difference(a, b):
    """Bounds for a minus b, respecting both endpoint intervals."""
    return a[0] - b[1], a[1] - b[0]


def interval_summary(bounds):
    lows, highs = zip(*bounds)
    require(all(lo <= hi for lo, hi in bounds), "reversed duration interval")
    return {"lower": distribution(lows), "upper": distribution(highs)}


def historical_report():
    root = WSS / "evidence/buffered-cost"
    original = budget.verify_archive(root)
    require(original == budget.read(root / "result.json") and original["decision"] == "FAIL"
            and original["gates_passed"] == 8 and original["gates_total"] == 12, "original 02-06 result mismatch")
    results = {}
    with budget.evidence_directory(root / "accepted") as raw:
        for series, loads in budget.EXPECTED.items():
            results[series] = {}
            for work, expected in loads.items():
                folder = raw / series / "evidence" / f"{series}-{work}"
                rows = [json.loads(line) for line in (folder / "trials.jsonl").read_text().splitlines()]
                values = {"main": [], "candidate": []}
                deltas, pairs = [], []
                for a, b in zip(rows[::2], rows[1::2]):
                    require(a["trial"] == b["trial"] and a["build"] != b["build"], "historical pair changed")
                    pair = {}
                    for row in (a, b):
                        latency = (row["a_to_b"]["first_byte_ns"] - row["start_ns"]) / MS
                        pair[row["build"]] = latency
                        values[row["build"]].append(latency)
                    deltas.append(pair["candidate"] - pair["main"])
                    pairs.append({"trial": a["trial"], "candidate_minus_main_ms": deltas[-1]})
                summary = {k: distribution(v) for k, v in values.items()}
                report = original["series"][series][work]["per_build"]
                require(len(deltas) == expected and all(summary[k]["p95"] == report[k]["first_byte_p95_ms"]
                        for k in values), "historical first-byte quantile differs")
                results[series][work] = {"first_byte_ms": summary, "paired_D_minus_A_ms": distribution(deltas),
                                         "pairs": pairs}
    return {"archive_sha256": original["archive_sha256"], "registration_sha256": original["registration_sha256"],
            "result_sha256": budget.file_digest(root / "result.json"), "decision": original["decision"],
            "gates_passed": original["gates_passed"], "gates_total": original["gates_total"], "series": results}


def verified_connection(folder, slot, reg):
    row = budget.read(folder / "row.json")
    require(all(row.get(k) == v for k, v in slot.items()) and row["ok"] is True, "delivery failed or slot changed")
    mode = slot["mode"]
    require(mode in ("A", "C", "D"), "unregistered build mode")
    # The historical verifier knows A and C. D has the same candidate TLS identity as C.
    native = "A" if mode == "A" else "C"
    measured = diag.verify_delivery(dict(row, mode=native), dict(slot, mode=native), reg["seeds"][slot["block"]])
    processes = diag.verify_processes(folder, dict(slot, mode=native), reg, row)
    if mode == "A":
        require(all(p["write_buffer_env"] is None and not p["write_buffer_markers"] for p in processes.values()),
                "buffer on baseline")
    else:
        control.verify_switch(processes, mode, row["dial"]["server_socket"])
    return row, processes, measured


def wall_offset(samples):
    require(len(samples) == 2, "missing clock calibration")
    offsets = []
    for snap in samples:
        before, real, after = (snap[k] for k in ("mono_before_ns", "real_ns", "mono_after_ns"))
        require(0 < before <= after < real, "invalid monotonic/realtime calibration")
        offsets.append((real - after, real - before))
    require(samples[0]["mono_after_ns"] < samples[1]["mono_before_ns"], "reversed clock observations")
    # Allow for drift between both offset brackets, without choosing an interpolated timestamp.
    return min(o[0] for o in offsets), max(o[1] for o in offsets)


def wire_times(path, socket_pair, offsets):
    server, client = socket_pair
    seen, isn = {}, {}
    with path.open("rb") as stream:
        header = stream.read(24)
        require(len(header) == 24 and header[:4] in diag.tls.PCAP_BYTE_ORDER, "invalid PCAP header")
        scale = 1 if header[:4] in (bytes.fromhex("4d3cb2a1"), bytes.fromhex("a1b23c4d")) else 1000
        endian = diag.tls.PCAP_BYTE_ORDER[header[:4]]
        for frame in diag.tls.pcap_packets(path):
            sec, fraction, size, _ = struct.unpack(endian + "IIII", stream.read(16))
            require(size == len(frame) and 0 <= scale*fraction < 10**9, "invalid capture timestamp")
            stream.seek(size, 1)
            packet = diag.tls.tcp_packet(frame)
            if not packet:
                continue
            src, dst, seq, flags, payload, _ = packet
            tcp_header = 14 + (frame[14] & 15) * 4
            ack = int.from_bytes(frame[tcp_header+8:tcp_header+12], "big")
            pair = diag.tls.endpoint_text(src), diag.tls.endpoint_text(dst)
            if pair == (client, server) and flags & 0x12 == 0x02:
                require(isn.setdefault("client",seq) == seq, "reused client TCP tuple")
                event = "syn"
            elif pair == (server, client) and flags & 0x12 == 0x12:
                require("client" in isn and ack == (isn["client"]+1) % (1<<32) and isn.setdefault("server",seq) == seq,
                        "SYNACK does not acknowledge the delivered TCP stream")
                event = "synack"
            elif pair == (client, server) and flags == 0x10 and not payload and "synack" in seen and "first_ack" not in seen:
                require(seq == (isn["client"]+1) % (1<<32) and ack == (isn["server"]+1) % (1<<32),
                        "capture does not include the TCP handshake completion ACK")
                event = "first_ack"
            elif pair == (client, server) and payload[:1] == b"\x16" and payload[5:6] == b"\x01":
                require("client" in isn and seq == (isn["client"]+1) % (1<<32), "ClientHello is not first TCP payload")
                record_size = int.from_bytes(payload[3:5], "big")
                handshake_size = int.from_bytes(payload[6:9], "big")
                require(len(payload) >= 5+record_size and 4+handshake_size <= record_size,
                        "partial TLS ClientHello record on observed TCP packet")
                event = "clienthello_start"
            elif pair == (server, client) and payload[:1] == b"\x16" and payload[5:6] == b"\x02":
                event = "serverhello"
            else:
                continue
            ts = sec * 10**9 + fraction * scale
            seen.setdefault(event, (ts - offsets[1], ts + scale - 1 - offsets[0]))
    require(set(seen) == {"syn", "synack", "first_ack", "clienthello_start", "serverhello"},
            "missing handshake on delivery socket")
    require(seen["syn"][0] <= seen["synack"][0] <= seen["first_ack"][0] <= seen["clienthello_start"][0] <= seen["serverhello"][0],
            "reordered TCP/ServerHello capture")
    return seen


def poll_evidence(t, row, policy, detailed):
    probes = t["polls"]
    start, detected = t["readiness_start_ns"], t["detection_ns"]
    require(row["start_ns"] < start <= row["admitted_ns"] <= detected, "inconsistent CLI observation clock")
    if not detailed:
        require(probes == [] and t["observer_work_ns"] == 0, "detailed polling in minimal slot")
        return {}, {}
    require(probes, "missing readiness observations")
    first_positive, last_negative, namespaces = {}, {}, {}
    wall = cpu = sleeps = 0
    last = start
    for i, probe in enumerate(probes):
        begin, end = probe["start_ns"], probe["end_ns"]
        require(last <= begin < end <= detected and len(probe["cli"]) == 2, "wrong or missing endpoint observation")
        statuses = []
        cursor = begin
        for side, snap, expected in zip(("client", "server"), probe["cli"], row["tunnels"]):
            low, high = snap["t0_ns"], snap["t1_ns"]
            require(snap["role"] == side and cursor <= low < high <= end, "reordered or overlapping CLI calls")
            cursor = high
            wall += high - low
            used = snap["cpu_after_ns"] - snap["cpu_before_ns"]
            require(used >= 0, "negative CLI CPU time")
            cpu += used
            ns = namespaces.setdefault(side, snap["namespace"])
            require(ns == snap["namespace"], "CLI namespace changed during polling")
            if snap["rc"] != 0:
                require(snap["rows"] is None, "failed CLI used as an authoritative snapshot")
                statuses.append(False)
                continue
            require(snap["timed_out"] is False and isinstance(snap["rows"], list), "invalid CLI result")
            active = [c["tunnel"] for peer in snap["rows"] for c in peer["conns"] if c["tunnel"] and not c["is_closed"]]
            require(active == [] or active == expected, "CLI socket differs from delivered socket")
            statuses.append(bool(active))
            if active:
                first_positive.setdefault(side, high)
            else:
                require(side not in first_positive, "peer disappeared before delivery")
                last_negative[side] = low
        require(probe["positive"] is all(statuses) and probe["positive"] is (i == len(probes)-1),
                "CLI result differs from the observed snapshots")
        if probe["positive"]:
            require(cursor <= row["admitted_ns"] <= end, "CLI result stamped outside successful passage")
            last = end
        else:
            sleep = probe["sleep_end_ns"] - probe["sleep_begin_ns"]
            require(end <= probe["sleep_begin_ns"] and sleep >= policy*MS, "wrong polling sleep")
            sleeps += sleep
            last = probe["sleep_end_ns"]
    require(set(first_positive) == {"client", "server"} and len(set(namespaces.values())) == 2, "incomplete bilateral CLI")
    return {"first_positive_ns": first_positive, "last_negative_ns": last_negative, "namespaces": namespaces}, {
        "cli_wall": wall, "cli_child_cpu": cpu, "poll_sleep": sleeps, "cli_passes": len(probes)}


def stamp_bounds(text, offsets):
    if text is None:
        return None
    match = re.fullmatch(r"(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?\s*(Z|[+-]\d\d:\d\d)?", text)
    require(match and match[3] is not None, "source timestamp lacks a common timezone")
    digits = match[2] or ""
    base = datetime.fromisoformat(match[1] + match[3].replace("Z", "+00:00"))
    seconds = int(base.timestamp())
    wall = seconds * 10**9 + int(digits.ljust(9, "0"))
    tick = 10 ** (9 - len(digits))
    return wall - offsets[1], wall + tick - 1 - offsets[0]


def verify_inputs(root, reg, previous):
    driver = load("first_byte_registered_driver", HERE / "host.py")
    old = budget.read(WSS / "evidence/buffered-cost/registration.json")
    require(reg["schema"] == 1 and type(reg["preflight"]) is bool and reg["prior_sha256"] == budget.file_digest(root/"prior-cost.json"),
            "wrong registration or historical reference")
    prior = budget.read(root / "prior-cost.json")
    require(prior["archive_sha256"] == previous["archive_sha256"] and prior["result_sha256"] == previous["result_sha256"],
            "historical archive or result changed")
    for series, loads in previous["series"].items():
        for work, sample in loads.items():
            pinned = prior["workloads"][series][work]
            require(pinned["pairs"] == sample["pairs"] and pinned["modes"] == {
                mode: {"n": s["n"], "median_ms": s["p50"], "p95_ms": s["p95"]} for mode, s in sample["first_byte_ms"].items()},
                "historical pairs or distribution changed")
    require(reg["builds"] == old["builds"] and reg["base_sha256"] == old["base_sha256"]
            and reg["strict"] is True and reg["peer_pin"] is True and reg["external_nic"] is False
            and reg["ram_mib"] == 4096 and reg["vcpus"] == 4 and reg["mtu"] == 1280 and reg["tun"] == "dpitun"
            and reg["sizes"] == {"short": 262144} and reg["minimum_scratch_bytes"] == budget.cost.SCRATCH_MIN_BYTES,
            "changed native builds, workload or clean guest")
    require(reg["poll_interval_ms"] == {"fast": 5, "legacy": 100} and reg["modes"] == {
        "A": {"client_ech": False, "server_ech": False, "build": "main", "server_write_buffer": None},
        "C": {"client_ech": True, "server_ech": True, "build": "candidate", "server_write_buffer": None},
        "D": {"client_ech": True, "server_ech": True, "build": "candidate", "server_write_buffer": "16384"}},
        "changed detection control, ECH or tested buffer")
    for field, sources in (("host_scripts_sha256", driver.HOST), ("guest_scripts_sha256", driver.SOURCES)):
        require(reg[field] == {n: budget.file_digest(p) for n,p in sources.items()}, f"{field} differs")
    rules = reg["analysis_rules"]
    require((rules["min_effect_ms"], rules["margin_multiplier"], rules["required_positive_groups"], rules["groups_per_block"])
            == (10, 2, 6, 8), "changed prespecified effect criteria")
    blocks = ["block1"] if reg["preflight"] else ["block1", "block2"]
    require(list(sorted(reg["schedule"])) == blocks and reg["seeds"] == {"block1": 2026120411, "block2": 2026120412},
            "changed replicates or seeds")
    material = reg["materials"]
    require(material == budget.read(WSS / "evidence/cost-diagnosis/registration.json")["materials"]
            and all(material["block1"][k] != material["block2"][k] for k in material["block1"]), "changed or shared VM material")
    for b in blocks:
        rows = reg["schedule"][b]
        require(rows == driver.schedule(b, reg["preflight"]) and len({s["id"] for s in rows}) == len(rows),
                "preregistered order changed")
        if reg["preflight"]:
            require(len(rows) == 17 and sum(s["instrumented"] for s in rows) == 9, "wrong calibration inventory")
        else:
            order = Counter(s["order"] for s in rows if s["kind"] == "triplet" and s["position"] == 1)
            cells = Counter((s["mode"],s["readiness"],s["position"]) for s in rows if s["kind"] == "control")
            require(len(rows) == 104 and len(order) == 6 and set(order.values()) == {4}
                    and len(cells) == 16 and set(cells.values()) == {2} and all(s["instrumented"] for s in rows),
                    "unbalanced diagnostic schedule")


def sources(t, row, processes, offsets):
    observed, identities = {}, {}
    server, client = row["dial"]["server_socket"]
    for role, local, remote in (("client", client, server), ("server", server, client)):
        proof = t["source_events"][role]
        require(proof["role"] == role and proof["pid"] == processes[role]["pid"], "source event belongs to another peer")
        observed[role] = events = {}
        for event in proof["events"]:
            kind, line = event["kind"], event["line"]
            require(kind in ("ech_accepted", "buffer_selected", "peer_conn_added_subscriber", "connection_accepted_subscriber"),
                    "unregistered event source")
            bounds = stamp_bounds(event["wall_stamp"], offsets)
            if kind in ("ech_accepted", "buffer_selected"):
                require(row["mode"] != "A" and (kind != "buffer_selected" or role == "server"),
                        "unexpected source proof for mode")
                fields = budget.cost.event_fields(line)
                if (fields.get("local_addr"), fields.get("peer_addr")) != (local, remote):
                    continue
                if kind == "ech_accepted":
                    require(fields.get("wss_ech") == "accepted" and fields.get("role") == role
                            and fields.get("inner_name") == budget.cost.INNER, "invalid source TLS event")
                else:
                    require(f"wss_server_write_buffer={'16384' if row['mode'] == 'D' else '0'} role=server" in line,
                            "wrong source buffer marker")
            else:
                require(line.startswith(event["wall_stamp"] or "\0"), "subscriber source timestamp was substituted")
                if f"wss://{client}/" not in line or (f"wss://{server}/" not in line and "wss://0.0.0.0:4433/" not in line):
                    continue
                if kind == "peer_conn_added_subscriber":
                    names = re.search(r"my_peer_id: (\d+), dst_peer_id: (\d+)", line)
                    require(names and 'tunnel_type: "wss"' in line and
                            f'resolved_remote_addr: Some(Url {{ url: "wss://{remote}/"' in line,
                            "subscriber event is not the active peer socket")
                    identities[role] = names.groups()
            if bounds:
                require(bounds[1] >= row["start_ns"] and bounds[0] <= row["transfer_end_ns"],
                        "native timestamps outside the monotonic session")
                require(kind not in events, "duplicate native event on delivery socket")
                events[kind] = bounds
        expected = {"peer_conn_added_subscriber"}
        if role == "server":
            expected.add("connection_accepted_subscriber")
        if row["mode"] != "A":
            expected.add("ech_accepted")
            if role == "server":
                expected.add("buffer_selected")
        require(set(events) == expected, "missing or changed socket-bound native observations")
    require(identities["client"] == identities["server"][::-1], "subscriber peer IDs do not agree across endpoints")
    return observed


def slot_report(folder, slot, reg):
    row, processes, measured = verified_connection(folder, slot, reg)
    t = budget.read(folder / "timeline.json")
    require(t["schema"] == 1 and t["clock"] == "CLOCK_MONOTONIC", "unknown observation clock")
    offsets = wall_offset(t["clock_samples"])
    packets = wire_times(folder / "serverhello.pcap", row["dial"]["server_socket"], offsets)
    tls = diag.server_parameters(folder / "serverhello.pcap", row["dial"]["server_socket"])
    evidence, cli_cost = poll_evidence(t, row, reg["poll_interval_ms"][slot["readiness"]], slot["instrumented"])
    events = sources(t, row, processes, offsets)
    start, detected, first = row["start_ns"], t["detection_ns"], row["a_to_b"]["first_byte_ns"]
    require(t["clock_samples"][0]["mono_after_ns"] < start <= packets["syn"][1]
            and packets["serverhello"][0] <= detected < first < t["clock_samples"][1]["mono_before_ns"],
            "network or receiver observations outside measurement window")
    routes = t["routes"]
    require(len(routes) == 2 and [r["output"] for r in routes] == row["routes"] and all(r["rc"] == 0 for r in routes),
            "unverified route confirmation")
    launch = t["sender_launch"]
    send_begin, send_end = (row["b_to_a"][k] for k in ("first_sendall_begin_ns", "first_sendall_end_ns"))
    require(detected <= routes[0]["t0_ns"] < routes[0]["t1_ns"] <= routes[1]["t0_ns"] < routes[1]["t1_ns"]
            <= row["transfer_start_ns"] <= launch["command_start_ns"] < send_begin <= first
            and send_begin <= send_end <= launch["command_end_ns"] <= row["transfer_end_ns"],
            "reordered detection, routes, sender or receiver")
    require(routes[0]["namespace"] == launch["namespace"] != routes[1]["namespace"]
            and (not evidence or [r["namespace"] for r in routes] ==
                 [evidence["namespaces"][k] for k in ("client", "server")]), "route and sender namespace mismatch")
    dns = [q for q in row["dns"]["queries"] if q["name"] == budget.cost.INNER and q["type"] == 1]
    query = min(dns, key=lambda q:q["request_parsing_ns"])
    require(start <= query["request_parsing_ns"] <= query["response_prepared_ns"] <= packets["syn"][1],
            "DNS response observed after connection or on wrong clock")
    endpoint_bounds, visibility, tls_completion = {}, {}, {}
    for side in ("client", "server"):
        observed = events[side]
        # add_peer_conn emits PeerConnAdded before PeerMap adds a new peer. Its subscriber bounds local
        # admission only. A successful CLI observation comes from the independently published peer map.
        upper = evidence.get("first_positive_ns", {}).get(side, detected)
        lower = packets["serverhello"][0]
        if "ech_accepted" in observed:
            lower = max(lower, observed["ech_accepted"][0])
        if "peer_conn_added_subscriber" in observed:
            upper = min(upper, observed["peer_conn_added_subscriber"][1])
        require(start <= lower <= upper <= detected, "contradictory admission bounds")
        endpoint_bounds[side] = (lower, upper)
        tls_upper = min(upper, observed.get("ech_accepted", (0,upper))[1])
        tls_completion[side] = (packets["serverhello"][0], tls_upper)
        require(tls_completion[side][0] <= tls_upper, "TLS acceptance precedes ServerHello")
        visible_low = max(lower, evidence.get("last_negative_ns", {}).get(side, start))
        visible_high = evidence.get("first_positive_ns", {}).get(side, detected)
        require(visible_low <= visible_high, "reversed CLI visibility bracket")
        visibility[side] = (visible_low, visible_high)
    admitted = tuple(max(pair[i] for pair in endpoint_bounds.values()) for i in (0,1))
    both_visible = tuple(max(pair[i] for pair in visibility.values()) for i in (0,1))
    stages_ns = {
        "start_to_local_peer_admission": difference(admitted, (start, start)),
        "local_peer_admission_to_detection": difference((detected, detected), admitted),
        "start_to_bilateral_visibility": difference(both_visible, (start, start)),
        "bilateral_visibility_to_detection": difference((detected, detected), both_visible),
        "detection_to_first_byte": (first - detected, first - detected),
        "start_to_dns_response": (query["response_prepared_ns"] - start,)*2,
        "start_to_tcp_ack": difference(packets["first_ack"], (start, start)),
        "start_to_serverhello": difference(packets["serverhello"], (start, start)),
        "tcp_ack_to_serverhello": difference(packets["serverhello"], packets["first_ack"]),
        "tcp_ack_to_clienthello_start": difference(packets["clienthello_start"], packets["first_ack"]),
        "clienthello_start_to_serverhello": difference(packets["serverhello"], packets["clienthello_start"]),
        "serverhello_to_local_peer_admission": difference(admitted, packets["serverhello"]),
        "bilateral_visibility_bracket_width": (both_visible[1] - both_visible[0],)*2,
        "local_admission_bracket_width": (admitted[1] - admitted[0],)*2,
        "detection_to_route_end": (routes[1]["t1_ns"] - detected,)*2,
        "route_end_to_sender": (launch["command_start_ns"] - routes[1]["t1_ns"],)*2,
        "sender_to_sendall": (send_begin - launch["command_start_ns"],)*2,
        "sendall_to_receiver": (first - send_begin,)*2}
    for i in (0, 1):
        require(stages_ns["start_to_bilateral_visibility"][i] + stages_ns["bilateral_visibility_to_detection"][1-i]
                + first-detected == first-start, "decomposition disagrees with original first-byte formula")
    for key in ("cli_wall", "cli_child_cpu", "poll_sleep"):
        if cli_cost:
            stages_ns[key] = (cli_cost[key],)*2
    server = events["server"]
    upgrade_floor = max(packets["serverhello"][0], server.get("ech_accepted", (0,0))[0],
                        server.get("buffer_selected", (0,0))[0])
    upgrade_upper = min(endpoint_bounds["server"][1], server["connection_accepted_subscriber"][1])
    require(upgrade_floor <= upgrade_upper, "inconsistent bounds on server Upgrade completion")
    return {**slot, "first_byte_ms": measured["first_byte_ms"], "stages": {k: [lo/MS, hi/MS] for k,(lo,hi) in stages_ns.items()},
            "local_admission_bounds_ns": endpoint_bounds, "cli_visibility_bounds_ns": visibility, "native_events_ns": events,
            "tls_complete_bounds_ns": tls_completion, "server_upgrade_complete_bounds_ns":[upgrade_floor,upgrade_upper],
            "D_upgrade_flush_complete_bounds_ns":[upgrade_floor,upgrade_upper] if slot["mode"]=="D" else None,
            "socket": row["dial"]["server_socket"], "tls": tls, "wire_ns": packets, "poll_count": cli_cost.get("cli_passes"),
            "observer_ms": t["observer_work_ns"]/MS, "clock_alignment_ms": 1 + (offsets[1] - offsets[0])/MS,
            "dns_order": row["dns"]["order"]}


def block_analysis(observations):
    """Keep adjacent groups together. Marginal p95s and paired differences answer different questions."""
    groups = {"triplet": {}, "control": {}}
    for row in observations:
        group = groups[row["kind"]].setdefault(row["group"], {})
        key = row["mode"], row["readiness"]
        require(key not in group, "duplicate condition inside group")
        group[key] = row
    require(len(groups["triplet"]) == 24 and len(groups["control"]) == 8, "missing diagnostic group")
    triplets = list(groups["triplet"].values())
    controls = list(groups["control"].values())
    expected_triplet = {(mode, "legacy") for mode in "ACD"}
    expected_control = {(mode, scheme) for mode in "AD" for scheme in ("legacy", "fast")}
    require(all(set(group) == expected_triplet for group in triplets)
            and all(set(group) == expected_control for group in controls), "incomplete group")

    def compare(groups, left, right):
        stages = {}
        for stage in groups[0][left]["stages"]:
            deltas = [difference(group[left]["stages"][stage], group[right]["stages"][stage]) for group in groups]
            stages[stage] = interval_summary(deltas)
        first_byte = [group[left]["first_byte_ms"] - group[right]["first_byte_ms"] for group in groups]
        left_p95 = distribution([g[left]["first_byte_ms"] for g in groups])["p95"]
        right_p95 = distribution([g[right]["first_byte_ms"] for g in groups])["p95"]
        return {"first_byte_difference_ms": distribution(first_byte), "stage_differences_ms": stages,
                "marginal_first_byte_p95_difference_ms":left_p95-right_p95,
                "marginal_first_byte_p95_ratio":left_p95/right_p95}

    def conditions(groups, keys):
        output = {}
        for key in sorted(keys):
            rows = [group[key] for group in groups]
            output["-".join(key)] = {"first_byte_ms": distribution([row["first_byte_ms"] for row in rows]),
                "stage_ms": {stage: interval_summary([r["stages"][stage] for r in rows]) for stage in rows[0]["stages"]}}
            if all("poll_count" in r for r in rows):
                counts = [r["poll_count"] for r in rows]
                output["-".join(key)]["observer"] = {"passes":distribution(counts),
                    **{k:{"mean_ms":sum(r["stages"][k][0] for r in rows)/len(rows),
                          "sum_ms":sum(r["stages"][k][0] for r in rows)} for k in ("cli_wall","cli_child_cpu","poll_sleep")}}
        return output

    interactions = []
    stage_interactions = {k: [] for k in controls[0]["D","legacy"]["stages"]}
    for group in controls:
        deltas = {scheme: group["D", scheme]["first_byte_ms"] - group["A", scheme]["first_byte_ms"]
                  for scheme in ("legacy", "fast")}
        interactions.append(deltas["legacy"] - deltas["fast"])
        for stage, samples in stage_interactions.items():
            deltas = {scheme:difference(group["D",scheme]["stages"][stage], group["A",scheme]["stages"][stage])
                      for scheme in ("legacy", "fast")}
            samples.append(difference(deltas["legacy"], deltas["fast"]))
    return {
        "triplets": {"conditions": conditions(triplets, expected_triplet),
                     "paired": {f"{left}_minus_{right}": compare(triplets, (left, "legacy"), (right, "legacy"))
                                for left, right in (("C", "A"), ("D", "C"), ("D", "A"))}},
        "controls": {"conditions": conditions(controls, expected_control),
                     "D_minus_A": {scheme: compare(controls, ("D", scheme), ("A", scheme)) for scheme in ("legacy", "fast")},
                     "legacy_minus_fast": {mode: compare(controls, (mode, "legacy"), (mode, "fast")) for mode in "AD"},
                     "gap_reduction_ms": distribution(interactions), "group_gap_reductions_ms": interactions,
                     "stage_gap_reductions_ms": {k:interval_summary(v) for k,v in stage_interactions.items()},
                     "positive_groups": sum(value > 0 for value in interactions)},
    }


def attribution(blocks, rules, margin):
    macro = ("start_to_bilateral_visibility", "bilateral_visibility_to_detection", "detection_to_first_byte")
    signed, separated, legacy, residual = {}, {}, {}, {}
    for b, block in blocks.items():
        control = block["controls"]
        signed[b] = control["gap_reduction_ms"]["p50"] > margin and control["positive_groups"] >= rules["required_positive_groups"]
        stage = control["stage_gap_reductions_ms"]
        separated[b] = [key for key in macro if stage[key]["lower"]["p50"] > margin
            and all(stage[key]["lower"]["p50"] > stage[other]["upper"]["p50"] + margin for other in macro if other != key)]
        legacy[b] = {key:[block["triplets"]["paired"]["D_minus_A"]["stage_differences_ms"][key][s]["p50"]
                          for s in ("lower", "upper")] for key in macro}
        residual[b] = {key:[control["D_minus_A"]["fast"]["stage_differences_ms"][key][s]["p50"]
                            for s in ("lower", "upper")] for key in macro}
    localized = set(macro).intersection(*(set(rows) for rows in separated.values())) if all(signed.values()) else set()
    stage = next(iter(localized)) if len(localized) == 1 else None
    front = "tcp_ack_to_clienthello_start"
    competitors = ("start_to_tcp_ack", "clienthello_start_to_serverhello", "serverhello_to_local_peer_admission",
                   "local_peer_admission_to_detection", "detection_to_first_byte")
    wire = {}
    for b, block in blocks.items():
        bounds = {}
        selected = {}
        for pair in ("C_minus_A", "D_minus_A", "D_minus_C"):
            obs = block["triplets"]["paired"][pair]["stage_differences_ms"]
            bounds[pair] = {k:[obs[k][side]["p50"] for side in ("lower", "upper")] for k in (front, *competitors)}
            low, high = bounds[pair][front]
            selected[pair] = low > margin and all(low > bounds[pair][other][1] + margin for other in competitors)
        wire[b] = {"paired_stage_median_bounds_ms":bounds, "pre_ClientHello_separates":selected,
                   "D_minus_C_within_margin":all(abs(n) <= margin for n in bounds["D_minus_C"][front])}
    localized_wire = all(v["pre_ClientHello_separates"]["C_minus_A"] and v["pre_ClientHello_separates"]["D_minus_A"]
                         and v["D_minus_C_within_margin"] for v in wire.values())
    return {"decision":"observer_effect" if all(signed.values()) else "inconclusive",
            "differential_polling_effect":signed, "localized_interaction_stage":stage,
            "descriptive_wire_localization":{"interval":front if localized_wire else None, "replicates":wire,
                    "scope":"Server-side veth timestamp of client TCP ACK to the beginning of the first observed ClientHello. "
                    "The C-A and D-A comparisons change both binary and TLS configuration. They do not isolate an operation "
                    "inside the client or separate build differences from enabling ECH."},
            "stage_candidates_by_block":separated, "legacy_D_minus_A_macro_stage_ms":legacy,
            "fast_D_minus_A_macro_stage_ms":residual, "effective_margin_ms":margin,
            "admission_basis":"The socket-bound PeerConnAdded subscriber log and confirmed CLI snapshot bound local "
                "connection admission from above. Global visibility may follow that log. The bilateral visibility interval "
                "uses only the TLS lower bound, authoritative empty CLI start and first positive CLI completion per endpoint.",
            "stage_limits":{"global_peer_publication":"not timestamped; joint endpoint visibility interval reported",
                            "TUN_readiness":"routes confirmed after detection; actual delivery proved by both payload hashes",
                            "tls_complete_A":"no direct source timestamp",
                            "upgrade_and_D_flush":"no direct source timestamp; bounded by TLS, registered buffer selection and subsequent admitted session"}}


def calibration_report(rows, archive_hash):
    cells = {}
    for row in rows:
        if row["mode"] != "C":
            key = row["mode"], row["readiness"], row["group"]
            values = cells.setdefault(key, {})
            require(row["instrumented"] not in values, "duplicate calibration cell")
            values[row["instrumented"]] = row["first_byte_ms"]
    require(len(cells) == 8 and all(set(pair) == {True, False} for pair in cells.values()), "incomplete calibration")
    medians = {f"{m}-{p}": median(cells[m,p,g][True] - cells[m,p,g][False] for g in (1, 2))
               for m in "AD" for p in ("legacy", "fast")}
    wall = max(row["clock_alignment_ms"] for row in rows)
    work = distribution([row["observer_ms"] for row in rows if row["instrumented"]])["p95"]
    estimate = max(wall, work, *map(abs, medians.values()))
    return {"preflight_archive_sha256": archive_hash, "wall_alignment_ms":wall, "observer_p95_ms":work,
            "paired_instrument_medians_ms":medians, "precision_ms":estimate, "effective_margin_ms":max(10,2*estimate)}


def verify_raw(root, previous):
    reg = budget.read(root / "registration.json")
    reg_sha = budget.file_digest(root / "registration.json")
    verify_inputs(root, reg, previous)
    blocks, boots = {}, {}
    with budget.evidence_directory(root) as raw:
        manifest = budget.read(raw / "manifest.json")
        budget.verify_files(raw, manifest["sha256"])
        require(manifest["registration_sha256"] == reg_sha == budget.file_digest(raw / "registration.json"),
                "archived registration differs from preregistration")
        for b, slots in reg["schedule"].items():
            path = raw / b / "evidence"
            boots[b] = diag.verify_meta(path, reg, b, reg_sha)
            diag.verify_storage(path, reg)
            diag.verify_public(path, reg["materials"][b])
            require(set(s["id"] for s in slots) == {p.name for p in (path / "slots").iterdir()}, "missing or extra slot")
            rows, identity = [], {}
            for slot in slots:
                try:
                    summary = slot_report(path / "slots" / slot["id"], slot, reg)
                except (KeyError, ValueError, OSError) as exc:
                    raise ValueError(f"{slot['id']}: {exc}") from exc
                rows.append(summary)
                group = slot["kind"], slot["group"]
                dns = identity.setdefault(group, summary["dns_order"])
                require(dns == summary["dns_order"], "DNS order changed within group")
            require(len({r["tls"]["cipher_suite"] for r in rows}) == 1, "TLS cipher changed inside block")
            blocks[b] = rows
    require(len(set(boots.values())) == len(boots), "reused diagnostic VM boot")
    return reg, {"registration_sha256":reg_sha, "archive_sha256":budget.file_digest(root / "raw.tar.gz"),
                 "boot_ids":boots, "slots_verified":sum(map(len,blocks.values()))}, blocks


def verify_archive(root):
    previous = historical_report()
    reg, summary, slots = verify_raw(root, previous)
    if reg["preflight"]:
        require(reg["precision"] is None, "preflight was tuned to its own outcome")
        return {**summary, "decision":"calibration", "calibration":calibration_report(slots["block1"], summary["archive_sha256"])}
    pre = root / "preflight-01"
    pre_reg, pre_summary, pre_slots = verify_raw(pre, previous)
    precision = calibration_report(pre_slots["block1"], pre_summary["archive_sha256"])
    require(pre_reg["preflight"] and reg["precision"] == precision and set(summary["boot_ids"].values()).isdisjoint(
            pre_summary["boot_ids"].values()), "calibration differs from registration or reused VM")
    blocks = {b:block_analysis(rows) for b,rows in slots.items()}
    inference = attribution(blocks,reg["analysis_rules"],precision["effective_margin_ms"])
    return {**summary, "calibration":precision, "historical":previous, "blocks":blocks, "observations":slots,
            **inference}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--write-result", action="store_true")
    args = parser.parse_args()
    result = verify_archive(args.evidence)
    path = args.evidence / "result.json"
    if args.write_result:
        budget.cost.write(path, result)
    elif path.exists():
        require(budget.read(path) == json.loads(json.dumps(result)), "published first-byte result differs")
    print(json.dumps(result, indent=2, sort_keys=True))
