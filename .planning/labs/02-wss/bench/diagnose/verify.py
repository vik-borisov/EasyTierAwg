#!/usr/bin/env python3
"""Recalculate the registered clean-link WSS diagnosis from guest observations."""

import argparse
from collections import Counter, defaultdict
from functools import lru_cache
import hashlib
import ipaddress
import itertools
import json
from pathlib import Path
import re
import statistics
import ssl
import subprocess
import sys

HERE = Path(__file__).resolve().parent
WSS = HERE.parents[1]
SPIKES = WSS.parents[1] / "spikes"
sys.path.insert(0, str(HERE.parent))
import clean_cost

sys.path.insert(0, str(WSS.parent / "01-dpi"))
from check import evidence_directory, file_digest, read, require, verify_files

sys.path.insert(0, str(SPIKES / "002-wss-https-edge"))
import tls_capture as tls

BLOCKS = ("block1", "block2")
SIZES = clean_cost.clean_verify.SIZES
MODES = {
    "A": {"build": "main", "client_ech": False, "server_ech": False},
    "B": {"build": "candidate", "client_ech": False, "server_ech": False},
    "C": {"build": "candidate", "client_ech": True, "server_ech": True},
}
PAIRS = (("B", "A"), ("C", "B"))
SLOT_KEYS = ("id", "block", "kind", "workload", "group", "order", "mode", "position")
HASH = re.compile(r"[0-9a-f]{64}")
ATTEMPT_01 = "5f0c02b7837b5ba0d403d714fe3f3c5b032e2e5a6fef215cea3eb869d5c8db10"
payload_hash = lru_cache(maxsize=16)(clean_cost.clean_verify.payload_hash)


def verify_schedule(registration):
    require(registration["schema"] == 1 and registration["vcpus"] == 4 and registration["mtu"] == 1280
            and registration["sizes"] == SIZES and registration["diagnostic_threshold"] == 0.95,
            "unexpected diagnostic configuration")
    require(registration["modes"] == MODES, "registration mixes build or ECH modes")
    require(set(registration["seeds"]) == set(BLOCKS) and len(set(registration["seeds"].values())) == 2,
            "expected two distinct block seeds")
    schedule = registration["schedule"]
    require(set(schedule) == set(BLOCKS), "missing or extra block")
    all_ids = set()
    permutations = {"".join(p) for p in itertools.permutations(MODES)}
    for block, slots in schedule.items():
        counts = defaultdict(Counter)
        groups = set()
        require(len(slots) == 48, f"{block}: missing or extra slot")
        for start in range(0, len(slots), 3):
            triplet = slots[start:start + 3]
            head = triplet[0]
            key = (head["kind"], head["workload"], head["group"])
            order = "".join(s["mode"] for s in triplet)
            require(key not in groups and order in permutations, f"{block}: repeated or incomplete triplet")
            groups.add(key)
            counts[key[:2]][order] += 1
            for position, slot in enumerate(triplet, 1):
                require(slot["block"] == block and slot["position"] == position and slot["order"] == order
                        and (slot["kind"], slot["workload"], slot["group"]) == key, "triplet identity mismatch")
                name = slot["id"]
                require(isinstance(name, str) and re.fullmatch(r"[a-zA-Z0-9_-]+", name)
                        and name not in all_ids, f"invalid or repeated slot {name!r}")
                all_ids.add(name)
        expected = {(kind, load): Counter(permutations if kind == "timing" else ("ABC", "CBA"))
                    for kind in ("timing", "profile") for load in SIZES}
        require(counts == expected, f"{block}: unbalanced slot order or missing workload")


def server_parameters(path, socket_pair):
    """Read the selected ServerHello directly on the delivering server-to-client TCP tuple."""
    server, client = socket_pair
    stream = tls.TcpStream()
    for frame in tls.pcap_packets(path):
        packet = tls.tcp_packet(frame)
        if not packet:
            continue
        sender, target, sequence, flags, payload, length = packet
        if (tls.endpoint_text(sender), tls.endpoint_text(target)) != (server, client):
            continue
        syn = bool(flags & 2)
        require(not syn or stream.syn_sequence in (None, sequence), "ambiguous TCP tuple reuse")
        stream.add(sequence, syn, payload, length)
    require(stream.syn_sequence is not None, "missing SYN from delivering TCP server")
    data = stream.contiguous_prefix()
    require(len(data) >= 9 and data[:2] == b"\x16\x03" and data[5] == 2, "missing ServerHello on delivered socket")
    size = int.from_bytes(data[6:9], "big")
    record_length = int.from_bytes(data[3:5], "big")
    require(4 + size <= record_length and 9 + size <= len(data), "incomplete initial ServerHello")
    body = data[9:9 + size]
    hello = tls.decode_hello(body, 2)
    require(hello["negotiated_version"] == "TLS1.3" and not hello["hello_retry_request"],
            "no selected TLS 1.3 ServerHello")
    fields = tls.TlsFields(body)
    fields.take(34)
    fields.vector(1)
    cipher = fields.number(2)
    require(cipher in range(0x1301, 0x1306), "unexpected TLS 1.3 cipher suite")
    return {"version": hello["negotiated_version"], "cipher_suite": f"0x{cipher:04x}"}


def distribution(values):
    if not values:
        return {"n": 0}
    return {"n": len(values), "min": min(values), "median": statistics.median(values), "max": max(values)}


def compare_triplets(measurements):
    """Pair within adjacent registered triplets; never compare independent medians."""
    complete = [group for group in measurements if set(group) == set(MODES)]
    ratios = {}
    for numerator, denominator in PAIRS:
        name = f"{numerator}/{denominator}"
        metrics = {}
        for metric in ("goodput_mbps", "admission_ms", "transfer_ms"):
            paired = [group[numerator][metric] / group[denominator][metric] for group in complete]
            metrics[metric] = {"paired": paired, **distribution(paired)}
        ratios[name] = metrics
    return {"complete_triplets": len(complete), "registered_triplets": len(measurements), "ratios": ratios}


def verify_delivery(row, slot, seed):
    require(all(row[k] == slot[k] for k in SLOT_KEYS) and row["trial"] == slot["group"]
            and row["build"] == MODES[slot["mode"]]["build"] and row["condition"] == "clean",
            "trial does not match registered slot")
    load = slot["workload"]
    require(len(row["dns"]["order"]) == 2 and set(row["dns"]["order"]) == clean_cost.clean_verify.ADDRESSES,
            "unexpected resolver order")
    hashes = {side: payload_hash(seed, load, side) for side in ("client", "server")}
    first_ms, goodput, wire = clean_cost.clean_verify.sample(row, SIZES[load], hashes)
    start, admitted = row["start_ns"], row["admitted_ns"]
    before, after = row["transfer_start_ns"], row["transfer_end_ns"]
    first = row["a_to_b"]["first_byte_ns"]
    last = row["b_to_a"]["last_byte_ns"]
    require(start < admitted <= before <= first < last <= after, "admission or transfer timestamps disagree")
    return {"goodput_mbps": goodput, "admission_ms": (admitted - start) / 1e6,
            "transfer_ms": (last - first) / 1e6, "first_byte_ms": first_ms, "wire_bytes": wire}


def verify_events(path, role, socket_pair, active):
    server, client = socket_pair
    expected_socket = (client, server) if role == "client" else (server, client)
    events = [clean_cost.event_fields(line) for line in path.read_text().splitlines() if "wss_ech=" in line]
    if not active:
        require(not any(event.get("wss_ech") == "accepted" for event in events), f"{role}: unexpected ECH acceptance")
        return
    matches = [event for event in events if (event.get("local_addr"), event.get("peer_addr")) == expected_socket]
    require(matches and all(event.get("wss_ech") == "accepted" and event.get("role") == role
                            and event.get("inner_name") == clean_cost.INNER for event in matches),
            f"{role}: missing ECH acceptance on the delivered socket")


def select_segments(reports, threshold):
    found = []
    for load in SIZES:
        for numerator, denominator in PAIRS:
            pair = f"{numerator}/{denominator}"
            values = [reports[block][load]["ratios"][pair]["goodput_mbps"] for block in BLOCKS]
            if all(item["n"] == 6 and item["median"] <= threshold for item in values):
                found.append({"workload": load, "pair": pair, "median_by_block":
                              {block: item["median"] for block, item in zip(BLOCKS, values)}})
    return found


def verify_inputs(registration, reg_hash, evidence):
    import host
    verify_schedule(registration)
    historical = read(WSS / "evidence/cost-clean/registration.json")
    candidate = read(WSS / "build.json")
    clean_cost.check_builds(registration["builds"], candidate, historical["accepted_core_sha256"])
    require(registration["base_sha256"] == historical["base_sha256"]
            and registration["prior_cost_sha256"] == file_digest(WSS / "evidence/cost-clean/result.json"),
            "unexpected historical reference")
    expected = {"external_nic": False, "strict": True, "peer_pin": True, "tun": "dpitun", "inner_name": clean_cost.INNER,
                "outer_name": clean_cost.OUTER, "minimum_scratch_bytes": clean_cost.SCRATCH_MIN_BYTES}
    require(all(registration[k] == v for k, v in expected.items()), "unexpected clean-link or trust settings")
    snapshot = read(evidence / "source-snapshot.json") if reg_hash == ATTEMPT_01 else None
    for key, sources in (("guest_scripts_sha256", host.GUEST), ("host_scripts_sha256", host.HOST)):
        if snapshot is None:
            require(registration[key] == {name: file_digest(path) for name, path in sources.items()},
                    f"registered {key} differ from measurement scripts")
        else:
            revision = snapshot["git_revision"]
            require(re.fullmatch(r"[a-f0-9]{40}", revision) and set(snapshot["sources"][key]) == set(registration[key]),
                    "invalid historical source index")
            for name, source in snapshot["sources"][key].items():
                relative = sources[name].relative_to(WSS.parents[2]).as_posix()
                require(source["path"] == relative, "unexpected historical source path")
                data = subprocess.check_output(["git", "cat-file", "blob", f"{revision}:{relative}"], cwd=WSS.parents[2])
                require(hashlib.sha256(data).hexdigest() == source["sha256"] == registration[key][name],
                        f"historical script hash mismatch: {name}")
    for block in BLOCKS:
        require(registration["schedule"][block] == host.schedule(block) and registration["seeds"][block] == host.BLOCKS[block],
                f"{block}: schedule differs from registered seed")
    identities = registration["materials"]
    require(set(identities) == set(BLOCKS) and all(identities["block1"][k] != identities["block2"][k]
            for k in ("ca.pem", "leaf.pem", "noise-public", "ech-config.bin", "ech-config-list.bin")),
            "reused block credentials")


def verify_public(evidence, materials):
    public = evidence / "public"
    expected = {"ca.pem", "leaf.pem", "noise-public", "ech-config.bin", "ech-config-list.bin"}
    require(set(materials) == expected and {p.name for p in public.iterdir()} == expected,
            "wrong public credential inventory")
    require(all(file_digest(public / name) == digest for name, digest in materials.items()),
            "block public identity changed")
    result = subprocess.run(["openssl", "verify", "-no_check_time", "-purpose", "sslserver",
                             "-CAfile", str(public / "ca.pem"), "-verify_hostname", clean_cost.INNER,
                             str(public / "leaf.pem")], capture_output=True, text=True)
    require(result.returncode == 0, f"invalid public WSS certificate: {result.stderr.strip()}")
    config = (public / "ech-config.bin").read_bytes()
    require((public / "ech-config-list.bin").read_bytes() == len(config).to_bytes(2, "big") + config
            and config.startswith(b"\xfe\x0d") and len(config) == int.from_bytes(config[2:4], "big") + 4
            and config.endswith(bytes([len(clean_cost.OUTER)]) + clean_cost.OUTER.encode() + b"\0\0"),
            "invalid public ECH material")


def verify_storage(evidence, registration):
    fs_type, block_size, blocks, free = (evidence / "workload-storage.txt").read_text().split()
    block_size, blocks, free = map(int, (block_size, blocks, free))
    require(fs_type == "tmpfs" and block_size > 0 and blocks >= free > 0
            and block_size * free >= registration["minimum_scratch_bytes"], "insufficient workload tmpfs")
    return block_size * free


def verify_meta(evidence, registration, block, reg_hash):
    meta = read(evidence / "meta.json")
    require(meta["block"] == block and meta["registration_sha256"] == reg_hash
            and meta["vcpus"] == registration["vcpus"] and meta["initial_interfaces"] == ["lo"]
            and meta["tmpdir"] == clean_cost.SCRATCH and meta["scratch_free_bytes"] >= registration["minimum_scratch_bytes"]
            and meta["executables"] == {k: v["executables"] for k, v in registration["builds"].items()}
            and meta["materials"] == registration["materials"][block]
            and meta["guest_scripts_sha256"] == registration["guest_scripts_sha256"], f"{block}: guest inputs changed")
    require(re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", meta["boot_id"]), "invalid VM boot ID")
    clean_cost.clean_verify.check_preflight(evidence)
    cert = (evidence / "public/leaf.pem").read_text()
    leaf = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest()
    require(all(p["cert_der_sha256"] == leaf for p in read(evidence / "endpoint-preflight.json")["probes"]),
            "strict preflight observed a different leaf")
    return meta["boot_id"]


def verify_processes(folder, slot, registration, row):
    processes = read(folder / "processes.json")
    require(set(processes) == {"client", "server"}, "missing peer proof")
    build = MODES[slot["mode"]]["build"]
    expected_core = registration["builds"][build]["executables"]["easytier-core"]
    material = registration["materials"][slot["block"]]
    client, server = processes["client"], processes["server"]
    require(client["pid"] != server["pid"] and client["netns_inode"] != server["netns_inode"],
            "process or network namespace reused across peers")
    require(client["network_secret_sha256"] == server["network_secret_sha256"]
            and HASH.fullmatch(client["network_secret_sha256"]), "different network identity")
    require(client["ca_sha256"] == material["ca.pem"] and server["leaf_sha256"] == material["leaf.pem"],
            "WSS trust inputs changed")
    require(client["peers"] == ["wss://dpi-edge.test:4433/peer#easytier-tls=verify"]
            and "wss://0.0.0.0:4433/peer" in server["listeners"], "unexpected native WSS configuration")
    for role, proof in processes.items():
        require(type(proof["pid"]) is int and proof["pid"] > 0 and proof["samefile"] is True
                and proof["sha256"] == expected_core and Path(proof["exe"]).name == f"{build}-core",
                f"{role}: core identity differs")
        require(proof["secure_mode"] is True and proof["flags"]["enable_encryption"] is True
                and proof["flags"]["mtu"] == registration["mtu"] and proof["flags"]["dev_name"] == registration["tun"]
                and proof["flags"]["no_tun"] is False
                and 0 < proof["namespace_inode"] == proof["netns_inode"] and proof["pin_sha256"] == material["noise-public"],
                f"{role}: peer admission or pin changed")
        active = MODES[slot["mode"]][role + "_ech"]
        keys = ["EASYTIER_LAB_WSS_ECH_CONFIG"] if role == "client" else [
            "EASYTIER_WSS_ECH_SERVER_CONFIG", "EASYTIER_WSS_ECH_SERVER_KEY"]
        config = "ech-config-list.bin" if role == "client" else "ech-config.bin"
        require(proof["env_names"] == (keys if active else []) and
                proof["ech_config_sha256"] == (material[config] if active else None), f"{role}: wrong ECH mode")
        verify_events(folder / (role + ".log"), role, row["dial"]["server_socket"], active)
    return processes


def proc_fields(snapshot):
    stat = snapshot["stat_raw"]
    fields = stat[stat.rindex(")") + 2:].split()
    io = {key: int(value) for key, value in (line.split(":") for line in snapshot["io_raw"].splitlines())}
    actual = {"utime": int(fields[11]), "stime": int(fields[12]), "starttime": int(fields[19]),
              "syscr": io["syscr"], "syscw": io["syscw"]}
    require(int(stat.split(" ", 1)[0]) == snapshot["pid"] and all(snapshot[k] == v for k, v in actual.items()),
            "profile counters differ from raw /proc")
    return actual


def trace_counts(trace, socket):
    require(trace["pid"] == socket["pid"] and trace["fd"] == socket["fd"], "trace attached to a different process/FD")
    if not trace["available"]:
        require(trace.get("error"), "missing trace-unavailable reason")
        return None, trace["error"]
    tids = trace["tids"]
    if sorted(tids) != sorted(trace["tids_after"]):
        return None, "task set changed during transfer"
    counts = {}
    operations = {"read", "write", "readv", "writev", "sendto", "sendmsg", "recvfrom", "recvmsg"}
    require(set(trace["histograms"]) == operations and tids and trace["pid"] in tids,
            "missing per-socket syscall histogram or process thread")
    for operation, histogram in trace["histograms"].items():
        raw = histogram["raw"]
        counts_seen = re.findall(r"^\s*Hits:\s*(\d+)\s*$", raw, re.M)
        dropped = re.findall(r"^\s*Dropped:\s*(\d+)\s*$", raw, re.M)
        require(len(counts_seen) == len(dropped) == 1 and int(counts_seen[0]) == histogram["hits"],
                f"{operation}: invalid raw histogram")
        if int(dropped[0]) != 0:
            return None, "kernel reported dropped histogram entries"
        # A filter may span several TIDs. The kernel prints one bucket per (TID,fd).
        entries = re.findall(r"\{\s*common_pid:\s*(\d+),\s*fd:\s*(\d+)\s*\}\s*hitcount:\s*(\d+)", raw)
        require(all(int(tid) in tids and int(fd) == socket["fd"] for tid, fd, _ in entries)
                and sum(int(n) for _, _, n in entries) == histogram["hits"], "wrong per-socket histogram bucket")
        counts[operation] = histogram["hits"]
    if not any(counts.values()):
        return None, "no traced operations for this delivered socket"
    return counts, None


def verify_profile(profile, processes, row, size):
    ticks = profile["clock_ticks"]
    require(type(ticks) is int and ticks > 0, "invalid CPU clock tick")
    result = {}
    gib = 2 * size / (1024 ** 3)
    for role, proof in processes.items():
        before, after = profile["before"][role], profile["after"][role]
        socket = profile["socket"][role]
        local, remote = row["dial"]["server_socket"]
        if role == "client":
            local, remote = remote, local
        require(socket["pid"] == proof["pid"] == before["pid"] == after["pid"]
                and socket["local"] == local and socket["remote"] == remote and socket["fd"] >= 0
                and re.fullmatch(r"socket:\[\d+\]", socket["fd_link"]), "profile socket identity mismatch")
        verify_kernel_socket(socket)
        left, right = proc_fields(before), proc_fields(after)
        require(left["starttime"] == right["starttime"] and before["mono_ns"] <= row["transfer_start_ns"]
                < row["transfer_end_ns"] <= after["mono_ns"], "wrong profiling interval or reused PID")
        deltas = {key: right[key] - left[key] for key in ("utime", "stime", "syscr", "syscw")}
        require(all(v >= 0 for v in deltas.values()), "negative process counter difference")
        counts, error = trace_counts(profile["trace"][role], socket)
        result[role] = {"cpu_seconds_per_delivered_gib": (deltas["utime"] + deltas["stime"]) / ticks / gib,
                        "deltas": deltas, "clock_ticks": ticks, "socket_ops": counts, "trace_limitation": error}
    return result


def verify_kernel_socket(socket):
    """Decode the little-endian Linux /proc/net address fields independently."""
    table = socket["proc_table"]
    fields = socket["proc_tcp_raw"].split()
    require(table in ("tcp", "tcp6") and len(fields) >= 10 and fields[3] == "01" and
            f"socket:[{fields[9]}]" == socket["fd_link"], "profile kernel socket inode/state mismatch")
    size = 4 if table == "tcp" else 16
    for field, key in zip(fields[1:3], ("local", "remote")):
        address, port = field.split(":")
        require(len(address) == size * 2 and len(port) == 4, "invalid /proc socket endpoint width")
        raw = b"".join(int(address[i:i + 8], 16).to_bytes(4, "little") for i in range(0, len(address), 8))
        ip = ipaddress.ip_address(raw)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        require(f"{ip}:{int(port, 16)}" == socket[key], "profile kernel socket endpoint differs")


def verify_slot(folder, slot, registration, evidence, historical=False):
    row = read(folder / "row.json")
    require(all(row[k] == slot[k] for k in SLOT_KEYS) and type(row["ok"]) is bool, "row/slot identity mismatch")
    require((folder / "profile.json").exists() == (slot["kind"] == "profile"), "profile and timing slots mixed")
    identifying = {k: slot[k] for k in SLOT_KEYS}
    if not row["ok"]:
        require(row.get("stage") != "complete", "completed delivery mislabeled as failed")
        return {**identifying, "ok": False, "stage": row["stage"], "error": row.get("error")}
    value = verify_delivery(row, slot, registration["seeds"][slot["block"]])
    processes = verify_processes(folder, slot, registration, row)
    pcap = folder / "serverhello.pcap"
    if historical and pcap.stat().st_size == 24:
        capture_log = (folder / "tcpdump.log").read_text()
        require(re.search(r"^0 packets captured$", capture_log, re.M)
                and re.search(r"^[1-9]\d* packets received by filter$", capture_log, re.M)
                and not list(tls.pcap_packets(pcap)), "missing capture without matching tcpdump counters")
        return {**identifying, "ok": False, "stage": "tls-observation", "delivery_verified": True,
                "error": "Delivering tuple had no captured ServerHello."}
    cipher = server_parameters(pcap, row["dial"]["server_socket"])
    result = {**identifying, **value, "ok": True, "tls": cipher, "dns_order": row["dns"]["order"]}
    if slot["kind"] == "profile":
        result["profile"] = verify_profile(read(folder / "profile.json"), processes, row, SIZES[slot["workload"]])
    return result


def attribute(segments, profiles, other_limits):
    """Localize an actionable socket operation only if independent profiling supports it."""
    if other_limits:
        return None, []
    operations = {"send": ("write", "writev", "sendto", "sendmsg"), "receive": ("read", "readv", "recvfrom", "recvmsg")}
    outcomes = defaultdict(list)
    profiles_by_group = defaultdict(dict)
    for row in profiles:
        profiles_by_group[row["block"], row["workload"], row["group"]][row["mode"]] = row
    for segment in segments:
        if segment["pair"] != "C/B":
            # A/B swaps build inputs; a server-only TLS-wrapper diagnosis cannot explain it.
            continue
        load = segment["workload"]
        for direction, names in operations.items():
            comparisons = []
            for block in BLOCKS:
                for group_no in (1, 2):
                    group = profiles_by_group[block, load, group_no]
                    if set(group) != set(MODES):
                        continue
                    b, c = (group[m]["profile"]["server"] for m in "BC")
                    if b["socket_ops"] is None or c["socket_ops"] is None:
                        continue
                    calls = [sum(report["socket_ops"][k] for k in names) for report in (b, c)]
                    if (calls[0] > 0 and calls[1] > calls[0]
                            and c["cpu_seconds_per_delivered_gib"] > b["cpu_seconds_per_delivered_gib"]
                            and group["C"]["goodput_mbps"] < group["B"]["goodput_mbps"]):
                        comparisons.append({"block": block, "group": group_no, "B": group["B"]["id"],
                                            "C": group["C"]["id"], "B_calls": calls[0], "C_calls": calls[1]})
            if len(comparisons) == 4:
                outcomes[direction].append({"workload": load, "profile_pairs": comparisons})
    if len(outcomes) == 1:
        direction, evidence = next(iter(outcomes.items()))
        return {"pair": "C/B", "code_path": "upgrade_ech_accepted > server.accept > tokio_boring::SslStream",
                "source": "server/integration.patch", "role": "server", "operation": direction,
                "effect": "More socket syscall entries and greater process CPU per delivered GiB after admission",
                "profiles": evidence}, [
                    "C/B changes both ECH and the server TLS backend. Socket counters localize I/O without distinguishing individual TLS internals or explaining A/B."]
    if len(outcomes) > 1:
        return None, ["Both receive and send entry counts rise on the admitted server socket. Entry counts omit "
                      "return lengths and statuses, so these profiles cannot single out a change to the read or write path."]
    reason = ("The profiles do not isolate one server socket operation with increased counts, CPU per GiB and "
              "lower admitted-transfer throughput in both profile orders of both blocks.")
    if any(row["profile"][role]["socket_ops"] is None for row in profiles for role in ("client", "server")):
        reason += " Some per-socket operation counters were unavailable; process-wide counters cannot localize a code path."
    return None, [reason]


def verify_raw(raw, registration, reg_hash):
    manifest = read(raw / "manifest.json")
    verify_files(raw, manifest["sha256"])
    require(manifest["registration_sha256"] == reg_hash == file_digest(raw / "registration.json")
            and read(raw / "registration.json") == registration, "archived registration changed")
    reports = {}
    observations = []
    profiles = []
    failed = []
    ciphers = set()
    storage = {}
    boots = []
    for block in BLOCKS:
        evidence = raw / block / "evidence"
        schedule = registration["schedule"][block]
        require({p.name for p in (evidence / "slots").iterdir()} == {s["id"] for s in schedule},
                f"{block}: missing or extra slot directory")
        verify_public(evidence, registration["materials"][block])
        storage[block] = verify_storage(evidence, registration)
        boots.append(verify_meta(evidence, registration, block, reg_hash))
        by_load = defaultdict(list)
        for i in range(0, len(schedule), 3):
            triplet = schedule[i:i + 3]
            group = {}
            orders = set()
            for slot in triplet:
                folder = evidence / "slots" / slot["id"]
                try:
                    value = verify_slot(folder, slot, registration, evidence, historical=reg_hash == ATTEMPT_01)
                except (ValueError, KeyError, TypeError, OSError, IndexError) as error:
                    raise ValueError(f"{slot['id']}: {error}") from error
                if not value["ok"]:
                    failed.append(value)
                    continue
                ciphers.add(value["tls"]["cipher_suite"])
                orders.add(tuple(value["dns_order"]))
                if slot["kind"] == "timing":
                    observations.append(value)
                    group[slot["mode"]] = value
                else:
                    profiles.append(value)
            require(len(orders) <= 1, "resolver order changed within triplet")
            if triplet[0]["kind"] == "timing":
                by_load[triplet[0]["workload"]].append(group)
        reports[block] = {load: compare_triplets(by_load[load]) for load in SIZES}
    require(len(set(boots)) == len(BLOCKS), "blocks share a VM boot")
    segments = select_segments(reports, registration["diagnostic_threshold"])
    limitations = []
    if failed:
        limitations.append("One or more registered slots failed.")
    if len(ciphers) != 1:
        limitations.append("The delivered sockets do not share one negotiated TLS cipher suite.")
    if not segments:
        limitations.append("Neither paired loss repeats at the registered threshold in both blocks at one size.")
    target, reasons = attribute(segments, profiles, limitations)
    return {"scope": "native clean WSS performance", "decision": "identified" if target else "inconclusive",
            "target": target, "limitations": limitations + reasons,
            "registration_sha256": reg_hash, "source": "raw.tar.gz", "record_path": "<block>/evidence/slots/<id>/",
            "threshold": registration["diagnostic_threshold"], "segments": segments, "blocks": reports,
            "timing_slots": observations, "profile_slots": profiles, "failed_slots": failed,
            "cipher_suites": sorted(ciphers), "free_tmpfs_before_bytes": storage}


def verify_archive(root):
    registration = read(root / "registration.json")
    reg_hash = file_digest(root / "registration.json")
    verify_inputs(registration, reg_hash, root)
    require((root / "raw.tar.gz").is_file(), "missing raw archive")
    with evidence_directory(root) as raw:
        report = verify_raw(raw, registration, reg_hash)
    report["archive_sha256"] = file_digest(root / "raw.tar.gz")
    if report["profile_slots"]:
        report["paired_profiles"] = paired_profiles(report["profile_slots"])
    return report


def paired_profiles(profiles):
    """Keep process CPU resolution explicit: differences remain defined when one count is zero."""
    groups = defaultdict(dict)
    for row in profiles:
        groups[row["block"], row["workload"], row["group"]][row["mode"]] = row
    result = []
    for (block, load, group), slots in sorted(groups.items()):
        if slots.keys() != MODES.keys():
            continue
        for numerator, denominator in PAIRS:
            pair = {"block": block, "workload": load, "group": group, "ratio": f"{numerator}/{denominator}",
                    "slot_ids": [slots[numerator]["id"], slots[denominator]["id"]]}
            for role in ("client", "server"):
                base, tested = (slots[m]["profile"][role] for m in (denominator, numerator))
                values = {"cpu_seconds_per_delivered_gib_delta": tested["cpu_seconds_per_delivered_gib"]
                          - base["cpu_seconds_per_delivered_gib"]}
                if all(value["socket_ops"] is not None for value in (base, tested)):
                    for direction, ops in (("send", ("write", "writev", "sendto", "sendmsg")),
                                            ("receive", ("read", "readv", "recvfrom", "recvmsg"))):
                        x, y = (sum(value["socket_ops"][k] for k in ops) for value in (base, tested))
                        values[direction + "_calls_delta"] = y - x
                        values[direction + "_calls_ratio"] = y / x if x else None
                pair[role] = values
            result.append(pair)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--write-result", action="store_true", help="publish the first verified result (exclusive create)")
    args = parser.parse_args()
    result = verify_archive(args.evidence)
    path = args.evidence / "result.json"
    if args.write_result:
        clean_cost.write(path, result)
    elif path.exists():
        require(read(path) == result, "published result differs from the independent recalculation")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
