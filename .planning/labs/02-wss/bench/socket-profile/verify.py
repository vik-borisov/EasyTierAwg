#!/usr/bin/env python3
"""Recalculate server socket syscall lengths and return values on the clean WSS fixture."""

import argparse
from collections import Counter, defaultdict
import gzip
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
WSS = HERE.parents[1]
spec = spec_from_file_location("wss_clean_diagnosis_verify", HERE.parent / "diagnose/verify.py")
diag = module_from_spec(spec)
spec.loader.exec_module(diag)
require = diag.require
read = diag.read

GIB = 1024 ** 3
EVENT = struct.Struct("<IB3xii")
NAMES = {1: "sendto", 2: "sendto", 3: "recvfrom", 4: "recvfrom"}
OLD_RESULT = "03762d15b22e90465ce0b6e379f0b4f34f61d1cf35e98b0aef3e1a2bb7359c62"


def outcome(direction, requested, returned):
    if returned == -11:
        return "eagain"
    if returned == -4:
        return "eintr"
    if returned < 0:
        return "other_error"
    if requested == 0:
        return "zero_request"
    if returned == 0:
        return "eof" if direction == "receive" else "zero_progress"
    return "positive_full" if returned == requested else "positive_short"


def quantile(counts, fraction):
    total = sum(counts.values())
    if not total:
        return None
    rank = (total * fraction + 99) // 100
    seen = 0
    for value, n in sorted(counts.items()):
        seen += n
        if seen >= rank:
            return value


def size_distribution(counter):
    limits = (0, 7, 31, 127, 511, 1500, 4096, 16384, 65536)
    buckets = Counter()
    for size, n in counter.items():
        start = 0
        label = "65537+"
        for end in limits:
            if size <= end:
                label = str(end) if start == end else f"{start}-{end}"
                break
            start = end + 1
        buckets[label] += n
    return dict(buckets)


def measurements(hist, direction, payload_bytes):
    """Only positive syscall returns contribute actual bytes. Every attempt contributes its request."""
    status = Counter()
    errors = Counter()
    requested_sizes = Counter()
    positive_sizes = Counter()
    calls = requested_bytes = actual_bytes = successful_calls = 0
    for (requested, returned), count in hist.items():
        require(type(requested) is int and requested >= 0 and type(returned) is int and -4095 <= returned <= requested
                and type(count) is int and count > 0, "impossible byte count or syscall return")
        status[outcome(direction, requested, returned)] += count
        requested_sizes[requested] += count
        calls += count
        requested_bytes += requested * count
        if returned > 0:
            actual_bytes += returned * count
            successful_calls += count
            positive_sizes[returned] += count
        elif returned < 0:
            errors[-returned] += count
    useful_gib = payload_bytes / GIB
    return {"calls": calls, "successful_calls": successful_calls, "requested_bytes": requested_bytes,
            "positive_bytes": actual_bytes, "outcomes": dict(sorted(status.items())),
            "errno_counts": {str(k): v for k, v in sorted(errors.items())},
            "calls_per_delivered_gib": calls / useful_gib,
            "positive_bytes_per_delivered_gib": actual_bytes / useful_gib,
            "positive_bytes_per_successful_call": actual_bytes / successful_calls if successful_calls else None,
            "request_bytes_p50": quantile(requested_sizes, 50), "request_bytes_p95": quantile(requested_sizes, 95),
            "positive_bytes_p50": quantile(positive_sizes, 50), "positive_bytes_p95": quantile(positive_sizes, 95),
            "requested_size_distribution_calls": size_distribution(requested_sizes),
            "positive_size_distribution_calls": size_distribution(positive_sizes),
            "most_frequent_pairs": [{"requested": request, "returned": ret, "count": n}
                                    for (request, ret), n in sorted(hist.items(), key=lambda p: (-p[1], p[0]))[:12]]}


def compare_calls(base, candidate, base_hist, candidate_hist, delta_name):
    extra = candidate["calls"] - base["calls"]
    categories = sorted(set(base["outcomes"]) | set(candidate["outcomes"]))
    delta = {key: candidate["outcomes"].get(key, 0) - base["outcomes"].get(key, 0) for key in categories}
    require(sum(delta.values()) == extra, "call-count differences do not reconcile")
    base_mean, candidate_mean = (row["positive_bytes_per_successful_call"] for row in (base, candidate))
    diff = candidate_hist.copy()
    diff.subtract(base_hist)
    common_changes = sorted(((k, v) for k, v in diff.items() if v), key=lambda p: (-abs(p[1]), p[0]))
    return {"extra_calls": extra, "outcome_deltas": delta,
            "largest_pair_count_changes": [{"requested": k[0], "returned": k[1], delta_name: v}
                                          for k, v in common_changes[:12]],
            "outcome_share_of_net_extra_calls": {k: v / extra for k, v in delta.items()} if extra > 0 else None,
            "calls_ratio": candidate["calls"] / base["calls"] if base["calls"] else None,
            "positive_bytes_ratio": candidate["positive_bytes"] / base["positive_bytes"] if base["positive_bytes"] else None,
            "successful_mean_bytes_ratio": candidate_mean / base_mean if base_mean and candidate_mean else None}


def paired_stream(path, tids, socket_fd):
    """Pair every event for a TID before selecting the proven FD, including other FDs."""
    pending = {}
    seen = Counter()
    hist = {"sendto": Counter(), "recvfrom": Counter()}
    all_pairs = Counter()
    with gzip.open(path, "rb") as stream:
        while chunk := stream.read(EVENT.size * 16384):
            require(len(chunk) % EVENT.size == 0, "truncated event record")
            for tid, event, fd_or_ret, length in EVENT.iter_unpack(chunk):
                if tid not in tids or event not in NAMES:
                    raise ValueError(f"unregistered TID or event: {tid}/{event}")
                seen[event] += 1
                if event in (1, 3):
                    if tid in pending or length < 0:
                        raise ValueError("unbalanced entry or invalid requested length")
                    pending[tid] = (event, fd_or_ret, length)
                    continue
                entry = pending.pop(tid, None)
                if entry is None or entry[0] + 1 != event or length != 0:
                    raise ValueError("unpaired or mismatched syscall return")
                _, fd, requested = entry
                if not -4095 <= fd_or_ret <= requested:
                    raise ValueError("impossible syscall return for the matching request")
                op = NAMES[event]
                all_pairs[op] += 1
                if fd == socket_fd:
                    hist[op][requested, fd_or_ret] += 1
    require(not pending, "missing syscall return at end of trace")
    require(sum(seen.values()) == 2 * sum(all_pairs.values()) > 0, "incomplete or empty paired trace")
    return hist, seen, all_pairs


def verify_schedule(reg):
    preflight = reg["preflight"]
    require(type(preflight) is bool and reg["schema"] == 2, "unexpected profile schema")
    require(reg["modes"] == {m: diag.MODES[m] for m in "BC"}, "unexpected ECH or build mode")
    require(reg["sizes"] == ({"short": 262144} if preflight else {"bulk": 268435456}), "wrong transfer size")
    schedule = reg["schedule"]
    require(set(schedule) == ({"block1"} if preflight else set(diag.BLOCKS)), "missing or extra block")
    ids = set()
    for block, slots in schedule.items():
        require(len(slots) == (2 if preflight else 16), "missing slot")
        orders = defaultdict(Counter)
        used = set()
        for i in range(0, len(slots), 2):
            left, right = slots[i:i + 2]
            order = left["mode"] + right["mode"]
            require(order in ("BC", "CB") and left["order"] == order and right["order"] == order,
                    "invalid B/C pair")
            group = (left["kind"], left["group"])
            require(group not in used and group == (right["kind"], right["group"]), "group repeated or split")
            used.add(group)
            orders[left["kind"]][order] += 1
            for position, slot in enumerate((left, right), 1):
                load = "short" if preflight else "bulk"
                name = f"{block}-{slot['kind']}-{load}-{slot['group']}-{position}-{slot['mode']}"
                require(slot["id"] == name and name not in ids and slot["block"] == block
                        and slot["workload"] == load and slot["position"] == position, "slot inventory mismatch")
                ids.add(name)
        expected = {"profile": Counter(BC=1)} if preflight else {"profile": Counter(BC=1, CB=1),
                                                                  "timing": Counter(BC=3, CB=3)}
        require(orders == expected, "unbalanced orders")


def load_driver(path):
    """The laboratory drivers decorate a module named host. Isolate that module per experiment."""
    search_path = sys.path.copy()
    existing = sys.modules.pop("host", None)
    spec = spec_from_file_location("wss_measurement_driver", path)
    driver = module_from_spec(spec)
    try:
        spec.loader.exec_module(driver)
    finally:
        sys.path[:] = search_path
        sys.modules.pop("host", None)
        if existing is not None:
            sys.modules["host"] = existing
    return driver


def verify_inputs(reg):
    verify_schedule(reg)
    driver = load_driver(HERE / "host.py")
    old = WSS / "evidence/cost-diagnosis"
    prior = read(old / "registration.json")
    require(diag.file_digest(old / "result.json") == reg["prior_diagnosis_sha256"] == OLD_RESULT,
            "unexpected reference diagnosis")
    inherited = ("base_sha256", "builds", "materials", "external_nic", "strict", "peer_pin", "inner_name",
                 "outer_name", "tun", "mtu", "vcpus", "ram_mib", "minimum_scratch_bytes", "diagnostic_threshold")
    require(all(reg[k] == prior[k] for k in inherited), "changed builds, path, trust, resources or criteria")
    require(reg["seeds"] == driver.previous.BLOCKS and len(set(reg["seeds"].values())) == 2,
            "changed or repeated block seeds")
    if not reg["preflight"]:
        require(all(reg["schedule"][block] == driver.schedule(block) for block in reg["schedule"]),
                "schedule differs from seed")
    for key, sources in (("guest_scripts_sha256", driver.previous.GUEST), ("host_scripts_sha256", driver.previous.HOST)):
        require(reg[key] == {name: diag.file_digest(path) for name, path in sources.items()}, f"{key} mismatch")


def kernel_stats(raw):
    fields = {}
    for line in raw.splitlines():
        key, val = (s.strip() for s in line.split(":", 1))
        require(key not in fields, "duplicate kernel stats field")
        fields[key] = val
    needed = ("entries", "overrun", "commit overrun", "dropped events", "read events")
    return {key: int(fields[key]) for key in needed}


def verify_trace(folder, row, measured, registration):
    detail = read(folder / "server-syscalls.json")
    raw_profile = read(folder / "profile.json")
    socket = raw_profile["socket"]["server"]
    require(detail["schema"] == 1 and detail["record"] == "<IB3xii" and detail["pid"] == socket["pid"]
            and detail["fd"] == socket["fd"] and socket["fd_link"] == detail["fd_link_after"],
            "detailed trace attached to a different process/FD/inode")
    ids = detail["tids"]
    tids = set(ids)
    require(ids == sorted(tids) == sorted(detail["tids_after"]) and detail["pid"] in tids
            and tids == {int(x) for x in detail["set_event_pid"].split()}, "trace thread identity mismatch")
    trace = registration["trace"]
    names = {f"sys_{action}_{op}" for action in ("enter", "exit") for op in ("sendto", "recvfrom")}
    require(trace["clock"] == detail["trace_clock"] == "mono" and "[mono]" in detail["clock_raw"]
            and trace["record"] == detail["record"] and int(detail["buffer_size_kb"]) >= trace["trace_buffer_kib_per_cpu"]
            and set(trace["events"]) == names, "different clock, buffer or registered trace events")
    require(set(detail["enabled"]) == {"syscalls:" + n for n in names} and set(detail["event_filters"]) == names
            and all(val == "none" for val in detail["event_filters"].values()) and set(detail["formats"]) == names,
            "incomplete event subscription or unexpected syscall filter")
    for name in names:
        fmt = detail["formats"][name]
        require(f"name: {name}\n" in fmt and
                (re.search(r"field:[^;]+\bret;", fmt) if "_exit_" in name else
                 re.search(r"field:[^;]+\bfd;", fmt) and re.search(r"field:[^;]+\b(len|size);", fmt)),
                f"unexpected kernel format for {name}")
    a, b = detail["start_bracket_ns"]
    c, d = detail["end_bracket_ns"]
    require(a <= b <= row["transfer_start_ns"] < row["transfer_end_ns"] <= c <= d
            and a >= row["admitted_ns"], "trace did not span the admitted transfer")
    cpu_set = {f"cpu{i}" for i in range(registration["vcpus"])}
    require(set(detail["stats_before"]) == set(detail["stats_after"]) == cpu_set, "wrong CPU trace inventory")
    count = 0
    for cpu in cpu_set:
        before, after = (kernel_stats(detail[name][cpu]) for name in ("stats_before", "stats_after"))
        require(all(v == 0 for v in before.values()) and after["entries"] >= 0
                and all(after[key] == 0 for key in ("overrun", "commit overrun", "dropped events", "read events")),
                "nonempty initial buffer or event loss")
        count += after["entries"]
    hist, seen, all_pairs = paired_stream(folder / "server-events.bin.gz", tids, socket["fd"])
    require(sum(seen.values()) == count == detail["records"] == detail["kernel_entries"] and detail["clean"] is True,
            "event stream length differs from kernel buffers")
    broad = measured["profile"]["server"]["socket_ops"]
    require(isinstance(broad, dict), "wide-window FD histogram unavailable")
    others = {name: n for name, n in broad.items() if name not in ("sendto", "recvfrom") and n}
    report = {}
    size = diag.SIZES[row["workload"]]
    for op, direction, ix in (("sendto", "send", 1), ("recvfrom", "receive", 0)):
        current = measurements(hist[op], direction, 2 * size)
        if not registration["preflight"]:
            for key in ("positive_full", "positive_short", "zero_request", "zero_progress", "eof",
                        "eagain", "eintr", "other_error"):
                current["outcomes"].setdefault(key, 0)
        require(0 < current["calls"] <= broad[op] and current["positive_bytes"] > 0,
                "detailed syscall counts exceed the covering FD histogram or have no successful return")
        require(current["positive_bytes"] <= row["wire_tx_bytes"][ix], "returned bytes exceed outer link traffic")
        if not others:
            require(current["positive_bytes"] >= size, "server socket positive bytes below verified useful delivery")
        report[direction] = current
    return {"server_socket": row["dial"]["server_socket"], "pid": socket["pid"], "fd": socket["fd"],
            "inode": socket["fd_link"], "kernel_event_count": count, "all_fd_pairs": dict(all_pairs),
            "actual_buffer_kib_per_cpu": int(detail["buffer_size_kb"]),
            "wide_fd_counts": broad, "other_operations_in_wider_window": others,
            "denominator_delivered_bytes_both_directions": 2 * size,
            "server_cpu_seconds_per_delivered_gib": measured["profile"]["server"]["cpu_seconds_per_delivered_gib"],
            **report}, hist


def block_report(raw, reg, reg_hash, block, modes=("B", "C"), verify_slot=diag.verify_slot):
    evidence = raw / block / "evidence"
    boot = diag.verify_meta(evidence, reg, block, reg_hash)
    diag.verify_public(evidence, reg["materials"][block])
    diag.verify_storage(evidence, reg)
    schedule = reg["schedule"][block]
    require({s["id"] for s in schedule} == {p.name for p in (evidence / "slots").iterdir()},
            "missing or extra slot directory")
    slots = {}
    pairs = []
    suites = set()
    baseline, candidate = modes
    ratio_key = f"goodput_{candidate.lower()}_over_{baseline.lower()}"
    for i in range(0, len(schedule), 2):
        pair = {}
        histograms = {}
        orders = set()
        for slot in schedule[i:i + 2]:
            folder = evidence / "slots" / slot["id"]
            try:
                row = read(folder / "row.json")
                value = verify_slot(folder, slot, reg, evidence)
                require(value["ok"], "delivery failed")
                is_profile = slot["kind"] == "profile"
                for name in ("server-events.bin.gz", "server-syscalls.json"):
                    require((folder / name).is_file() == is_profile, "timed and traced slots mixed")
                if is_profile:
                    value["server_io"], histograms[slot["mode"]] = verify_trace(folder, row, value, reg)
                    if not reg["preflight"] or modes == ("C", "D"):
                        sends = histograms[slot["mode"]]["sendto"]
                        value["server_io"]["positive_full_sendto_by_size"] = {
                            str(n): sends[n, n] for n in (24, 26)}
                suites.add(value["tls"]["cipher_suite"])
                orders.add(tuple(value["dns_order"]))
                slots[slot["id"]] = value
                pair[slot["mode"]] = value
            except (ValueError, KeyError, TypeError, OSError, IndexError, EOFError) as err:
                raise ValueError(f"{slot['id']}: {err}") from err
        require(len(orders) == 1, "different DNS order within pair")
        b, c = pair[baseline], pair[candidate]
        record = {"block": block, "group": b["group"], "kind": b["kind"], "order": b["order"],
                  baseline: b["id"], candidate: c["id"], ratio_key: c["goodput_mbps"] / b["goodput_mbps"]}
        if b["kind"] == "profile":
            record["operations"] = {}
            for op, direction in (("sendto", "send"), ("recvfrom", "receive")):
                record["operations"][direction] = compare_calls(
                    b["server_io"][direction], c["server_io"][direction], histograms[baseline][op],
                    histograms[candidate][op], f"{candidate}_minus_{baseline}_calls")
        pairs.append(record)
    timing = [p[ratio_key] for p in pairs if p["kind"] == "timing"]
    return {"boot_id": boot, "cipher_suites": sorted(suites), "slots": slots, "pairs": pairs,
            "untraced_" + ratio_key: diag.distribution(timing)}


def describe_mechanism(blocks):
    results = {}
    for direction in ("send", "receive"):
        observations = []
        for block, result in blocks.items():
            for pair in result["pairs"]:
                if pair["kind"] != "profile":
                    continue
                op = pair["operations"][direction]
                delta = op["outcome_deltas"]
                components = {"positive_data": delta.get("positive_full", 0) + delta.get("positive_short", 0),
                              "eagain": delta.get("eagain", 0), "other_results":
                              sum(v for k, v in delta.items() if k not in ("positive_full", "positive_short", "eagain"))}
                extra = op["extra_calls"]
                winners = [k for k, n in components.items() if n > 0 and n == max(components.values())]
                leader = winners[0] if extra > 0 and len(winners) == 1 else None
                observations.append({"block": block, "group": pair["group"], "order": pair["order"],
                        "extra_calls": extra, "call_component": leader, "delta_by_component": components,
                        "component_share_of_net_extra_calls": components[leader] / extra if leader else None,
                        "successful_mean_bytes_ratio": op["successful_mean_bytes_ratio"],
                        "positive_bytes_ratio": op["positive_bytes_ratio"]})
        leaders = {v["call_component"] for v in observations}
        results[direction] = {
            "consistent_largest_excess_component": next(iter(leaders)) if len(leaders) == 1 else None,
            "observations": observations}
    return results


def verify_archive(root):
    reg = read(root / "registration.json")
    reg_hash = diag.file_digest(root / "registration.json")
    verify_inputs(reg)
    require((root / "raw.tar.gz").is_file(), "missing raw archive")
    with diag.evidence_directory(root) as raw:
        manifest = read(raw / "manifest.json")
        diag.verify_files(raw, manifest["sha256"])
        require(manifest["registration_sha256"] == reg_hash == diag.file_digest(raw / "registration.json")
                and read(raw / "registration.json") == reg, "archived registration changed")
        blocks = {block: block_report(raw, reg, reg_hash, block) for block in reg["schedule"]}
    require(len({b["boot_id"] for b in blocks.values()}) == len(blocks), "VM was reused")
    suites = {cipher for b in blocks.values() for cipher in b["cipher_suites"]}
    require(suites == {"0x1302"}, "different negotiated TLS cipher than original comparison")
    result = {"scope": "native clean WSS, admitted server socket", "preflight": reg["preflight"],
              "registration_sha256": reg_hash, "archive_sha256": diag.file_digest(root / "raw.tar.gz"),
              "reference_diagnosis_sha256": reg["prior_diagnosis_sha256"], "blocks": blocks}
    if not reg["preflight"]:
        prior = read(WSS / "evidence/cost-diagnosis/result.json")
        result["repeated_untraced_loss"] = all(b["untraced_goodput_c_over_b"]["median"] <= reg["diagnostic_threshold"]
                                              for b in blocks.values())
        result["prior_untraced_goodput_c_over_b"] = {
            b: prior["blocks"][b]["bulk"]["ratios"]["C/B"]["goodput_mbps"]["median"] for b in blocks}
        result["measured_syscall_mechanism"] = describe_mechanism(blocks)
        result["causal_scope"] = ("B/C jointly changes ECH and the server TLS implementation. "
                                  "Testing a change to one I/O mechanism requires a separately registered control.")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--write-result", action="store_true", help="publish the first verified result (exclusive create)")
    args = parser.parse_args()
    result = verify_archive(args.archive)
    path = args.archive / "result.json"
    if args.write_result:
        diag.clean_cost.write(path, result)
    elif path.exists():
        require(read(path) == result, "published result differs from the independent recalculation")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
