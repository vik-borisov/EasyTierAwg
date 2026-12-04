#!/usr/bin/env python3
"""Exercise the schedule and run semantic corruption checks on copies of real slots."""

import argparse
from copy import deepcopy
from itertools import permutations
import json
from pathlib import Path
import shutil
import tempfile

# clean_verify imports the historic verify.py from its own directory. Loading the
# diagnostic checker under a distinct module name avoids that name collision.
from importlib.util import module_from_spec, spec_from_file_location

spec = spec_from_file_location("wss_diagnosis_check", Path(__file__).with_name("verify.py"))
verify = module_from_spec(spec)
spec.loader.exec_module(verify)


def rejects(action, expected):
    try:
        action()
    except ValueError as error:
        if expected not in str(error):
            raise AssertionError(f"expected {expected!r}, saw {error!s}") from error
    else:
        raise AssertionError(f"accepted corruption: {expected}")


def exercise_schedule():
    schedule = {}
    for block in verify.BLOCKS:
        slots = []
        for kind in ("timing", "profile"):
            for load in verify.SIZES:
                orders = ["".join(p) for p in permutations("ABC")] if kind == "timing" else ["ABC", "CBA"]
                for group, order in enumerate(orders, 1):
                    for position, mode in enumerate(order, 1):
                        slots.append({"id": f"{block}-{kind}-{load}-{group}-{mode}", "block": block,
                                      "kind": kind, "workload": load, "group": group,
                                      "order": order, "position": position, "mode": mode})
        schedule[block] = slots
    registration = {"schema": 1, "vcpus": 4, "mtu": 1280, "sizes": verify.SIZES,
                    "diagnostic_threshold": 0.95, "modes": deepcopy(verify.MODES),
                    "seeds": {"block1": 1, "block2": 2}, "schedule": schedule}
    verify.verify_schedule(registration)
    for mode, field, value in (("B", "build", "main"), ("C", "client_ech", False)):
        changed = deepcopy(registration)
        changed["modes"][mode][field] = value
        rejects(lambda: verify.verify_schedule(changed), "registration mixes build or ECH")
    schedule["block1"].pop()
    rejects(lambda: verify.verify_schedule(registration), "missing or extra slot")


def write(path, data):
    path.write_text(json.dumps(data, sort_keys=True))


def exercise_decisions():
    def timing(goodput):
        return {"goodput_mbps": goodput, "admission_ms": 10, "transfer_ms": 8 / goodput}
    triplets = [{"A": timing(a), "B": timing(b), "C": timing(b * 0.9)}
                for a, b in ((2, 1), (10, 4), (1, 4), (2, 1), (10, 4), (1, 4))]
    report = verify.compare_triplets(triplets)
    assert report["ratios"]["B/A"]["goodput_mbps"]["median"] == 0.5
    reports = {block: {load: report for load in verify.SIZES} for block in verify.BLOCKS}
    segments = verify.select_segments(reports, 0.95)
    assert len(segments) == 4
    groups = []
    for block in verify.BLOCKS:
        for group in (1, 2):
            for mode in verify.MODES:
                higher = mode == "C"
                counts = {name: 10 for name in ("write", "writev", "sendto", "sendmsg", "read", "readv", "recvfrom", "recvmsg")}
                counts["write"] += 8 * higher
                counters = {"socket_ops": counts, "cpu_seconds_per_delivered_gib": 1 + higher}
                groups.append({"id": f"{block}-{group}-{mode}", "block": block, "group": group,
                               "mode": mode, "workload": "short", "goodput_mbps": 20 - 3 * higher,
                               "profile": {"client": counters, "server": counters}})
    candidate = [{"workload": "short", "pair": "C/B"}]
    target, _ = verify.attribute(candidate, groups, [])
    assert target["operation"] == "send" and len(target["profiles"][0]["profile_pairs"]) == 4
    assert verify.attribute(candidate, groups, ["different TLS cipher"])[0] is None
    assert verify.attribute(segments, groups, [])[0]["pair"] == "C/B"
    for row in groups:
        if row["mode"] == "C":
            row["profile"]["server"]["socket_ops"]["recvfrom"] += 8
    assert verify.attribute(candidate, groups, [])[0] is None
    groups[-1]["profile"]["server"]["socket_ops"] = None
    assert verify.attribute(candidate, groups, [])[0] is None


def exercise_kernel_socket():
    socket = {"proc_table": "tcp", "proc_tcp_raw": "0: 010200C0:ABCD 020200C0:1151 01 0 0 0 0 0 4100",
              "fd_link": "socket:[4100]", "local": "192.0.2.1:43981", "remote": "192.0.2.2:4433"}
    verify.verify_kernel_socket(socket)
    socket["proc_table"] = "tcp6"
    socket["proc_tcp_raw"] = socket["proc_tcp_raw"].replace("010200C0", "0000000000000000FFFF0000010200C0").replace(
        "020200C0:1151", "0000000000000000FFFF0000020200C0:1151")
    verify.verify_kernel_socket(socket)
    socket["local"] = "192.0.2.1:42"
    rejects(lambda: verify.verify_kernel_socket(socket), "kernel socket endpoint differs")
    socket["fd_link"] = "socket:[4101]"
    rejects(lambda: verify.verify_kernel_socket(socket), "kernel socket inode/state mismatch")


def exercise_real_slot(root):
    registration = verify.read(root / "registration.json")
    block = "block1"
    seed = registration["seeds"][block]
    with verify.evidence_directory(root) as raw:
        verify.verify_files(raw, verify.read(raw / "manifest.json")["sha256"])
        evidence = raw / block / "evidence"
        def good_c(slot):
            record = evidence / "slots" / slot["id"] / "row.json"
            return (slot["kind"] == "timing" and slot["mode"] == "C"
                    and verify.read(record)["ok"] is True and (record.parent / "serverhello.pcap").stat().st_size > 24)
        slot = next(s for s in registration["schedule"][block] if good_c(s))
        with tempfile.TemporaryDirectory() as work:
            copied = Path(work) / slot["id"]
            shutil.copytree(evidence / "slots" / slot["id"], copied)
            verify.verify_slot(copied, slot, registration, evidence)
            row_file = copied / "row.json"
            row = verify.read(row_file)
            damaged = deepcopy(row)
            damaged["a_to_b"]["sha256"] = "0" * 64
            write(row_file, damaged)
            rejects(lambda: verify.verify_delivery(verify.read(row_file), slot, seed), "payload mismatch")
            write(row_file, row)
            log = copied / "server.log"
            original_log = log.read_text()
            log.write_text(original_log.replace("wss_ech=accepted", "wss_ech=rejected"))
            rejects(lambda: verify.verify_slot(copied, slot, registration, evidence), "missing ECH acceptance")
            log.write_text(original_log)
            proof_file = copied / "processes.json"
            proof = verify.read(proof_file)
            proof["server"]["sha256"] = registration["builds"]["main"]["executables"]["easytier-core"]
            write(proof_file, proof)
            rejects(lambda: verify.verify_slot(copied, slot, registration, evidence), "core identity")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", nargs="?", type=Path)
    args = parser.parse_args()
    exercise_schedule()
    exercise_decisions()
    exercise_kernel_socket()
    if args.evidence:
        exercise_real_slot(args.evidence)
    print("PASS")
