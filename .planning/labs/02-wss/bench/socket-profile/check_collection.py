#!/usr/bin/env python3
"""Operator-side preflight and block receipt. The independent evidence verifier is separate."""
import argparse
from collections import Counter
import gzip
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("wss_diagnosis", HERE.parent / "diagnose/verify.py")
old = importlib.util.module_from_spec(spec)
spec.loader.exec_module(old)
from check import require

RECORD = struct.Struct("<IB3xii")


def slot_events(folder):
    profile = old.read(folder / "profile.json")
    meta = old.read(folder / "server-syscalls.json")
    require(meta.get("clean"), f"unclean trace {meta.get('error', '')}")
    fd = profile["socket"]["server"]["fd"]
    require(meta["fd"] == fd and meta["fd_link_after"] == profile["socket"]["server"]["fd_link"], "FD changed")
    require(sorted(map(int, meta["set_event_pid"].split())) == meta["tids"] == meta["tids_after"], "tasks changed")
    pending = {}
    data = {n: Counter() for n in ("sendto", "recvfrom")}
    lengths = {n: Counter() for n in data}
    count = 0
    with gzip.open(folder / "server-events.bin.gz", "rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            for tid, event, value, requested in RECORD.iter_unpack(chunk):
                count += 1
                require(tid in meta["tids"], "unexpected task")
                if event in (1, 3):
                    require(tid not in pending, "unpaired repeated entry")
                    pending[tid] = (event, value, requested)
                    continue
                require(tid in pending and event in (2, 4), "unpaired exit")
                enter, socket, amount = pending.pop(tid)
                require(event == enter + 1 and requested == 0, "syscall pair mismatch")
                if socket != fd:
                    continue
                require(value <= amount, "successful transfer exceeds request")
                name = "sendto" if event == 2 else "recvfrom"
                stats = data[name]
                stats["calls"] += 1
                if value > 0:
                    stats["full" if value == amount else "short"] += 1
                    stats["bytes"] += value
                    stats["under_512"] += value < 512
                    lengths[name][(amount, value)] += 1
                else:
                    stats[str(value)] += 1
    require(not pending and count == meta["records"] == meta["kernel_entries"] and all(data.values()),
            f"trace record accounting differs: {count} records, pending {pending}")
    for name in data:
        data[name]["most_common_successes"] = [[requested, returned, n]
                for (requested, returned), n in lengths[name].most_common(8)]
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("block")
    args = parser.parse_args()
    reg = old.read(args.run / "registration.json")
    evidence = args.run / args.block / "evidence"
    old.verify_meta(evidence, reg, args.block, old.file_digest(args.run / "registration.json"))
    old.verify_public(evidence, reg["materials"][args.block])
    old.verify_storage(evidence, reg)
    rows = []
    for slot in reg["schedule"][args.block]:
        folder = evidence / "slots" / slot["id"]
        row = old.verify_slot(folder, slot, reg, evidence)
        require(row["ok"], str(row))
        value = {"id": slot["id"], "mbps": row["goodput_mbps"], "tls": row["tls"]}
        if slot["kind"] == "profile":
            value["outcomes"] = slot_events(folder)
        rows.append(value)
    print(json.dumps(rows, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
