#!/usr/bin/env python3
"""Preregister paired baseline measurements and run each block in its own snapshot."""

import argparse
from collections import Counter
import fcntl
import hashlib
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile

import lab


HERE = Path(__file__).resolve().parent
SEEDS = {1: 2026120401, 2: 2026120402}


def schedule(block):
    rng = random.Random(SEEDS[block])
    rows = []

    def add_pair(protocol, case, position, label, order):
        pair = f"b{block}-{protocol}-{label}"
        for arm in order:
            rows.append({"id": f"{pair}-{arm}", "pair": pair, "protocol": protocol,
                         "arm": arm, "case": case, "block": block, "position": position})

    def add_controls(position):
        for protocol, cases in lab.TARGETS.items():
            for case in ("http-match", "http-pass", *cases):
                add_pair(protocol, case, position, f"{position}-{case}", lab.ARMS)

    add_controls("before")
    measurements = []
    for protocol in lab.TARGETS:
        orders = [lab.ARMS] * 5 + [lab.ARMS[::-1]] * 5
        rng.shuffle(orders)
        measurements.extend((protocol, trial, order) for trial, order in enumerate(orders, 1))
    rng.shuffle(measurements)
    for protocol, trial, order in measurements:
        add_pair(protocol, "overlay", "measurement", f"pair-{trial:02}", order)
    add_controls("after")
    lab.validate_schedule(rows)
    return rows


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def register(root):
    files = {f"block-{block}.json": encoded(schedule(block)) for block in SEEDS}
    files["manifest.json"] = encoded({
        "schema": 1, "seeds": SEEDS, "measurement_pairs_per_protocol_per_block": 10,
        "deadline_ns": 4_000_000_000, "size_per_direction": 262144,
        "schedules_sha256": {name: hashlib.sha256(data).hexdigest() for name, data in files.items()},
    })
    registration = root / "registration"
    if not registration.exists():
        if any(root.iterdir()):
            raise ValueError(f"{root} already contains unregistered files")
        # Publish both schedules in one rename. A failed write cannot publish half of a registration.
        with tempfile.TemporaryDirectory(dir=root) as work:
            prepared = Path(work) / "registration"
            prepared.mkdir()
            for name, data in files.items():
                (prepared / name).write_bytes(data)
            prepared.rename(registration)
    if ({p.name for p in registration.iterdir()} != set(files)
            or any((registration / name).read_bytes() != data for name, data in files.items())):
        raise ValueError("existing preregistration differs; preserve it and inspect the mismatch")
    return registration


def run(args, registration):
    from check import evidence_directory, verify_pilot

    verify_pilot(args.pilot)
    with evidence_directory(args.pilot) as raw:
        pilot = json.loads((raw / "inputs.json").read_text())
    build = json.loads(args.build_manifest.read_text())
    if (build != pilot["build"] or lab.sha(args.base) != pilot["image_sha256"]
            or any(lab.sha(binary) != pilot["staged_sha256"][name] for name, binary in
                   (("core", args.core), ("cli", args.cli), ("h3-control", args.h3_bin)))):
        raise ValueError("matrix image or staged binaries differ from the accepted pilot")
    blocks = [args.block] if args.block else list(SEEDS)
    for block in blocks:
        destination = args.output / f"block-{block}"
        if destination.exists():
            raise ValueError(f"{destination} already exists; preserve the first attempt")
    for block in blocks:
        destination = args.output / f"block-{block}"
        command = [sys.executable, "-B", str(HERE / "lab.py"), "--base", str(args.base),
                   "--core", str(args.core), "--cli", str(args.cli), "--h3-bin", str(args.h3_bin),
                   "--build-manifest", str(args.build_manifest), "--accelerator", args.accelerator,
                   "--host-timeout", str(args.host_timeout),
                   "--schedule", str(registration / f"block-{block}.json"),
                   "--output", str(destination)]
        subprocess.run(command, check=True)
        if json.loads((destination / "schedule.json").read_text()) != schedule(block):
            raise ValueError(f"block {block} used a different schedule")


def self_test():
    ids = set()
    for block in SEEDS:
        rows = schedule(block)
        assert rows == schedule(block) and len(rows) == 112
        assert [row["position"] for row in rows] == ["before"]*26 + ["measurement"]*60 + ["after"]*26
        assert all(row["block"] == block for row in rows)
        block_ids = {row["id"] for row in rows}
        assert len(block_ids) == len(rows) and not ids.intersection(block_ids)
        ids.update(block_ids)
        for first, second in zip(rows[::2], rows[1::2]):
            assert {first["arm"], second["arm"]} == set(lab.ARMS)
            assert all(first[k] == second[k] for k in ("pair", "case", "protocol", "position"))
        for protocol, cases in lab.TARGETS.items():
            measured = [r for r in rows if r["protocol"] == protocol and r["case"] == "overlay"]
            assert len({r["pair"] for r in measured}) == 10
            assert Counter(r["arm"] for r in measured[::2]) == {"on": 5, "off": 5}
            target = {(case, arm) for case in ("http-match", "http-pass", *cases) for arm in lab.ARMS}
            for pos in ("before", "after"):
                assert {(r["case"], r["arm"]) for r in rows if r["protocol"] == protocol
                        and r["position"] == pos} == target
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        registration = register(root)
        assert register(root) == registration
        (registration / "block-1.json").write_text("[]\n")
        try:
            register(root)
        except ValueError:
            pass
        else:
            raise AssertionError("altered registration accepted")
    print("PASS: 120 measurements, 104 separate controls, unique slots and immutable registration")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--self-test", action="store_true")
    mode.add_argument("--register-only", action="store_true")
    for name in ("base", "core", "cli", "h3-bin", "output"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--pilot", type=Path, default=HERE / "evidence/pilot")
    parser.add_argument("--block", type=int, choices=SEEDS)
    parser.add_argument("--build-manifest", type=Path, default=lab.BUILD)
    parser.add_argument("--accelerator", choices=("hvf", "tcg"), default="hvf")
    parser.add_argument("--host-timeout", type=int, default=5400)
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    if not args.output:
        parser.error("--output is required")
    if not args.register_only and not all((args.base, args.core, args.cli, args.h3_bin)):
        parser.error("running a block requires --base, --core, --cli and --h3-bin")
    args.output.mkdir(parents=True, exist_ok=True)
    directory = os.open(args.output, os.O_RDONLY)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        registration = register(args.output)
        if args.register_only:
            print(f"Registered both schedules in {registration}")
        else:
            run(args, registration)
    finally:
        os.close(directory)


if __name__ == "__main__":
    main()
