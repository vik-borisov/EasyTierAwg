#!/usr/bin/env python3
"""Check syscall accounting and exercise semantic corruptions on a copy of an observed slot."""

import argparse
from collections import Counter
from copy import deepcopy
import gzip
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import shutil
import tempfile

spec = spec_from_file_location("socket_results_verify", Path(__file__).with_name("verify.py"))
verify = module_from_spec(spec)
spec.loader.exec_module(verify)

spec = spec_from_file_location("socket_control_check", Path(__file__).parent / "control/verify_control.py")
control = module_from_spec(spec)
spec.loader.exec_module(control)


def rejects(action, message):
    try:
        action()
    except ValueError as exc:
        if message not in str(exc):
            raise AssertionError(f"expected {message}, got {exc!s}") from exc
    else:
        raise AssertionError(f"accepted corrupted evidence: {message}")


def write(path, obj):
    path.write_text(json.dumps(obj))


def test_stream(root):
    # Interleave two Linux threads and two sockets. Only fd=7 is the delivering connection.
    records = [(10, 1, 7, 100), (12, 3, 5, 200), (10, 2, 60, 0), (12, 4, 192, 0),
               (12, 3, 7, 60), (12, 4, -11, 0), (10, 3, 7, 20), (10, 4, 0, 0)]
    path = root / "stream.gz"
    def store(rows):
        with gzip.open(path, "wb") as stream:
            for record in rows:
                stream.write(verify.EVENT.pack(*record))
    store(records)
    parse = lambda: verify.paired_stream(path, {10, 12}, 7)
    hist, seen, all_pairs = parse()
    assert hist["sendto"] == {(100, 60): 1} and hist["recvfrom"] == {(60, -11): 1, (20, 0): 1}
    assert all_pairs == {"sendto": 1, "recvfrom": 3} and sum(seen.values()) == 8
    store(records[1:])
    rejects(parse, "unpaired")
    store(records[:-1])
    rejects(parse, "missing syscall return")
    store([records[0], (10, 2, 101, 0)])
    rejects(parse, "impossible syscall return")
    store([records[0], (10, 4, 50, 0)])
    rejects(parse, "mismatched syscall return")
    for direction, zero in (("send", "zero_progress"), ("receive", "eof")):
        output = verify.measurements(Counter({(8, 8): 2, (8, 5): 1, (8, 0): 1, (8, -11): 2,
                                              (8, -4): 1, (0, 0): 1, (8, -32): 1}), direction, verify.GIB)
        assert output["outcomes"] == {"positive_full": 2, "positive_short": 1, zero: 1, "eagain": 2,
                                      "eintr": 1, "zero_request": 1, "other_error": 1}
        assert output["calls_per_delivered_gib"] == 9 and output["positive_bytes"] == 21
        assert sum(output["requested_size_distribution_calls"].values()) == 9


def test_archive(root):
    reg = verify.read(root / "registration.json")
    verify.verify_inputs(reg)
    with verify.diag.evidence_directory(root) as raw:
        verify.diag.verify_files(raw, verify.read(raw / "manifest.json")["sha256"])
        slots = reg["schedule"]["block1"]
        slot = next(s for s in slots if s["kind"] == "profile" and s["mode"] == "C")
        evidence = raw / "block1/evidence"
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work) / slot["id"]
            shutil.copytree(evidence / "slots" / slot["id"], folder)
            row = verify.read(folder / "row.json")
            def measure():
                return verify.diag.verify_slot(folder, slot, reg, evidence)
            measured = measure()
            check = lambda: verify.verify_trace(folder, row, measured, reg)
            check()
            detail_file = folder / "server-syscalls.json"
            detail = verify.read(detail_file)
            write(detail_file, dict(detail, fd=detail["fd"] + 1))
            rejects(check, "different process/FD/inode")
            write(detail_file, detail)
            proof_file = folder / "processes.json"
            proof = verify.read(proof_file)
            damaged = deepcopy(proof)
            damaged["server"]["sha256"] = reg["builds"]["main"]["executables"]["easytier-core"]
            write(proof_file, damaged)
            rejects(measure, "core identity")
            write(proof_file, proof)
            log_file = folder / "server.log"
            original = log_file.read_text()
            log_file.write_text(original.replace("wss_ech=accepted", "wss_ech=rejected"))
            rejects(measure, "missing ECH acceptance")
            log_file.write_text(original)
            stream = folder / "server-events.bin.gz"
            saved = folder / "original.gz"
            stream.rename(saved)
            with gzip.open(saved, "rb") as src, gzip.open(stream, "wb") as out:
                src.read(verify.EVENT.size)
                shutil.copyfileobj(src, out)
            rejects(check, "unpaired")


def test_control_gates():
    blocks, previous = {}, {"blocks": {}}
    for block in verify.diag.BLOCKS:
        rows, pairs = {}, []
        for group, order in enumerate(("CD", "DC"), 1):
            ids = {mode: block + order + mode for mode in "CD"}
            for mode in "CD":
                rows[ids[mode]] = {"kind": "profile", "server_io": {"positive_full_sendto_by_size": {"24": 9 if mode == "D" else 99, "26": 1},
                                                 "server_cpu_seconds_per_delivered_gib": .99 if mode == "D" else 1.0}}
            pairs.append({"kind": "profile", "order": order, "group": group, **ids})
        blocks[block] = {"pairs": pairs, "slots": rows, "untraced_goodput_d_over_c": {"median": 1.05}}
        for m, speed in (("C", 100), ("D", 105)):
            rows[m] = {"kind": "timing", "mode": m, "goodput_mbps": speed}
        previous["blocks"][block] = {"untraced_goodput_c_over_b": {"median": 0.75},
                                     "slots": {m: {"kind": "timing", "mode": m, "goodput_mbps": speed}
                                               for m, speed in (("B", 160), ("C", 120))}}
    assert control.evaluate(blocks, previous)["decision"] == "causal_control_passed"
    first = blocks["block1"]
    d = first["slots"][first["pairs"][0]["D"]]["server_io"]
    d["server_cpu_seconds_per_delivered_gib"] = 1.0
    assert control.evaluate(blocks, previous)["gates"]["server_cpu"] is False
    d["positive_full_sendto_by_size"]["26"] += 1
    assert control.evaluate(blocks, previous)["gates"]["small_send_counts"] is False
    first["untraced_goodput_d_over_c"]["median"] = 1.0499
    assert control.evaluate(blocks, previous)["gates"]["untraced_goodput"] is False


def test_control_archive(root):
    reg = verify.read(root / "registration.json")
    control.verify_inputs(reg, verify.WSS / "evidence/socket-profile", root)
    with verify.diag.evidence_directory(root) as raw:
        verify.diag.verify_files(raw, verify.read(raw / "manifest.json")["sha256"])
        slot = next(s for s in reg["schedule"]["block1"] if s["kind"] == "profile" and s["mode"] == "D")
        evidence = raw / "block1/evidence"
        with tempfile.TemporaryDirectory() as work:
            source = evidence / "slots" / slot["id"]
            if verify.read(source / "row.json")["ok"] is False:
                assert reg["preflight"]
                copy = Path(work) / "block1/evidence"
                shutil.copytree(evidence, copy)
                folder = copy / "slots" / slot["id"]
                reg_hash = verify.diag.file_digest(root / "registration.json")
                run = lambda: control.preflight_report(Path(work), reg, reg_hash)
            else:
                folder = Path(work) / slot["id"]
                shutil.copytree(source, folder)
                run = lambda: control.verify_slot(folder, slot, reg, evidence)
            run()
            path = folder / "processes.json"
            proof = verify.read(path)
            damaged = deepcopy(proof)
            damaged["server"]["write_buffer_env"] = None
            write(path, damaged)
            rejects(run, "buffer switch set on wrong peer")
            damaged = deepcopy(proof)
            damaged["server"]["write_buffer_markers"] = []
            write(path, damaged)
            rejects(run, "buffer switch not confirmed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", nargs="?", type=Path)
    parser.add_argument("--control", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        test_stream(Path(tmp))
    test_control_gates()
    if args.archive:
        test_archive(args.archive)
    if args.control:
        test_control_archive(args.control)
    print("PASS")
