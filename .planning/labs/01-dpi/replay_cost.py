#!/usr/bin/env python3
"""Reproduce the historical clean-path costs from the archived GSD 014 observations."""

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile


SPIKE = Path(__file__).resolve().parents[2] / "spikes/014-merged-wss"
ARCHIVES = ("matrix", "cost", "controls")
EXPECTED_FILES = {"build.log", "merged-build.json", "verification.json"} | {
    name + ".tar.gz" for name in ARCHIVES
}


def verified_inputs(root):
    checksums = {}
    for line in (SPIKE / "evidence/SHA256SUMS").read_text().splitlines():
        digest, name = line.split()
        if name not in EXPECTED_FILES or name in checksums or not re.fullmatch(r"[a-f0-9]{64}", digest):
            raise ValueError(f"invalid SHA256SUMS entry for {name}")
        if hashlib.sha256((root / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"checksum mismatch for {name}")
        checksums[name] = digest
    if checksums.keys() != EXPECTED_FILES:
        raise ValueError("incomplete SHA256SUMS")
    return checksums


def unpack(root, work):
    for name in ARCHIVES:
        target = work / name
        with tarfile.open(root / (name + ".tar.gz"), "r:gz") as archive:
            for entry in archive:
                path = PurePosixPath(entry.name)
                # macOS tar stores the top-level directory's metadata as a separate file.
                if path == PurePosixPath("._evidence") and entry.isfile():
                    continue
                if path.parts[:1] != ("evidence",) or ".." in path.parts:
                    raise ValueError(f"unsafe archive member: {entry.name}")
                dest = target / path
                if entry.isdir():
                    dest.mkdir(parents=True, exist_ok=True)
                elif entry.isfile():
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with archive.extractfile(entry) as src, dest.open("xb") as out:
                        shutil.copyfileobj(src, out)
                else:
                    raise ValueError(f"unsupported archive member: {entry.name}")


def evaluate(work):
    command = [sys.executable, "-B", str(SPIKE / "evaluate.py"),
               str(work / "matrix/evidence"), str(work / "cost/evidence"),
               "--controls", str(work / "controls/evidence")]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode:
        raise ValueError(f"GSD 014 evaluator failed: {result.stderr.strip() or result.stdout.strip()}")
    return json.loads(result.stdout)


def require_equal(actual, expected, label):
    if actual != expected:
        raise ValueError(f"{label} differs from independently recomputed result")


def replay(root):
    hashes = verified_inputs(root)
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        unpack(root, work)
        result = evaluate(work)
        require_equal(result, json.loads((root / "verification.json").read_text()), "GSD 014 verification")
        builds = json.loads((work / "cost/evidence/builds.json").read_text())

    return {
        "scope": "GSD 014 historical WSS clean-path method verification",
        "inputs_sha256": hashes,
        "builds": {role: {"revision": row["source"], "executables_sha256": row["executables"]}
                   for role, row in builds.items()},
        "limits": {"first_byte_p95_ms_max": 1.25, "goodput_median_mbps_min": 0.85,
                   "wire_median_bytes_max": 1.20},
        "payload_bytes_per_direction": {"short": 262144, "bulk": 268435456},
        "sampling_note": "Bulk p95 equals the maximum of five (main) or two (replay) trials per build.",
        "series": {series: row["clean"] for series, row in result["series"].items()},
    }


def expect_rejection(action, fragment):
    try:
        action()
    except ValueError as error:
        if fragment not in str(error):
            raise
    else:
        raise ValueError(f"negative control was accepted: {fragment}")


def self_test(root):
    verified_inputs(root)
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        damaged = work / "damaged"
        shutil.copytree(root, damaged)
        with (damaged / "cost.tar.gz").open("ab") as stream:
            stream.write(b"changed")
        expect_rejection(lambda: verified_inputs(damaged), "checksum mismatch for cost.tar.gz")
        unpack(root, work)
        trials = work / "cost/evidence/main-short/trials.jsonl"
        rows = trials.read_text().splitlines(keepends=True)
        trials.write_text("".join(rows[2:]))
        expect_rejection(lambda: evaluate(work), "wrong number of attempts")
    require_equal({"checks": 12}, {"checks": 12}, "test reference")
    expect_rejection(lambda: require_equal({"checks": 12}, {"checks": 11}, "test reference"),
                     "test reference differs")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--self-test", action="store_true")
    group.add_argument("--output", type=Path)
    group.add_argument("--check", type=Path)
    args = parser.parse_args()
    root = SPIKE / "evidence"
    if args.self_test:
        self_test(root)
        print("PASS: archive integrity, missing pair and changed reference rejected")
    else:
        result = replay(root)
        if args.check:
            require_equal(result, json.loads(args.check.read_text()), "cost reference")
            print("PASS: recomputation matches historical verification and cost reference")
        else:
            rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
            with tempfile.NamedTemporaryFile(mode="w", dir=args.output.parent, delete=False) as out:
                out.write(rendered)
            Path(out.name).replace(args.output)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, tarfile.TarError) as err:
        sys.exit(str(err))
