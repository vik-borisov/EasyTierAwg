#!/usr/bin/env python3
"""Adapt the DPI-4 loopback fixture to the shared offline VM runner."""

import argparse
import json
import subprocess
import sys
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    for option in ("--core", "--cli", "--trials", "--seed", "--workers", "--blocked-seconds"):
        parser.add_argument(option, help=argparse.SUPPRESS)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    helper = Path(__file__).resolve().with_name("endpoint-ech")
    try:
        process = subprocess.run([helper], capture_output=True, timeout=90, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        print(f"endpoint-ech failed to run: {error}", file=sys.stderr)
        return 1
    if process.stderr:
        (args.output / "endpoint-ech.stderr.log").write_bytes(process.stderr)
    try:
        evidence = json.loads(process.stdout)
    except (UnicodeDecodeError, json.JSONDecodeError):
        (args.output / "endpoint-ech.stdout.log").write_bytes(process.stdout)
        print(f"endpoint-ech did not emit evidence (exit {process.returncode})", file=sys.stderr)
        return 1
    (args.output / "dpi4-evidence.json").write_bytes(process.stdout)
    if process.returncode:
        print(f"endpoint-ech failed (exit {process.returncode})", file=sys.stderr)
        return 1
    cases = evidence.get("Results") if isinstance(evidence, dict) else None
    if (
        not isinstance(cases, list)
        or len(cases) != 21
        or evidence.get("AllPassed") is not True
        or not all(isinstance(case, dict) and case.get("passed") is True for case in cases)
    ):
        print("endpoint-ech evidence contains a failed or missing case", file=sys.stderr)
        return 1
    print(f"DPI-4 passed {len(cases)} cases")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
