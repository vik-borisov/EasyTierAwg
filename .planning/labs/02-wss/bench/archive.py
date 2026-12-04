#!/usr/bin/env python3
"""Package native clean WSS measurements and rederive all cost ratios from the archive."""

import argparse
import json
from pathlib import Path
import shutil
import sys
import tempfile
from types import SimpleNamespace

import clean_cost

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "01-dpi"))
import check

CANONICAL = HERE.parent / "evidence/cost-clean"


def pack(run, archive, partial):
    registration = CANONICAL / "registration.json"
    check.require(check.file_digest(run / "registration.json") == check.file_digest(registration),
                  "run differs from the original registration")
    with tempfile.TemporaryDirectory() as work:
        raw = Path(work)
        shutil.copyfile(registration, raw / registration.name)
        for series in clean_cost.COUNTS:
            source = run / series / "evidence"
            if partial and not source.is_dir():
                continue
            shutil.copytree(source, raw / series / "evidence")
        index = {p.relative_to(raw).as_posix(): check.file_digest(p) for p in raw.rglob("*") if p.is_file()}
        clean_cost.write(raw / "manifest.json", {"scope": "native clean WSS cost", "sha256": index})
        check.pack(raw, archive)


def verify_partial(raw, registration):
    results = {}
    for series, workloads in clean_cost.COUNTS.items():
        root = raw / series / "evidence"
        results[series] = {}
        for workload, count in workloads.items():
            path = root / f"{series}-{workload}"
            rows_file = path / "trials.jsonl"
            rows = [json.loads(line) for line in rows_file.read_text().splitlines()] if rows_file.exists() else []
            order = [[row["trial"], row["build"]] for row in rows]
            expected = registration["schedule"][series][workload]
            check.require(order == expected[:len(rows)], "diagnostic rows differ from the schedule")
            observation = {"registered": len(expected), "recorded": len(rows),
                           "delivery_complete": sum(r.get("ok") is True and r.get("stage") == "complete" for r in rows)}
            results[series][workload] = observation
            if len(rows) == count * 2:
                guest = check.read(path / "guest-scripts-sha256.json")
                check.require(all(guest.get(k) == v for k, v in registration["guest_scripts_sha256"].items()),
                              "diagnostic guest scripts differ from registration")
                candidate = registration["builds"]["candidate"]
                observation["workload"] = clean_cost.clean_verify.workload_report(
                    path, workload, count, candidate, lambda builds, _: clean_cost.check_builds(
                        builds, candidate, registration["accepted_core_sha256"]))
                for row in rows:
                    clean_cost.check_peers(path, row)
                observation["public_ech_sha256"] = clean_cost.check_public(path)
    return {"scope": "partial run; independent diagnostic only", "series": results}


def verify(archive, partial):
    registration = check.read(CANONICAL / "registration.json")
    with check.evidence_directory(archive) as raw:
        check.verify_files(raw, check.read(raw / "manifest.json")["sha256"])
        check.require(check.read(raw / "registration.json") == registration, "different registered inputs or order")
        if partial:
            return verify_partial(raw, registration)
        return clean_cost.verify(SimpleNamespace(output=raw, candidate_provenance=HERE.parent / "build.json",
                                                 accepted_core_sha256=registration["accepted_core_sha256"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--pack", type=Path, help="copy raw guest output from this run into a new archive")
    parser.add_argument("--compare", type=Path, help="check the rederived result against the published JSON")
    parser.add_argument("--partial", action="store_true", help="preserve incomplete attempts separately")
    args = parser.parse_args()
    if args.pack:
        pack(args.pack, args.archive, args.partial)
    result = verify(args.archive, args.partial)
    if args.compare:
        check.require(check.read(args.compare) == result, "published result differs from the raw archive")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
