#!/usr/bin/env python3
"""Recalculate the 02-10 stop decision and its historical WSS receipts offline."""

import argparse
import json
from pathlib import Path
import subprocess
import sys

WSS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(WSS.parent / "01-dpi"))
from check import file_digest, read, require


def recalculate(name, evidence):
    script = WSS / "bench" / name / "verify.py"
    result = json.loads(subprocess.check_output([sys.executable, "-B", str(script), str(evidence)], text=True))
    require(result == read(evidence / "result.json"), f"{name} result does not match the archive")
    return result


def reference(path):
    return {"path": path.relative_to(WSS).as_posix(), "sha256": file_digest(path)}


def derive(root):
    diagnosis_root = WSS / "evidence/tls-constructor"
    diagnosis = recalculate("tls-constructor", diagnosis_root)
    require(diagnosis["decision"] in {"identified", "inconclusive"} and diagnosis.get("fix_target") is None,
            "a proposed correction requires a separate effect and admission receipt")
    for name in ("gate", "admission", "cost"):
        require(not (root / name).exists(), f"{name} has evidence and cannot be marked not run")

    previous_root = WSS / "evidence/buffered-cost"
    previous = recalculate("buffered-cost", previous_root)
    admission_path = previous_root / "admission/result.json"
    admission = read(admission_path)
    require(previous["decision"] == "FAIL" and (previous["gates_passed"], previous["gates_total"]) == (8, 12),
            "the previous budget result changed")
    require(admission["accepted"] and admission["verified"] and len(admission["trials"]) == 5
            and previous["admission"]["result_sha256"] == file_digest(admission_path)
            and previous["accepted_core_sha256"] == admission["accepted_core_sha256"],
            "the previous admission receipt belongs to a different build")

    reason = diagnosis.get("fix_target_reason")
    if reason is None:
        reason = (f"Preregistered timing checks qualified {diagnosis['slots_verified']} of "
                  f"{diagnosis['registered_slots']} scheduled main slots. No specific correction was verified.")
    return {
        "plan": "02-10",
        "decision": "stop_before_acceptance",
        "diagnosis": {
            **reference(diagnosis_root / "result.json"),
            "decision": diagnosis["decision"],
            "stage": diagnosis["stage"],
            "main": diagnosis["main"],
            "registered_slots": diagnosis["registered_slots"],
            "slots_verified": diagnosis["slots_verified"],
            "slots_delivered": diagnosis["slots_delivered"],
            "archive_sha256": diagnosis.get("archive_sha256"),
            "pilot": diagnosis["pilot"],
        },
        "correction": {"status": "not_run", "reason": reason, "accepted_core_sha256": None},
        "gate": {"status": "not_run", "reason": "No justified correction was selected."},
        "admission": {"status": "not_run", "reason": "There is no corrected ELF to admit."},
        "cost": {"status": "not_run", "reason": "There is no corrected ELF with verified effect and admission."},
        "historical": {
            "cost": {**reference(previous_root / "result.json"), "verdict": "FAIL", "passed": 8, "total": 12},
            "admission": {**reference(admission_path), "core_sha256": admission["accepted_core_sha256"],
                          "passed": 5, "total": 5},
        },
        "delivery": "unmeasured",
        "WSS-01": "open",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--write-result", action="store_true")
    args = parser.parse_args()
    result = derive(args.evidence)
    path = args.evidence / "decision.json"
    if args.write_result:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("x") as output:
            print(json.dumps(result, indent=2, sort_keys=True), file=output)
    else:
        require(read(path) == result, "published 02-10 decision differs from verified receipts")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
