#!/usr/bin/env python3
"""Verify the separate three-slot instrument preflight from its packed evidence."""
import argparse
import importlib.util
import json
from pathlib import Path

spec = importlib.util.spec_from_file_location("wss_cost_diagnosis", Path(__file__).with_name("verify.py"))
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)
from check import evidence_directory, verify_files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    with evidence_directory(args.archive) as raw:
        manifest = verify.read(raw / "manifest.json")
        verify_files(raw, manifest["sha256"])
        reg = verify.read(raw / "registration.json")
        reg_hash = verify.file_digest(raw / "registration.json")
        verify.require(reg_hash == verify.file_digest(args.archive / "registration.json") ==
                       manifest["registration_sha256"], "preflight registrations differ")
        slots = reg["schedule"]["block1"]
        verify.require(len(slots) == 3 and {s["mode"] for s in slots} == set("ABC") and
                       all((s["kind"], s["workload"]) == ("profile", "short") for s in slots),
                       "unexpected preflight schedule")
        evidence = raw / "block1/evidence"
        verify.verify_meta(evidence, reg, "block1", reg_hash)
        verify.verify_public(evidence, reg["materials"]["block1"])
        verify.verify_storage(evidence, reg)
        checked = []
        for slot in slots:
            folder = evidence / "slots" / slot["id"]
            result = verify.verify_slot(folder, slot, reg, evidence)
            verify.require(result["ok"], f"{slot['id']}: preflight failed: {result}")
            processes = verify.read(folder / "processes.json")
            checked.append({"id": slot["id"], "mode": slot["mode"], "tls": result["tls"],
                            "profile": {role: {"pid": processes[role]["pid"], **fields}
                                        for role, fields in result["profile"].items()}})
    print(json.dumps({"scope": "technical instrument preflight", "registration_sha256": reg_hash,
                      "slots": checked}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
