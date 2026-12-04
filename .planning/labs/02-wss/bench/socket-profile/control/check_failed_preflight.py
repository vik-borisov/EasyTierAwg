#!/usr/bin/env python3
"""Reproduce the observed preflight-01 failure using the original control registration and archive."""
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("socket_receipt", HERE.parent / "check_collection.py")
receipt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(receipt)
old, require = receipt.old, receipt.require
import check


def verify(root):
    registration = old.read(root / "registration.json")
    require(registration["preflight"] and registration["causal_criteria"]["required_profile_pairs"] == 4,
            "unexpected registration")
    with check.evidence_directory(root) as raw:
        manifest = old.read(raw / "manifest.json")
        check.verify_files(raw, manifest["sha256"])
        reg_hash = old.file_digest(root / "registration.json")
        require(manifest["registration_sha256"] == reg_hash == old.file_digest(raw / "registration.json"),
                "archived registration changed")
        evidence = raw / "block1/evidence"
        old.verify_meta(evidence, registration, "block1", reg_hash)
        old.verify_public(evidence, registration["materials"]["block1"])
        old.verify_storage(evidence, registration)
        c, d = registration["schedule"]["block1"]
        require([c["mode"], d["mode"]] == list("CD") and [c["workload"], d["workload"]] == ["short", "short"],
                "wrong control modes or size")
        accepted = evidence / "slots" / c["id"]
        ok = old.verify_slot(accepted, c, registration, evidence)
        require(ok["ok"], "direct ECH control failed")
        receipt.slot_events(accepted)
        candidate = evidence / "slots" / d["id"]
        row = old.read(candidate / "row.json")
        procs = old.read(candidate / "processes.json")
        require(row["ok"] is False and row["stage"] == "overlay-admission"
                and row["timing_class"] == "unavailable" and row["tunnels"] == []
                and all(field not in row for field in ("a_to_b", "b_to_a", "transfer_start_ns"))
                and not (candidate / "server-syscalls.json").exists(), "unexpected failure stage")
        require(all(p["sha256"] == registration["builds"]["candidate"]["executables"]["easytier-core"]
                    for p in procs.values()) and procs["server"]["write_buffer_env"] == "16384"
                and procs["client"]["write_buffer_env"] is None, "binary or buffer setting changed")
        endpoints = {}
        for role in ("server", "client"):
            pairs = set()
            for line in (candidate / (role + ".log")).read_text().splitlines():
                event = old.clean_cost.event_fields(line)
                require(event["wss_ech"] == "accepted" and event["role"] == role
                        and event["inner_name"] == registration["inner_name"], "unexpected ECH event")
                pair = event["local_addr"], event["peer_addr"]
                pairs.add(pair if role == "server" else pair[::-1])
            endpoints[role] = pairs
        require(endpoints["server"] == endpoints["client"] and len(endpoints["server"]) == 2,
                "TLS ends differ")
        for local, peer in endpoints["server"]:
            marker = f"wss_server_write_buffer=16384 role=server local_addr={local} peer_addr={peer}"
            require(marker in procs["server"]["write_buffer_markers"], "no enabled-buffer marker on TLS socket")
        return {"registration_sha256": reg_hash, "archive_sha256": old.file_digest(root / "raw.tar.gz"),
                "C": {"accepted": True, "tls": ok["tls"], "each_direction_bytes": registration["sizes"]["short"],
                      "trace_verified": True},
                "D": {"accepted_ech_pairs": sorted(endpoints["server"]), "server_buffer_bytes": 16384,
                      "stage": row["stage"], "timing_class": row["timing_class"], "tunnels": row["tunnels"],
                      "tun_transfer_started": False}, "full_series_eligible": False}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1])), indent=2, sort_keys=True))
