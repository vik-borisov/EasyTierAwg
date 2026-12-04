#!/usr/bin/env python3
"""Verify the one-variable server write-buffer control on native, admitted ECH sockets."""

import argparse
from collections import Counter
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import re
import statistics

HERE = Path(__file__).resolve().parent
spec = spec_from_file_location("socket_results", HERE.parent / "verify.py")
io = module_from_spec(spec)
spec.loader.exec_module(io)
diag, read, require = io.diag, io.read, io.require
MODES = {m: {"client_ech": True, "server_ech": True, "build": "candidate", "server_write_buffer": setting}
         for m, setting in (("C", None), ("D", "16384"))}
CRITERIA = {"completed_sendto_sizes": [24, 26], "max_D_over_C_counts": 0.1,
            "max_D_over_C_cpu_seconds_per_gib_exclusive": 1.0, "required_profile_pairs": 4,
            "min_block_median_untraced_goodput_D_over_C": 1.05, "required_blocks": 2}


def verify_inputs(reg, base, root):
    preflight = reg["preflight"]
    require(type(preflight) is bool and reg["schema"] == 3 and reg["modes"] == MODES and reg["causal_criteria"] == CRITERIA
            and reg["switch"] == "EASYTIER_LAB_WSS_SERVER_WRITE_BUFFER", "control modes or criteria changed")
    reference = read(base / "registration.json")
    require(reg["base_socket_registration_sha256"] == diag.file_digest(base / "registration.json"),
            "different reference experiment")
    inherited = ("base_sha256", "materials", "external_nic", "strict", "peer_pin", "inner_name", "outer_name",
                 "tun", "mtu", "vcpus", "ram_mib", "minimum_scratch_bytes", "trace", "prior_diagnosis_sha256")
    require(all(reg[k] == reference[k] for k in inherited), "changed reference topology, trust or tracing")
    build = reg["builds"]["candidate"]
    old = reference["builds"]["candidate"]
    artifacts = root if (root / "build.json").is_file() else HERE
    receipt = artifacts / "build.json"
    patch_name = (HERE / "server-buffer.patch").relative_to(diag.WSS).as_posix()
    new_patches = {**old["patches_sha256"], patch_name: diag.file_digest(artifacts / "server-buffer.patch")}
    require(diag.file_digest(receipt) == reg["control_build_sha256"] and read(receipt) == build
            and build["patches_sha256"] == new_patches
            and build["builder_sha256"] == diag.file_digest(HERE / "build.py")
            and build["native_builder_sha256"] == diag.file_digest(diag.WSS / "build.py")
            and build["causal_control"]["environment"] == reg["switch"]
            and build["causal_control"]["accepted_input_core_sha256"] == old["executables"]["easytier-core"],
            "control binary changed relative to its published build sources")
    require(reg["builds"]["main"] == reference["builds"]["main"] and
            build["executables"]["easytier-core"] != old["executables"]["easytier-core"]
            and all(build[k] == old[k] for k in ("cargo_lock_sha256", "target", "profile", "features", "source", "boringssl")),
            "unexpected build inputs for control binary")
    diag.clean_cost.check_builds(reg["builds"], build, build["executables"]["easytier-core"])
    driver = io.load_driver(HERE / "host.py")
    for key, sources in (("guest_scripts_sha256", driver.previous.GUEST), ("host_scripts_sha256", driver.previous.HOST)):
        require(reg[key] == {n: diag.file_digest(p) for n, p in sources.items()}, f"{key} mismatch")
    require(reg["seeds"] == driver.previous.BLOCKS and len(set(reg["seeds"].values())) == 2, "wrong control seeds")
    require(reg["sizes"] == ({"short": 262144} if preflight else {"bulk": 268435456}), "wrong transfer size")
    schedule = reg["schedule"]
    require(set(schedule) == ({"block1"} if preflight else set(diag.BLOCKS)), "missing control block")
    for block, slots in schedule.items():
        if preflight:
            require(len(slots) == 2 and [s["mode"] for s in slots] == list("CD") and
                    all(s["kind"] == "profile" and s["workload"] == "short" for s in slots), "invalid control preflight")
        else:
            expected = [driver.map_slot(s) for s in driver.instrument.schedule(block)]
            require(slots == expected and len({s["id"] for s in slots}) == 16, "control schedule differs from seed")
            for kind, copies in (("timing", 3), ("profile", 1)):
                require(Counter(s["order"] for s in slots if s["kind"] == kind and s["position"] == 1) ==
                        Counter(CD=copies, DC=copies), "unbalanced control schedule")


def verify_slot(folder, slot, reg, evidence):
    row = read(folder / "row.json")
    require(all(slot[k] == row[k] for k in diag.SLOT_KEYS) and row["ok"] is True,
            "control delivery failed or does not match registered slot")
    # Both modes use the admitted candidate TLS configuration. The recorded mode is checked above.
    accepted = dict(slot, mode="C")
    value = diag.verify_delivery(dict(row, mode="C"), accepted, reg["seeds"][slot["block"]])
    processes = diag.verify_processes(folder, accepted, reg, row)
    expected = verify_switch(processes, slot["mode"], row["dial"]["server_socket"])
    value.update({**slot, "ok": True, "dns_order": row["dns"]["order"], "server_write_buffer": expected,
                  "tls": diag.server_parameters(folder / "serverhello.pcap", row["dial"]["server_socket"])})
    require((folder / "profile.json").is_file() == (slot["kind"] == "profile"), "profile and timing slots mixed")
    if slot["kind"] == "profile":
        value["profile"] = diag.verify_profile(read(folder / "profile.json"), processes, row, diag.SIZES[slot["workload"]])
    return value


def verify_switch(processes, mode, socket):
    expected = MODES[mode]["server_write_buffer"]
    server, client = processes["server"], processes["client"]
    require(client["write_buffer_env"] is None and not client["write_buffer_markers"]
            and server["write_buffer_env"] == expected, "buffer switch set on wrong peer or different from registration")
    local, remote = socket
    markers = [re.fullmatch(r"wss_server_write_buffer=(\d+) role=server local_addr=(\S+) peer_addr=(\S+)",
                            diag.clean_cost.ANSI.sub("", line).strip()) for line in server["write_buffer_markers"]]
    require(markers and all(m and m[1] == (expected or "0") for m in markers)
            and any((m[2], m[3]) == (local, remote) for m in markers),
            "buffer switch not confirmed on observed socket")
    return expected


def preflight_report(raw, reg, reg_hash):
    block = "block1"
    evidence = raw / block / "evidence"
    boot = diag.verify_meta(evidence, reg, block, reg_hash)
    diag.verify_public(evidence, reg["materials"][block])
    diag.verify_storage(evidence, reg)
    slots, ciphers = {}, set()
    schedule = reg["schedule"][block]
    require({s["id"] for s in schedule} == {p.name for p in (evidence / "slots").iterdir()}, "wrong preflight inventory")
    for slot in schedule:
        folder = evidence / "slots" / slot["id"]
        row = read(folder / "row.json")
        if row["ok"] is True:
            value = verify_slot(folder, slot, reg, evidence)
            detail, hists = io.verify_trace(folder, row, value, reg)
            detail["positive_full_sendto_by_size"] = {str(n): hists["sendto"][n, n] for n in (24, 26)}
            value["server_io"] = detail
            ciphers.add(value["tls"]["cipher_suite"])
        else:
            require(all(row[k] == slot[k] for k in diag.SLOT_KEYS) and row["ok"] is False
                    and row["stage"] == "overlay-admission" and row["tunnels"] == [] and row["condition"] == "clean"
                    and not row["blocked_addresses"] and not row["fault_counters"]
                    and not any(k in row for k in ("a_to_b", "b_to_a", "admitted_ns", "transfer_start_ns", "transfer_end_ns")),
                    "unsubstantiated admission failure")
            profile = read(folder / "profile.json")
            require(not (folder / "server-events.bin.gz").exists() and not (folder / "server-syscalls.json").exists()
                    and all(not profile[k] for k in ("before", "after", "socket", "trace")), "failed slot contains transfer proof")
            events = [diag.clean_cost.event_fields(line) for line in (folder / "server.log").read_text().splitlines()]
            sockets = {(e["local_addr"], e["peer_addr"]) for e in events if e["wss_ech"] == "accepted"}
            require(sockets, "failed preflight has no substantiated TLS session")
            observations = []
            for socket in sorted(sockets):
                peers = diag.verify_processes(folder, dict(slot, mode="C"), reg, {"dial": {"server_socket": socket}})
                setting = verify_switch(peers, slot["mode"], socket)
                tls = diag.server_parameters(folder / "serverhello.pcap", socket)
                ciphers.add(tls["cipher_suite"])
                observations.append({"server": socket[0], "client": socket[1], "tls": tls,
                                     "mutual_ech_acceptance": True, "server_write_buffer": setting})
            value = {**slot, "ok": False, "stage": row["stage"], "confirmed_delivery": False,
                     "transfer_profile_available": False, "tls_sessions": observations}
        slots[slot["id"]] = value
    return {"boot_id": boot, "cipher_suites": sorted(ciphers), "slots": slots}


def evaluate(blocks, reference):
    observations = []
    timing = {}
    for block, result in blocks.items():
        fresh = result["untraced_goodput_d_over_c"]["median"]
        previous = reference["blocks"][block]["untraced_goodput_c_over_b"]["median"]
        require(0 < previous < 1 and fresh > 0, "invalid reference for estimated recovered gap")
        timing[block] = {"untraced_median_D_over_C": fresh, "previous_untraced_median_C_over_B": previous,
                         "estimated_recovered_fraction_of_prior_gap": (fresh - 1) / (1 / previous - 1),
                         "meets_prespecified_threshold": fresh >= CRITERIA["min_block_median_untraced_goodput_D_over_C"]}
        speeds = {}
        for label, series, modes in (("primary", reference["blocks"][block], "BC"), ("control", result, "CD")):
            for mode in modes:
                data = [v["goodput_mbps"] for v in series["slots"].values() if v["kind"] == "timing" and v["mode"] == mode]
                speeds[f"{label}_{mode}"] = statistics.median(data)
        timing[block]["unpaired_mode_medians_mbps"] = speeds
        deficit = speeds["primary_B"] - speeds["primary_C"]
        timing[block]["fraction_using_absolute_medians"] = (speeds["control_D"] - speeds["control_C"]) / deficit if deficit > 0 else None
        for pair in result["pairs"]:
            if pair["kind"] != "profile":
                continue
            c, d = (result["slots"][pair[m]]["server_io"] for m in "CD")
            counts = {m: sum(slot["positive_full_sendto_by_size"][str(n)] for n in CRITERIA["completed_sendto_sizes"])
                      for m, slot in (("C", c), ("D", d))}
            cpu = {m: slot["server_cpu_seconds_per_delivered_gib"] for m, slot in (("C", c), ("D", d))}
            require(counts["C"] > 0 and cpu["C"] > 0, "control-off sample has no measurable baseline")
            observations.append({"block": block, "group": pair["group"], "order": pair["order"], "full_24_26_sendto": counts,
                                 "D_over_C_full_24_26": counts["D"] / counts["C"], "cpu_seconds_per_delivered_gib": cpu,
                                 "D_over_C_cpu": cpu["D"] / cpu["C"],
                                 "small_send_gate": counts["D"] / counts["C"] <= CRITERIA["max_D_over_C_counts"],
                                 "cpu_gate": cpu["D"] / cpu["C"] < CRITERIA["max_D_over_C_cpu_seconds_per_gib_exclusive"]})
    require(len(observations) == CRITERIA["required_profile_pairs"] and len(timing) == CRITERIA["required_blocks"],
            "incomplete control comparison")
    gates = {"small_send_counts": all(p["small_send_gate"] for p in observations),
             "server_cpu": all(p["cpu_gate"] for p in observations),
             "untraced_goodput": all(p["meets_prespecified_threshold"] for p in timing.values())}
    return {"decision": "causal_control_passed" if all(gates.values()) else "causal_control_failed",
            "gates": gates, "profile_pairs": observations, "timing_blocks": timing,
            "recovered_fraction_basis": "Difference D/C minus one, divided by the original relative deficit B/C minus one. "
                                        "Ratios come from different VM series and different builds; this is a descriptive estimate."}


def verify(root):
    reg = read(root / "registration.json")
    base = diag.WSS / "evidence/socket-profile"
    verify_inputs(reg, base, root)
    reg_hash = diag.file_digest(root / "registration.json")
    require((root / "raw.tar.gz").is_file(), "missing control archive")
    with diag.evidence_directory(root) as raw:
        manifest = read(raw / "manifest.json")
        diag.verify_files(raw, manifest["sha256"])
        require(manifest["registration_sha256"] == reg_hash == diag.file_digest(raw / "registration.json"),
                "control registration changed")
        if reg["preflight"]:
            blocks = {"block1": preflight_report(raw, reg, reg_hash)}
        else:
            blocks = {b: io.block_report(raw, reg, reg_hash, b, ("C", "D"), verify_slot) for b in reg["schedule"]}
    require(len({b["boot_id"] for b in blocks.values()}) == len(blocks)
            and all(b["cipher_suites"] == ["0x1302"] for b in blocks.values()), "different TLS cipher or reused VM")
    out = {"scope": "native clean WSS, same-ELF admitted ECH server write-buffer control", "preflight": reg["preflight"],
           "registration_sha256": reg_hash, "archive_sha256": diag.file_digest(root / "raw.tar.gz"), "blocks": blocks}
    if reg["preflight"]:
        out["preflight_passed"] = all(v["ok"] for v in blocks["block1"]["slots"].values())
    else:
        primary = io.verify_archive(base)
        require(primary == read(base / "result.json") and primary["repeated_untraced_loss"],
                "reference result differs from the original B/C observations")
        require({b["boot_id"] for b in primary["blocks"].values()}.isdisjoint(b["boot_id"] for b in blocks.values()),
                "control reused a reference VM boot")
        out["reference_result_sha256"] = diag.file_digest(base / "result.json")
        out["control"] = evaluate(blocks, primary)
    return out


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--write-result", action="store_true")
    args = parser.parse_args()
    result = verify(args.archive)
    path = args.archive / "result.json"
    if args.write_result:
        diag.clean_cost.write(path, result)
    elif path.exists():
        require(read(path) == result, "published control result differs")
    print(json.dumps(result, indent=2, sort_keys=True))
