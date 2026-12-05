#!/usr/bin/env python3
"""Recompute the registered, offline QUICv1/v2 delivery comparison."""

import argparse
from collections import Counter, defaultdict
from fractions import Fraction
import importlib.util
import json
from pathlib import Path
import re
import sys
import tempfile
from uuid import UUID


HERE = Path(__file__).resolve().parent
QUIC = HERE.parent
LABS = QUIC.parent
PHASE1 = LABS / "01-dpi"
SPIKES = LABS.parent / "spikes"
MEASURE = QUIC / "measure"
sys.path.insert(0, str(MEASURE))
spec = importlib.util.spec_from_file_location("native_measure_verify", MEASURE / "verify.py")
native = importlib.util.module_from_spec(spec)
try:
    spec.loader.exec_module(native)
finally:
    sys.path.remove(str(MEASURE))

check = native.check
require, read, sha = check.require, check.read, check.file_digest
RUNS = ("pilot", "block-1", "block-2")
MODES = ("off", "on")
VERSIONS = ("v1", "v2")
CONTROLS = ("http-match", "http-pass", *check.CASES["quic"])
ADMISSION = {"valid-pin", "wrong-pin", "matching-secret", "wrong-secret"}
H3_SHA = "2f3799797c246a3bf96baa7a387b85df27cac0f94cbc7f7be448184ae4664fc2"
BASELINE = SPIKES / "014-merged-wss/evidence/merged-build.json"
CANDIDATE = QUIC / "native/build.json"
PROVISION = PHASE1 / "quic-dpi/provision.json"
CLASSIFIER_LOCK = PHASE1 / "quic-dpi/classifier-lock.json"
IPS = ("192.0.2.1", "198.51.100.2")
GATEWAYS = ("192.0.2.2", "198.51.100.1")


def validate_window(run, arm, slots):
    pilot = run == "pilot"
    n_controls = len(CONTROLS)
    for label, rows in (("before", slots[:n_controls]), ("after", slots[-n_controls:])):
        require(Counter(row["case"] for row in rows) == Counter(CONTROLS)
                and all(row["position"] == label and "variant" not in row
                        and "authentication" not in row for row in rows),
                f"{run}/{arm}: wrong {label} controls")
    overlays = slots[n_controls:-n_controls]
    require(all(row["case"] == "overlay" and row["position"] in ("measurement", "admission")
                and row["variant"] in VERSIONS for row in overlays), "unexpected overlay slot")
    measurements = [row for row in overlays if row["position"] == "measurement"]
    expected_pairs = 1 if pilot else 10
    require(len(measurements) == 2 * expected_pairs and
            all(row["authentication"] == "network-secret" for row in measurements),
            f"{run}/{arm}: wrong registered measurement inventory")
    require(len({row["pair"] for row in measurements}) == expected_pairs, "repeated measurement pair")
    first_variants = Counter()
    for left, right in zip(measurements[::2], measurements[1::2]):
        require(left["pair"] == right["pair"] and {left["variant"], right["variant"]} == set(VERSIONS),
                f"{run}/{arm}: unpaired versions")
        first_variants[left["variant"]] += 1
    if not pilot:
        require(first_variants == {"v1": 5, "v2": 5}, f"{run}/{arm}: trial order is unbalanced")
    admissions = [row for row in overlays if row["position"] == "admission"]
    expected_admissions = {(version, profile) for version in VERSIONS for profile in ADMISSION}
    if pilot and arm == "off":
        require(Counter((row["variant"], row["authentication"]) for row in admissions)
                == Counter(expected_admissions), "missing or repeated pilot admission checks")
    else:
        require(not admissions, "admission controls are restricted to the clean pilot")


def validate_schedule(slots):
    check.verify_inventory(slots, [slot["id"] for slot in slots])
    require(all(slot["protocol"] == "quic" and re.fullmatch(r"[a-zA-Z0-9_-]+", slot["pair"])
                for slot in slots), "unexpected protocol or pair identity")
    require(tuple(dict.fromkeys(slot["run"] for slot in slots)) == RUNS, "missing or unexpected blocks")
    for run in RUNS:
        rows = [slot for slot in slots if slot["run"] == run]
        mode_order = MODES[::-1] if run == "block-2" else MODES
        require(tuple(dict.fromkeys(slot["arm"] for slot in rows)) == mode_order and
                sum(left["arm"] != right["arm"] for left, right in zip(rows, rows[1:])) == 1,
                f"{run}: unregistered mode sequence")
        for arm in MODES:
            validate_window(run, arm, [slot for slot in rows if slot["arm"] == arm])


def registration(path):
    data = read(path)
    v1, v2 = read(BASELINE), read(CANDIDATE)
    builds = data["builds"]
    require(data["schema"] == 1 and builds ==
            {"v1": v1["executables"]["easytier-core"], "v2": v2["executables"]["easytier-core"]},
            "unexpected schema or registered executable")
    require(v1["source"] == v2["source"] == check.REVISION and
            v1["target"] == v2["target"] and v1["profile"] == v2["profile"] == "release",
            "unexpected pinned build identity")
    require(data["image_sha256"] == read(PROVISION)["image_sha256"] and
            data["classifier_lock_sha256"] == sha(CLASSIFIER_LOCK), "wrong pinned VM or classifier")
    require(data["deadline_ns"] == check.DEADLINE and data["size_per_direction"] == check.SIZE,
            "the paired run differs from the original deadline or workload")
    seeds = data["seeds"]
    require(set(seeds) == set(RUNS) and all(type(value) is int for value in seeds.values()) and
            len(set(seeds.values())) == len(RUNS), "missing or reused trial seeds")
    staged = data["staged_sha256"]
    require(all(re.fullmatch(r"[a-f0-9]{64}", digest) for digest in staged.values()),
            "invalid staged input digest")
    require((staged["core"], staged["candidate-core"], staged["cli"], staged["h3-control"]) ==
            (builds["v1"], builds["v2"], v1["executables"]["easytier-cli"], H3_SHA),
            "staged executable or historical HTTP/3 control differs")
    require(data["variants"] == {
        "v1": {"source": v1["source"], "features": v1["features"], "version": native.V["v1"]},
        "v2": {"source": v2["source"], "features": v2["features"], "version": native.V["v2"],
               "patches_sha256": v2["patches_sha256"]},
    }, "registered variant metadata differs from the underlying builds")
    dependencies = {
        "dpi0_lab.py": SPIKES / "001-dpi-baseline/run_lab.py",
        "dpi1_lab.py": SPIKES / "002-wss-https-edge/run_lab.py",
        "quic_paired_guest.py": HERE / "guest.py",
        "interop_guest.py": MEASURE / "interop_guest.py",
        "admission_guest.py": MEASURE / "admission_guest.py",
        "ndpi-provision.json": PROVISION,
        "classifier-lock.json": CLASSIFIER_LOCK,
    }
    dependencies.update({source.name: source for source in (PHASE1 / "guest").glob("*.py")})
    for name in ("ndpi_guest.py", "marker-only-off.rules", "marker-only-on.rules"):
        dependencies[name] = CLASSIFIER_LOCK.parent / name
    require(all(staged[name] == sha(source) for name, source in dependencies.items()),
            "staged guest, policy or provisioning source differs from the registered fixture")
    require(data["runner_sha256"] == sha(HERE / "host.py"), "runner differs from registration")
    validate_schedule(data["slots"])
    return data


def verify_underlay(path, row):
    require((row["client_ip"], row["server_ip"], row["server_port"]) == (*IPS, 443),
            "unregistered underlay endpoints")
    for index in range(2):
        routes = read(path / f"underlay-{index}.json")
        require(len(routes) == 1, "ambiguous underlay route")
        route = routes[0]
        require((route["dst"], route["gateway"], route["dev"], route["prefsrc"]) ==
                (IPS[1 - index], GATEWAYS[index], "dpi-link", IPS[index]),
                "underlay differs from the original lab route")


def version_and_admission(slot, native_result, trial):
    wanted = native.V[slot["variant"]]
    require(native_result["offered_versions"] == [wanted] and
            native_result["delivered"] == trial["delivered"], "visible version or recorded delivery differs")
    if trial["delivered"]:
        require(native_result["negotiated_version"] == wanted and native_result["admitted"] is True,
                "delivering peer lacks corroborated handshake or admission")
    expected = {"wrong-pin": "pin-rejected", "wrong-secret": "secret-rejected"}
    if slot["authentication"] in expected:
        require(native_result["admission_check"] == expected[slot["authentication"]] and
                native_result["admitted"] is False and not native_result["receipts"] and
                native_result["handshakes_before_rejection"], "negative admission lacks expected isolated rejection")
    elif slot["position"] == "admission":
        require(trial["delivered"], "positive admission missing independent delivery")


def validate_row(path, slot, inputs):
    raw = read(path / "row.json")
    require(all(raw.get(k) == v for k, v in slot.items()) and raw["classifier"] == "ndpi",
            "attempt differs from its registered slot or classifier")
    verify_underlay(path, raw)
    observed = check.check_trial(path, slot)
    counts = Counter()
    for flow in observed["flows"]:
        counts.update(flow.get("decisions", {}))
    result = {**slot, "status": "valid", "row_sha256": sha(path / "row.json"),
              "backend": observed["backend"], "delivered": observed["delivered"],
              "matched": observed["matched"], "crossed": observed["crossed"],
              "drop_proved": observed["drop_proved"], "classes": observed["classes"],
              "accepted_packets": counts["accept"], "dropped_packets": counts["drop"]}
    if slot["case"] == "overlay":
        require(observed["backend"] == "ndpi" and sum(counts.values()) > 0,
                "overlay lacks correlated classifier decisions")
        processes = read(path / "processes.json")
        require(all(type(process["returncode"]) is int for process in processes.values()),
                "missing peer process exit code")
        # A blocked trial can establish the offered version without completing a handshake.
        native_result = native.inspect_slot(path, slot, inputs)
        version_and_admission(slot, native_result, observed)
        result.update(native=native_result, stage=raw["application"]["stage"])
    return result


def control_failures(attempts):
    reasons = []
    groups = defaultdict(list)
    valid_main = [row for row in attempts if row["status"] == "valid" and row["position"] == "measurement"]
    for row in valid_main:
        groups[row["arm"], row["pair"]].append(row)
        if row["arm"] == "off" and (not row["delivered"] or row["drop_proved"]):
            reasons.append(f"{row['id']}: clean delivery control failed")
        if row["arm"] == "on" and row["variant"] == "v1" and not row["delivered"] and not row["drop_proved"]:
            reasons.append(f"{row['id']}: baseline failure lacks a correlated drop")
    if not any(row["arm"] == "on" and row["variant"] == "v1" and row["drop_proved"]
               and not row["delivered"] for row in valid_main):
        reasons.append("no reproducible v1 delivery loss with a correlated drop")
    for pair in groups.values():
        if len(pair) == 2 and pair[0]["native"]["credential_sha256"] != pair[1]["native"]["credential_sha256"]:
            reasons.append(f"{pair[0]['pair']}: paired network identity differs")
    for profile in sorted(ADMISSION):
        controls = [row for row in attempts if row["status"] == "valid"
                    and row["position"] == "admission" and row["authentication"] == profile]
        if len(controls) == 2 and controls[0]["native"]["credential_sha256"] != controls[1]["native"]["credential_sha256"]:
            reasons.append(f"{profile}: paired admission credentials differ")
    return reasons


def verify_inputs(inputs, data, receipt):
    require(inputs["classifier"] == "ndpi" and inputs["registration_sha256"] == receipt and
            inputs["image_sha256"] == data["image_sha256"] and inputs["staged_sha256"] == data["staged_sha256"] and
            inputs["candidate_build"] == read(CANDIDATE), "runtime differs from frozen paired inputs")
    require(inputs["candidate_build"]["executables"]["easytier-core"] == data["builds"]["v2"] and
            inputs["ndpi_provision_sha256"] == sha(PROVISION), "runtime QUICv2 or nDPI provenance differs")


def verify_run(directory, data, receipt, run):
    slots = [slot for slot in data["slots"] if slot["run"] == run]
    archive_path = directory / "raw.tar.gz"
    result = {"verified": False, "archive_sha256": None, "reasons": [], "attempts": []}
    raw = None
    try:
        require(archive_path.is_file(), f"{run}: missing registered evidence archive")
        result["archive_sha256"] = sha(archive_path)
        with check.evidence_directory(directory) as raw:
            manifest = check.verify_run(raw)
            require(manifest["schedule"] == slots, f"{run}: archived schedule differs from registration")
            verify_inputs(manifest["inputs"], data, receipt)
            runtime = read(raw / "guest-runtime.json")
            require(UUID(runtime["boot_id"]).int and runtime["initial_interfaces"] == ["lo"] and
                    type(runtime["vcpus"]) is int and runtime["vcpus"] > 0, "missing isolated guest runtime proof")
            result.update(boot_id=runtime["boot_id"], vcpus=runtime["vcpus"],
                          engine_config_sha256=manifest["engine"]["config_sha256"])
            for slot in slots:
                try:
                    observed = validate_row(raw / "trials" / slot["id"], slot, manifest["inputs"])
                except native.ERRORS as error:
                    reason = str(error).replace(str(raw), run)
                    observed = {**slot, "status": "invalid", "reason": reason}
                    result["reasons"].append(f"{slot['id']}: {reason}")
                result["attempts"].append(observed)
            result["reasons"].extend(control_failures(result["attempts"]))
    except native.ERRORS as error:
        reason = str(error)
        if raw is not None:
            reason = reason.replace(str(raw), run)
        result["reasons"].append(reason)
    result["verified"] = not result["reasons"] and len(result["attempts"]) == len(slots)
    return result


def summarize(result, slots):
    by_id = {row["id"]: row for row in result["attempts"] if row["status"] == "valid"}
    output = {}
    for arm in MODES:
        counts = {}
        for version in VERSIONS:
            selected = [slot for slot in slots if slot["arm"] == arm and
                        slot["position"] == "measurement" and slot["variant"] == version]
            verified = [by_id[slot["id"]] for slot in selected if slot["id"] in by_id]
            delivered = sum(row["delivered"] for row in verified)
            counts[version] = {"registered": len(selected), "delivered": delivered,
                               "not_delivered": len(verified) - delivered, "invalid": len(selected) - len(verified),
                               "matched": sum(row["matched"] for row in verified),
                               "drop_proved": sum(row["drop_proved"] for row in verified),
                               "accepted_packets": sum(row["accepted_packets"] for row in verified),
                               "dropped_packets": sum(row["dropped_packets"] for row in verified)}
        delta = 100 * (Fraction(counts["v2"]["delivered"], counts["v2"]["registered"]) -
                       Fraction(counts["v1"]["delivered"], counts["v1"]["registered"]))
        output[arm] = {"counts": counts, "gain_pp": float(delta), "gain_ge_20": delta >= 20}
    return output


def verify(root, pilot_only=False):
    path = root / "registration.json"
    registered = registration(path)
    receipt = sha(path)
    pilot = verify_run(root / "pilot", registered, receipt, "pilot")
    result = {"schema": 1, "registration_sha256": receipt, "builds": registered["builds"], "pilot": pilot}
    if pilot_only:
        return result
    main = {"status": "not_run", "reasons": [], "blocks": {}, "cost": "not_run",
            "cost_reason": "pilot_inconclusive"}
    result["main"] = main
    archives = {run for run in RUNS[1:] if (root / run / "raw.tar.gz").is_file()}
    if not pilot["verified"]:
        require(pilot["archive_sha256"] and not archives, "unsubstantiated pilot stop or ungated main")
        main["reasons"] = pilot["reasons"]
        return result
    require(archives, "verified pilot, awaiting registered main blocks")
    boot_ids = {pilot["boot_id"]}
    for run in RUNS[1:]:
        block = verify_run(root / run, registered, receipt, run)
        if block.get("boot_id"):
            if block["boot_id"] in boot_ids:
                block["reasons"].append(f"{run}: previous VM reused")
            boot_ids.add(block["boot_id"])
        if block.get("vcpus") != pilot["vcpus"]:
            block["reasons"].append(f"{run}: vCPU count differs")
        if block.get("engine_config_sha256") != pilot["engine_config_sha256"]:
            block["reasons"].append(f"{run}: engine configuration differs")
        block["verified"] = block["verified"] and not block["reasons"]
        block["modes"] = summarize(block, [slot for slot in registered["slots"] if slot["run"] == run])
        main["blocks"][run] = block
        main["reasons"].extend(block["reasons"])
    if main["reasons"]:
        main.update(status="inconclusive", cost_reason="main_inconclusive")
    elif all(block["modes"]["on"]["gain_ge_20"] for block in main["blocks"].values()):
        main.update(status="observed_pass", cost="pending", cost_reason="delivery_gate_passed")
    else:
        main.update(status="observed_fail", cost_reason="gate_no_delivery_gain")
    return result


def write_result(root, report):
    with tempfile.NamedTemporaryFile("w", dir=root, prefix=".result-", delete=False) as output:
        try:
            json.dump(report, output, ensure_ascii=False, indent=2, sort_keys=True)
            output.write("\n")
            output.close()
            Path(output.name).replace(root / "result.json")
        finally:
            Path(output.name).unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--self-test", action="store_true")
    mode.add_argument("--pilot", action="store_true")
    mode.add_argument("--write-result", action="store_true")
    parser.add_argument("root", nargs="?", type=Path)
    args = parser.parse_args()
    if args.self_test:
        from test_verify import self_test
        print(json.dumps(self_test()))
        return
    if args.root is None:
        parser.error("provide the evidence root")
    try:
        report = verify(args.root, pilot_only=args.pilot)
        if args.pilot:
            pilot = report["pilot"]
            print(json.dumps({"verified": pilot["verified"], "archive_sha256": pilot["archive_sha256"],
                              "attempts": len(pilot["attempts"]), "reasons": pilot["reasons"]}))
            if not pilot["verified"]:
                raise SystemExit(1)
            return
        if args.write_result:
            write_result(args.root, report)
        else:
            require(read(args.root / "result.json") == report, "saved result differs from recomputation")
        main_report = report["main"]
        print(json.dumps({"status": main_report["status"], "cost": main_report["cost"],
                          "cost_reason": main_report["cost_reason"], "reasons": main_report["reasons"],
                          "delivery": {run: block["modes"] for run, block in main_report["blocks"].items()}}))
    except native.ERRORS as error:
        parser.exit(1, f"invalid evidence: {error}\n")


if __name__ == "__main__":
    main()
