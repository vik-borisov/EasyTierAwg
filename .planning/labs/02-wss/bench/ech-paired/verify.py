#!/usr/bin/env python3
"""Recompute GSD 02-13 admission, paired delivery and counts from lab archives."""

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
WSS = HERE.parents[1]
PHASE1 = WSS.parent / "01-dpi"
SPEC = importlib.util.spec_from_file_location("paired_native_wss", WSS / "verify.py")
native = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(native)
check = native.check
require, read, sha = check.require, check.read, check.file_digest
ERRORS = native.ERRORS
RUNS = ("pilot", "block-1", "block-2")
ARMS = ("R", "N", "E")
MODES = ("off", "on")
CONTROLS = ("http-match", "http-pass", *check.CASES["wss"])
NEGATIVES = ("stale", "wrong-ca", "wrong-peer")
HEX = re.compile(r"[a-f0-9]{64}")
LAB_ADDRESSES = ("192.0.2.1", "198.51.100.2")
LAB_GATEWAYS = ("192.0.2.2", "198.51.100.1")
SERVER_TLS = {"R": "rustls", "N": "rustls", "E": "boringssl"}
BUILD_FILES = {
    "baseline": WSS.parents[1] / "spikes/014-merged-wss/evidence/merged-build.json",
    "candidate": WSS / "bench/socket-profile/control/build.json",
}


def expected_builds():
    baseline = read(BUILD_FILES["baseline"])["executables"]["easytier-core"]
    candidate = read(BUILD_FILES["candidate"])["executables"]["easytier-core"]
    return {"R": baseline, "N": candidate, "E": candidate}


def validate_identity(builds, staged):
    require(builds == expected_builds() and builds["R"] != builds["E"],
            "registered ELF does not match the baseline and buffered-candidate manifests")
    require(staged["core"] == builds["R"] and staged["candidate-core"] == builds["E"] and
            staged["cli"] == read(BUILD_FILES["baseline"])["executables"]["easytier-cli"],
            "staged ELF differs from registered variants")


def registration(root):
    data = read(root / "registration.json")
    require(data["schema"] == 1, "unknown registration schema")
    builds, staged = data["builds"], data["staged_sha256"]
    require(staged and all(HEX.fullmatch(digest) for digest in staged.values()),
            "missing staged file digests")
    validate_identity(builds, staged)
    require(data["image_sha256"] == read(PHASE1 / "provision/provision.json")["image_sha256"],
            "unexpected lab image")
    require(data["deadline_ns"] == check.DEADLINE and data["size_per_direction"] == check.SIZE,
            "registered delivery threshold differs from Phase 1")
    require(data["classifier_lock_sha256"] ==
            sha(PHASE1 / "evidence/matrix/registration-wss-awg/classifier-lock.json"),
            "lab control lock differs from WSS Phase 1")
    scripts = {path.name: path for directory in (WSS / "guest", PHASE1 / "guest")
               for path in directory.glob("*.py")}
    scripts.update({"paired_guest.py": HERE / "guest.py",
                    "dpi0_lab.py": native.host.baseline.BASELINE / "run_lab.py",
                    "dpi1_lab.py": native.host.baseline.SPIKES / "002-wss-https-edge/run_lab.py"})
    require(all(staged[name] == sha(source) for name, source in scripts.items()) and
            data["runner_sha256"] == sha(HERE / "host.py"), "runner or staged guest differs")
    for arm, variant in data["variants"].items():
        require(variant == {"source": check.REVISION, "server_tls": SERVER_TLS[arm],
                            "ech": arm == "E", "lab_write_buffer": 16384 if arm == "E" else None},
                f"{arm}: incorrect description of build differences")
    require(set(data["variants"]) == set(ARMS), "missing variant metadata")
    slots = data["slots"]
    validate_schedule(slots)
    return data


def validate_schedule(slots):
    check.verify_inventory(slots, [slot["id"] for slot in slots])
    require(tuple(dict.fromkeys(slot["run"] for slot in slots)) == RUNS, "unexpected or missing runs")
    for run in RUNS:
        rows = [slot for slot in slots if slot["run"] == run]
        modes = MODES[::-1] if run == "block-2" else MODES
        require(tuple(dict.fromkeys(row["arm"] for row in rows)) == modes and
                sum(left["arm"] != right["arm"] for left, right in zip(rows, rows[1:])) == 1,
                f"{run}: profile order differs")
        for mode in modes:
            validate_window(run, mode, [row for row in rows if row["arm"] == mode])


def validate_window(run, mode, rows):
    pilot = run == "pilot"
    expected_count = 1 if pilot else 10
    require(all(row["protocol"] == "wss" for row in rows), "unexpected protocol")
    before, after = rows[:len(CONTROLS)], rows[-len(CONTROLS):]
    for label, window in (("before", before), ("after", after)):
        require(Counter(row["case"] for row in window) == Counter(CONTROLS) and
                all(row["position"] == label for row in window), f"{run}/{mode}: missing {label} controls")
    overlays = rows[len(CONTROLS):-len(CONTROLS)]
    require(all(row["case"] == "overlay" and row["variant_id"] in ARMS and
                row["variant"] == ("candidate" if row["variant_id"] == "E" else "baseline")
                for row in overlays), "invalid variant registration")
    negatives = [row for row in overlays if row.get("negative")]
    expected_negatives = NEGATIVES if pilot and mode == "off" else ()
    require(Counter(row["negative"] for row in negatives) == Counter(expected_negatives) and
            all(row["variant_id"] == "E" for row in negatives), "unexpected negative controls")
    normal = [row for row in overlays if not row.get("negative")]
    require(len(normal) == expected_count * 3, f"{run}/{mode}: missing registered overlay rows")
    pairs = set()
    position_counts = Counter()
    for offset in range(0, len(normal), 3):
        triple = normal[offset:offset + 3]
        pair = triple[0]["pair"]
        require(re.fullmatch(r"[a-zA-Z0-9_-]+", pair) and pair not in pairs and
                all(row["pair"] == pair for row in triple) and
                set(row["variant_id"] for row in triple) == set(ARMS),
                f"{run}/{mode}: missing or misbound triple")
        pairs.add(pair)
        position_counts.update((i, row["variant_id"]) for i, row in enumerate(triple))
    if not pilot:
        for i in range(3):
            counts = [position_counts[i, arm] for arm in ARMS]
            require(max(counts) - min(counts) <= 1, f"{run}/{mode}: triple order is unbalanced")


def verify_buffer(proof, variant, active_port, trial):
    for role, record in proof["processes"].items():
        env, markers = record["write_buffer_env"], record["write_buffer_markers"]
        buffered = variant == "E" and role == "server"
        require(type(record["returncode"]) is int, f"{role}: missing process exit code")
        require(env == ("16384" if buffered else None), f"{role}: incorrect buffer setting")
        if not buffered:
            require(not markers, f"{role}: unexpected buffer binding")
        if buffered and active_port is not None:
            server = f"{trial['server_ip']}:{trial['server_port']}"
            client = f"{trial['client_ip']}:{active_port}"
            wanted = f"wss_server_write_buffer=16384 role=server local_addr={server} peer_addr={client}"
            require(wanted in markers, "no 16 KiB buffer evidence for delivering socket")


def validate_row(directory, slot, manifest, public, builds):
    row = read(directory / "row.json")
    require(all(row.get(key) == value for key, value in slot.items()) and
            row.get("negative") == slot.get("negative"), "attempt differs from registered slot")
    observed = check.check_trial(directory, slot)
    result = {**slot, "status": "valid", "row_sha256": sha(directory / "row.json"),
              "delivered": observed["delivered"], "matched": observed["matched"],
              "drop_proved": observed["drop_proved"], "wire_classes": observed["classes"]}
    if slot["case"] != "overlay":
        return result
    require((row["client_ip"], row["server_ip"], row["server_port"]) == (*LAB_ADDRESSES, 443),
            "unexpected lab endpoints")
    for i in range(2):
        routes = read(directory / f"underlay-{i}.json")
        require(len(routes) == 1, "ambiguous underlay route")
        route = routes[0]
        require((route["dst"], route["gateway"], route["dev"], route["prefsrc"]) ==
                (LAB_ADDRESSES[1 - i], LAB_GATEWAYS[i], "dpi-link", LAB_ADDRESSES[i]),
                "underlay differs from Phase 1")
    variant = slot["variant_id"]
    proof = read(directory / "native-wss.json")
    require(proof["variant_id"] == variant and proof["tls_server_backend"] == SERVER_TLS[variant],
            "native proof belongs to another variant or backend")
    for role in native.ROLES:
        require(proof["processes"][role]["sha256"] == builds[variant],
                f"{role}: executable differs from registered arm")
    profile = row["profile"]
    require(profile["strict_tls"] is True and profile["sni"] == native.INNER and
            profile["path"] == "/peer" and profile["ca_sha256"] == public["ca.pem"] and
            profile["leaf_sha256"] == public["leaf.pem"] and
            HEX.fullmatch(profile["peer_pubkey_sha256"]), "unexpected overlay profile")
    # The N arm uses the candidate executable installed separately under the name
    # 'core' so the existing native proof applies with its usual non-ECH profile.
    inputs = manifest["inputs"]
    proof_inputs = {
        **inputs, "staged_sha256": {**inputs["staged_sha256"], "core": builds[variant]}
    } if variant == "N" else inputs
    tls = native.native(directory, row, observed, proof_inputs, public)
    if variant != "E":
        handshakes = native.captured(directory / "left.pcap", row)
        require(all(not hello["ech"] for stream in handshakes.values() for hello in stream),
                "non-ECH arm sent an ECH extension")
    verify_buffer(proof, variant, tls["delivered_port"], row)
    result.update(stage=row["application"]["stage"], native=tls)
    return result


def validate_shared_configuration(verified):
    groups = defaultdict(list)
    for slot, path in verified:
        groups[(slot["arm"], slot["pair"])].append(path)
    for paths in groups.values():
        if len(paths) < 2:
            continue
        peers = [read(path / "native-wss.json")["processes"] for path in paths]
        keys = ("pin_sha256", "network_secret_sha256", "ca_sha256", "leaf_sha256",
                "flags", "listeners", "peers", "secure_mode")
        for role in native.ROLES:
            def static_inputs(group):
                return {key: group[role][key] for key in keys}
            require(all(static_inputs(group) == static_inputs(peers[0]) for group in peers),
                    f"{role}: trust or overlay configuration differs across paired trials")


def read_run(root, registered, run):
    slots = [slot for slot in registered["slots"] if slot["run"] == run]
    result = {"verified": False, "reasons": [], "attempts": [], "archive_sha256": None}
    archive = root / "raw.tar.gz"
    try:
        require(archive.is_file(), f"{run}: no frozen raw evidence archive")
        result["archive_sha256"] = sha(archive)
        with check.evidence_directory(root) as raw:
            manifest = check.verify_run(raw)
            inputs = manifest["inputs"]
            require(manifest["schedule"] == slots, f"{run}: staged schedule differs")
            require(inputs["image_sha256"] == registered["image_sha256"] and
                    inputs["staged_sha256"] == registered["staged_sha256"],
                    f"{run}: image, build or dependency differs from registration")
            runtime = read(raw / "guest-runtime.json")
            require(UUID(runtime["boot_id"]).int and runtime["initial_interfaces"] == ["lo"] and
                    type(runtime["vcpus"]) is int and runtime["vcpus"] > 0,
                    f"{run}: invalid isolated VM runtime")
            result.update(boot_id=runtime["boot_id"], vcpus=runtime["vcpus"],
                          engine={key: manifest["engine"][key] for key in
                                  ("version", "binary_sha256", "stock_config_sha256", "config_sha256")})
            public = native.public_inputs(raw, any(slot.get("negative") == "wrong-ca" for slot in slots))
            require(manifest["engine"]["test_ca_sha256"] == public["ca.pem"] and
                    manifest["engine"]["test_leaf_sha256"] == public["leaf.pem"],
                    f"{run}: engine trust evidence mismatches the archive")
            valid_normal = []
            for slot in slots:
                path = raw / "trials" / slot["id"]
                try:
                    item = validate_row(path, slot, manifest, public, registered["builds"])
                    if slot["case"] == "overlay" and not slot.get("negative"):
                        valid_normal.append((slot, path))
                except ERRORS as error:
                    item = {**slot, "status": "invalid", "reason": str(error).replace(str(raw), run)}
                    result["reasons"].append(f"{slot['id']}: {item['reason']}")
                result["attempts"].append(item)
            validate_shared_configuration(valid_normal)
            result["reasons"].extend(control_failures(result["attempts"]))
    except ERRORS as error:
        result["reasons"].append(str(error))
    result["verified"] = not result["reasons"] and len(result["attempts"]) == len(slots)
    return result


def control_failures(attempts):
    good = [item for item in attempts if item["status"] == "valid" and item["case"] == "overlay"
            and not item.get("negative")]
    reasons = []
    for row in good:
        if row["arm"] == "off" and (not row["delivered"] or row["drop_proved"]):
            reasons.append(f"{row['id']}: clean WSS control failed")
        if row["variant_id"] == "R":
            expected_drop = row["arm"] == "on"
            if not row["matched"] or row["drop_proved"] != expected_drop or row["delivered"] == expected_drop:
                reasons.append(f"{row['id']}: baseline OFF/ON response did not reproduce")
    return reasons


def delta(counts, baseline):
    if not all(counts[arm]["registered"] for arm in ("E", baseline)):
        return None
    # Keep integer/rational arithmetic for the acceptance threshold.
    return 100 * (Fraction(counts["E"]["delivered"], counts["E"]["registered"]) -
                  Fraction(counts[baseline]["delivered"], counts[baseline]["registered"]))


def summarize_block(result, registered_slots):
    by_id = {row["id"]: row for row in result["attempts"]}
    outputs = {}
    for mode in MODES:
        counts = {arm: dict(registered=0, delivered=0, not_delivered=0, invalid=0) for arm in ARMS}
        pairs = defaultdict(dict)
        stages = {arm: Counter() for arm in ARMS}
        for slot in registered_slots:
            if slot["arm"] != mode or slot["case"] != "overlay" or slot.get("negative"):
                continue
            arm = slot["variant_id"]
            row = by_id.get(slot["id"], {})
            invalid = row.get("status") != "valid"
            state = "invalid" if invalid else ("delivered" if row["delivered"] else "not_delivered")
            counts[arm]["registered"] += 1
            counts[arm][state] += 1
            pairs[slot["pair"]][arm] = {"id": slot["id"], "status": state}
            if state == "not_delivered":
                stages[arm][row["stage"]] += 1
        summary = {"counts": counts, "pairs": dict(pairs), "failure_stages": stages}
        for baseline in ("R", "N"):
            observed = delta(counts, baseline)
            summary[f"e_minus_{baseline.lower()}_pp"] = float(observed) if observed is not None else None
        outputs[mode] = summary
    return outputs


def verify(root, *, pilot_only=False):
    registered = registration(root)
    pilot = read_run(root / "pilot", registered, "pilot")
    result = {"schema": 1, "registration_sha256": sha(root / "registration.json"),
              "builds": registered["builds"], "variants": registered["variants"], "pilot": pilot}
    if pilot_only:
        return result
    main = {"status": "not_run", "reasons": [], "blocks": {}}
    result["main"] = main
    blocks = RUNS[1:]
    archives = {run for run in blocks if (root / run / "raw.tar.gz").is_file()}
    if not pilot["verified"]:
        require(pilot["archive_sha256"] is not None, "uncorroborated pilot stop: missing raw archive")
        require(not archives, "main archives were produced without a verified pilot")
        main["reasons"] = pilot["reasons"]
        return result
    require(archives, "verified pilot, but neither required block was recorded")
    run_ids = {pilot["boot_id"]}
    for run in blocks:
        block = read_run(root / run, registered, run)
        if block.get("boot_id"):
            if block["boot_id"] in run_ids:
                block["reasons"].append(f"{run}: reused VM boot identity")
            run_ids.add(block["boot_id"])
        if block.get("engine") != pilot["engine"] or block.get("vcpus") != pilot["vcpus"]:
            block["reasons"].append(f"{run}: execution environment differs from admitted pilot")
        block["verified"] = block["verified"] and not block["reasons"]
        block["modes"] = summarize_block(block, [slot for slot in registered["slots"] if slot["run"] == run])
        main["blocks"][run] = block
        main["reasons"].extend(block["reasons"])
    if main["reasons"]:
        main["status"] = "inconclusive"
    else:
        passes = [delta(block["modes"]["on"]["counts"], "R") >= 20 for block in main["blocks"].values()]
        main["status"] = "observed_pass" if all(passes) else "observed_fail"
    return result


def write_result(root, report):
    with tempfile.NamedTemporaryFile("w", dir=root, prefix=".result-", delete=False) as output:
        try:
            output.write(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
            output.close()
            Path(output.name).replace(root / "result.json")
        finally:
            Path(output.name).unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--pilot", action="store_true", help="check the pilot before running main blocks")
    parser.add_argument("--write-result", action="store_true")
    parser.add_argument("root", nargs="?", type=Path)
    args = parser.parse_args()
    if args.self_test:
        from test_verify import self_test
        print(json.dumps(self_test()))
        return
    if args.root is None or (args.pilot and args.write_result):
        parser.error("provide the evidence root; --write-result requires a full check")
    try:
        report = verify(args.root, pilot_only=args.pilot)
        if args.write_result:
            write_result(args.root, report)
        elif not args.pilot:
            require(read(args.root / "result.json") == report, "saved result differs from recomputation")
        if args.pilot:
            pilot = report["pilot"]
            print(json.dumps({"verified": pilot["verified"], "archive_sha256": pilot["archive_sha256"],
                              "attempts": len(pilot["attempts"]), "reasons": pilot["reasons"]}, ensure_ascii=False))
            if not pilot["verified"]:
                raise SystemExit(1)
        else:
            main_report = report["main"]
            summary = {run: {mode: block["modes"][mode]["counts"] for mode in MODES}
                       for run, block in main_report["blocks"].items()}
            print(json.dumps({"status": main_report["status"], "reasons": main_report["reasons"],
                              "delivery": summary}, ensure_ascii=False))
    except ERRORS as error:
        parser.exit(1, f"invalid evidence: {error}\n")


if __name__ == "__main__":
    main()
