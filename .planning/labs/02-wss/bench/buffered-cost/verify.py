#!/usr/bin/env python3
"""Recalculate the historical three clean-path WSS budgets for the admitted buffered binary."""

import argparse
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import re
import sys
from types import SimpleNamespace
from unittest.mock import patch
from uuid import UUID

HERE = Path(__file__).resolve().parent
WSS = HERE.parents[1]
BUILD = HERE.parent / "socket-profile/control/build.json"
CORE = "5bdc9a33d9aabf0bc4670e65a20c1cda23360f8cc81d319fd3cf2e7435690294"
BASE_CORE = "a9e4cd790d8892fb691ff81fe6d2776b812d9cea46f533420f0972c314845c24"
CLI = "9b64bb3a5b9ae7b1bd472f352ef53ffcbae3d83007f1699e1fa202befff93aac"
LIMITS = {"first_byte_p95_ms": 1.25, "goodput_median_mbps": .85, "wire_median_bytes": 1.20}
EXPECTED = {"main": {"short": 100, "bulk": 5}, "replay": {"short": 20, "bulk": 2}}
sys.path.insert(0, str(HERE.parent))
import clean_cost as cost
sys.path.insert(0, str(WSS.parent / "01-dpi"))
from check import evidence_directory, file_digest, read, require, verify_files


def load(name, path):
    spec = spec_from_file_location(name, path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def verify_runtime(row, public):
    candidate = row["build"] == "candidate"
    proof = row["buffered_cost"]
    require(set(proof) == {"client", "server"}, "missing runtime proof")
    client, server = proof["client"], proof["server"]
    require(client["pid"] != server["pid"] and client["write_buffer_env"] is None and not client["write_buffer_markers"],
            "unexpected client buffer setting or process")
    require(client["ca_sha256"] == public["ca.pem"] and server["leaf_sha256"] == public["leaf.pem"],
            "live WSS credentials differ from the verified leaf/CA")
    for key in ("peer_pin_sha256", "network_secret_sha256"):
        require(re.fullmatch(r"[a-f0-9]{64}", client[key]) and client[key] == server[key], f"{key} mismatch")
    for role, side in proof.items():
        require(side["pid"] == row["native_tls"][role]["pid"] and side["core_sha256"] == (CORE if candidate else BASE_CORE),
                f"{role}: wrong live ELF or process")
        require(side["secure_mode"] is True and side["enable_encryption"] is True, "peer admission disabled")
        keys = ["EASYTIER_LAB_WSS_ECH_CONFIG"] if role == "client" else [
            "EASYTIER_WSS_ECH_SERVER_CONFIG", "EASYTIER_WSS_ECH_SERVER_KEY"]
        config = "ech-config-list.bin" if role == "client" else "ech-config.bin"
        require(side["env_names"] == (keys if candidate else []) and
                side["ech_config_sha256"] == (public[config] if candidate else None), "different runtime ECH mode")
    if candidate:
        require(server["write_buffer_env"] == "16384", "candidate server buffer disabled or different")
        local, peer = row["dial"]["server_socket"]
        markers = [re.fullmatch(r"wss_server_write_buffer=(\d+) role=server local_addr=([^ ]+) peer_addr=([^ ]+)",
                                cost.ANSI.sub("", line).strip()) for line in server["write_buffer_markers"]]
        require(markers and all(m and m[1] == "16384" for m in markers)
                and any((m[2], m[3]) == (local, peer) for m in markers), "no buffer proof for delivering socket")
    else:
        require(server["write_buffer_env"] is None and not server["write_buffer_markers"], "baseline buffer enabled")
    return client["peer_pin_sha256"], client["network_secret_sha256"]


def verify_pair_identity(rows, public):
    require(len(rows) > 0 and len(rows) % 2 == 0, "missing member of adjacent pair")
    pins, secrets = set(), set()
    for first, second in zip(rows[::2], rows[1::2]):
        require(first["trial"] == second["trial"] and {first["build"], second["build"]} == {"candidate", "main"},
                "pair inventory differs")
        first_identity, second_identity = (verify_runtime(row, public) for row in (first, second))
        require(first_identity == second_identity, "peer identity changed within an adjacent pair")
        pin, secret = first_identity
        pins.add(pin)
        secrets.add(secret)
    return pins, secrets


def verify_vm(root):
    vm = read(root / "vm.json")
    require(vm["vcpus"] == 4 and vm["initial_interfaces"] == ["lo"] and vm["tmpdir"] == cost.SCRATCH,
            "wrong vCPU count, external interface or scratch location")
    boot = vm["boot_id"]
    require(str(UUID(boot)) == boot, "invalid VM boot ID")
    return boot


def verify_observations(raw):
    boots, identities, network_secrets, public_ids = {}, {}, {}, {}
    for series, loads in EXPECTED.items():
        series_boots, pins, secrets, pki, ech = set(), set(), set(), set(), set()
        for workload, expected in loads.items():
            path = raw / series / "evidence" / f"{series}-{workload}"
            series_boots.add(verify_vm(path))
            names = ("ca.pem", "leaf.pem", "ech-config.bin", "ech-config-list.bin")
            public = {name: file_digest(path / "public" / name) for name in names}
            pki.update((public["ca.pem"], public["leaf.pem"]))
            ech.add(public["ech-config.bin"])
            rows = [json.loads(line) for line in (path / "trials.jsonl").read_text().splitlines()]
            require(len(rows) == 2 * expected, "wrong attempt count")
            workload_pins, workload_secrets = verify_pair_identity(rows, public)
            pins.update(workload_pins)
            secrets.update(workload_secrets)
        require(len(series_boots) == 1 and len(ech) == 1, "VM or ECH material changed inside series")
        require(len(pins) == len(secrets) == sum(loads.values()), "peer pin or network secret reused across independent pairs")
        boots[series] = series_boots.pop()
        identities[series] = pins
        network_secrets[series] = secrets
        public_ids[series] = pki | ech
    require(boots["main"] != boots["replay"] and identities["main"].isdisjoint(identities["replay"])
            and network_secrets["main"].isdisjoint(network_secrets["replay"])
            and public_ids["main"].isdisjoint(public_ids["replay"]), "replay reused a primary VM or trust material")
    return {"vm_boot_ids": boots, "distinct_peer_pins": {k: len(v) for k, v in identities.items()},
            "distinct_network_secrets": {k: len(v) for k, v in network_secrets.items()},
            "runtime_verified_attempts": sum(2 * sum(n.values()) for n in EXPECTED.values())}


def verify_gates(result):
    require(result["limits"] == LIMITS and cost.COUNTS == EXPECTED and set(result["series"]) == set(EXPECTED),
            "changed budget or series")
    passed = 0
    for series, loads in EXPECTED.items():
        require(set(result["series"][series]) == set(loads), "changed workload inventory")
        for work, count in loads.items():
            obs = result["series"][series][work]
            require(all(x["delivered"] == x["attempted"] == count for x in obs["per_build"].values()),
                    "incomplete deliveries")
            gates = {}
            for name, limit in LIMITS.items():
                ratio = obs["per_build"]["candidate"][name] / obs["per_build"]["main"][name]
                require(obs["candidate_over_main"][name] == ratio, "reported budget ratio mismatch")
                gates[name] = ratio >= limit if name == "goodput_median_mbps" else ratio <= limit
            require(obs["gates"] == gates and obs["pass"] is all(gates.values()), "reported budget gate mismatch")
            passed += sum(gates.values())
    require(result["decision"] == ("PASS" if passed == 12 else "FAIL"), "wrong overall budget decision")
    return passed


def verify_admission(root, registration=None):
    gate = root / "admission"
    admission_driver = load("buffered_admission_driver", HERE / "admission/host.py")
    verifier = load("native_buffer_admission_check", HERE / "admission/verify.py")
    with patch.dict(sys.modules, {"host": admission_driver}):
        receipt = verifier.verify_archive(gate)
    require(receipt == read(gate / "result.json") and receipt["verified"] is True
            and receipt["accepted"] is True and receipt["candidate_build_sha256"] == file_digest(BUILD)
            and receipt["accepted_core_sha256"] == CORE and receipt["baseline_core_sha256"] == BASE_CORE
            and receipt["cli_sha256"] == CLI and len(receipt["trials"]) == 5,
            "admission result, tested binary, CLI or case count changed")
    linked = {"path": "evidence/buffered-cost/admission/result.json",
              "result_sha256": file_digest(gate / "result.json"), "archive_sha256": file_digest(gate / "raw.tar.gz"),
              "registration_sha256": file_digest(gate / "registration.json"), "core_sha256": CORE}
    require((registration is None or registration["admission"] == linked)
            and receipt["archive_sha256"] == linked["archive_sha256"] and receipt["registration_sha256"] == linked["registration_sha256"],
            "admission receipt is not the one pinned before the cost runs")
    with evidence_directory(gate) as raw:
        candidate = raw / "interop-candidate-valid"
        app = read(candidate / "delivery.json")
        left, right = (peers[0] for peers in app["tunnels"])
        server = verifier.native.tuple_from_cli(left, "resolved_remote_addr")
        client = verifier.native.tuple_from_cli(right, "resolved_remote_addr")
        marker = f"wss_server_write_buffer=16384 role=server local_addr={server} peer_addr={client}"
        require(marker in read(candidate / "native-wss.json")["processes"]["server"]["write_buffer_markers"],
                "admission buffer marker belongs to a different delivery socket")
        wrong_peer = raw / "interop-candidate-wrong-peer"
        sockets = {}
        for role in ("client", "server"):
            events = [cost.event_fields(line) for line in (wrong_peer / f"tls-{role}.log").read_text().splitlines()]
            sockets[role] = {(e["local_addr"], e["peer_addr"]) for e in events if e.get("wss_ech") == "accepted"
                             and e.get("role") == role and e.get("inner_name") == "wss.dpi.test"}
        common = sockets["server"] & {(remote, local) for local, remote in sockets["client"]}
        markers = read(wrong_peer / "native-wss.json")["processes"]["server"]["write_buffer_markers"]
        require(any(f"wss_server_write_buffer=16384 role=server local_addr={server} peer_addr={client}" in markers
                    for server, client in common), "wrong-pin rejection lacks a matching mutual ECH and buffer socket")
        boot = read(raw / "guest-environment.json")["boot_id"]
    return linked, boot


def verify_inputs(registration, driver):
    previous_path = WSS / "evidence/cost-clean/registration.json"
    previous = read(previous_path)
    candidate = read(BUILD)
    baseline = read(cost.BASELINE)
    require(registration["original_registration_sha256"] == file_digest(previous_path)
            and registration["base_sha256"] == previous["base_sha256"]
            and registration["seeds"] == previous["seeds"] == cost.SEEDS and registration["schedule"] == previous["schedule"],
            "changed original VM, seeds, or pairing")
    require(registration["candidate_build_sha256"] == file_digest(BUILD) and registration["accepted_core_sha256"] == CORE
            and candidate["executables"] == {"easytier-core": CORE, "easytier-cli": CLI}
            and baseline["executables"] == {"easytier-core": BASE_CORE, "easytier-cli": CLI}
            and baseline["source"] == "f3aae41ab55964847e90047597aa58452755aed6", "wrong baseline or buffered build")
    cost.check_builds(registration["builds"], candidate, CORE)
    require(registration["limits"] == LIMITS and registration["counts"] == EXPECTED
            and registration["sizes_bytes_per_direction"] == cost.clean_verify.SIZES
            and registration["vcpus"] == 4 and registration["ram_mib"] == 4096 and registration["external_nic"] is False
            and registration["mtu"] == 1280 and registration["tun"] == "dpitun"
            and registration["minimum_scratch_bytes"] == cost.SCRATCH_MIN_BYTES, "changed environment or budget")
    modes = {"main": {"client_ech": False, "server_ech": False, "server_buffer": None},
             "candidate": {"client_ech": True, "server_ech": True, "server_buffer": "16384"}}
    require(registration["modes"] == modes and registration["server_buffer_variable"] == "EASYTIER_LAB_WSS_SERVER_WRITE_BUFFER",
            "registered buffer or ECH mode differs")
    for key, sources in (("host_scripts_sha256", driver.HOST), ("guest_scripts_sha256", driver.STAGED)):
        require(registration[key] == {name: file_digest(path) for name, path in sources.items()}, f"{key} mismatch")


def verify_archive(root):
    registration = read(root / "registration.json")
    reg_sha = file_digest(root / "registration.json")
    driver = load("buffered_cost_driver", HERE / "host.py")
    verify_inputs(registration, driver)
    admission, gate_boot = verify_admission(root, registration)
    packed = root / "accepted"
    require((packed / "raw.tar.gz").is_file(), "missing full cost evidence archive")
    with evidence_directory(packed) as raw:
        verify_files(raw, read(raw / "manifest.json")["sha256"])
        require(file_digest(raw / "registration.json") == reg_sha and read(raw / "registration.json") == registration,
                "archived cost registration changed")
        # Reuse the same timing, payload, route, pair, outer-byte and trust checks as the original COST result.
        with patch.object(cost, "STAGED", driver.STAGED):
            report = cost.verify(SimpleNamespace(output=raw, candidate_provenance=BUILD, accepted_core_sha256=CORE))
        proof = verify_observations(raw)
        require(gate_boot not in proof["vm_boot_ids"].values(), "admission and budget used the same VM boot")
    passed = verify_gates(report)
    return {**report, "scope": "native clean WSS, admitted ECH and 16384-byte server buffer",
            "registration_sha256": reg_sha, "archive_sha256": file_digest(packed / "raw.tar.gz"),
            "accepted_core_sha256": CORE, "baseline_core_sha256": BASE_CORE, "cli_sha256": CLI,
            "admission": admission, "runtime": proof, "gates_passed": passed, "gates_total": 12}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--write-result", action="store_true", help="publish the first verified result (exclusive create)")
    modes.add_argument("--admission-only", action="store_true", help="check the accepted ELF and exact socket linkage")
    args = parser.parse_args()
    if args.admission_only:
        reg_path = args.evidence / "registration.json"
        admission, boot = verify_admission(args.evidence, read(reg_path) if reg_path.is_file() else None)
        print(json.dumps({"verified": True, "admission": admission, "vm_boot_id": boot}, indent=2, sort_keys=True))
        sys.exit(0)
    result = verify_archive(args.evidence)
    path = args.evidence / "result.json"
    if args.write_result:
        cost.write(path, result)
    elif path.exists():
        require(read(path) == result, "published result differs from the original observations")
    print(json.dumps(result, indent=2, sort_keys=True))
