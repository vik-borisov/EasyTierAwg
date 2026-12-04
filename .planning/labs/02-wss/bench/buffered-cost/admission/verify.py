#!/usr/bin/env python3
"""Reproduce the exact buffered WSS admission receipt from its saved offline guest archive."""

import argparse
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import re
import subprocess
import sys


HERE = Path(__file__).resolve().parent
WSS = HERE.parents[2]
PHASE1 = WSS.parent / "01-dpi"
sys.path.insert(0, str(PHASE1))
from check import evidence_directory, file_digest, read, require, verify_files

spec = spec_from_file_location("native_admission_check", WSS / "interop/verify.py")
native = module_from_spec(spec)
spec.loader.exec_module(native)
CORE = "5bdc9a33d9aabf0bc4670e65a20c1cda23360f8cc81d319fd3cf2e7435690294"
BUILD = WSS / "bench/socket-profile/control/build.json"
SWITCH = "EASYTIER_LAB_WSS_SERVER_WRITE_BUFFER"


def verify_buffer(raw, variant, negative, inputs):
    trial = raw / f"interop-{variant}-{negative or 'valid'}"
    proof = read(trial / "native-wss.json")
    peers = proof["processes"]
    expected_core = inputs["staged_sha256"]["candidate-core" if variant == "candidate" else "core"]
    marker_pairs = set()
    for role, process in peers.items():
        require(process["actual_core_sha256"] == process["sha256"] == expected_core,
                "live ELF differs from registered admission binary")
        flags = process["flags"]
        require(flags["mtu"] == 1280 and flags["dev_name"] == "dpitun" and flags["no_tun"] is False,
                "different TUN configuration")
        setting = "16384" if variant == "candidate" and role == "server" else None
        require(process["write_buffer_env"] == setting, "buffer set on a different peer or wrong mode")
        if variant == "candidate":
            keys = ["EASYTIER_LAB_WSS_ECH_CONFIG"] if role == "client" else [
                "EASYTIER_WSS_ECH_SERVER_CONFIG", "EASYTIER_WSS_ECH_SERVER_KEY"]
            require(process["env_names"] == keys, "different ECH environment")
        for line in process["write_buffer_markers"]:
            marker = re.fullmatch(r"wss_server_write_buffer=16384 role=server local_addr=(\S+) peer_addr=(\S+)", line)
            require(setting == "16384" and marker, "unexpected buffer marker")
            marker_pairs.add((marker[2], marker[1]))
        if setting is None:
            require(not process["write_buffer_markers"], "buffer marker appeared on the baseline or client")
    if variant == "candidate" and negative in (None, "wrong-peer"):
        address = native.ADDRESS
        accepted = set(re.findall(rf"wss_ech=accepted role=client local_addr={address} "
                                  rf"peer_addr={address} inner_name=wss\.dpi\.test(?=\s|$)",
                                  (trial / "tls-client.log").read_text()))
        require(marker_pairs & accepted, "server buffer not confirmed on the accepted ECH socket")
    return {"server_write_buffer": 16384 if variant == "candidate" else 0,
            "live_core_sha256": expected_core}


def verify_archive(root):
    root = Path(root)
    registration = read(root / "registration.json")
    candidate, baseline = read(BUILD), read(native.HERE.parents[2] / "spikes/014-merged-wss/evidence/merged-build.json")
    expected = {
        "schema": 1, "scope": "buffered native WSS admission",
        "cases": [list(case) for case in native.CASES], "external_nic": False,
        "buffer_variable": SWITCH, "server_buffer": "16384", "candidate_core_sha256": CORE,
        "candidate_build_sha256": file_digest(BUILD),
        "baseline_build_sha256": file_digest(native.HERE.parents[2] / "spikes/014-merged-wss/evidence/merged-build.json"),
        "image_sha256": read(PHASE1 / "provision/provision.json")["image_sha256"],
    }
    require(all(registration[key] == value for key, value in expected.items()), "admission registration changed")
    require(candidate["executables"]["easytier-core"] == CORE
            and registration["host_sha256"] == file_digest(HERE / "host.py")
            and registration["verifier_sha256"] == file_digest(Path(__file__))
            and registration["native_verifier_sha256"] == file_digest(native.HERE / "verify.py"),
            "admission build or source differs")
    import host as driver
    live = registration["staged_sha256"]
    require(all(live[name] == file_digest(path) for name, path in driver.GUEST_SOURCES.items())
            and registration["vm_sha256"] == file_digest(Path(driver.lab.load_vm().__file__)),
            "registered guest or VM scripts differ")
    require(live["candidate-core"] == CORE and live["core"] == baseline["executables"]["easytier-core"]
            and live["cli"] == baseline["executables"]["easytier-cli"] == candidate["executables"]["easytier-cli"],
            "different core or CLI")
    with evidence_directory(root) as raw:
        verify_files(raw, read(raw / "manifest.json")["sha256"])
        require(read(raw / "registration.json") == registration, "archived registration differs")
        inputs = read(raw / "inputs.json")
        require(inputs["registration_sha256"] == file_digest(root / "registration.json")
                and all(inputs[key] == registration[key] for key in ("staged_sha256", "image_sha256",
                            "candidate_build_sha256", "baseline_build_sha256")), "guest inputs changed")
        environment = read(raw / "guest-environment.json")
        require(environment["initial_interfaces"] == ["lo"] and environment["arch"] == "aarch64"
                and environment["default_routes"] == {"-4": "", "-6": ""}
                and re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", environment["boot_id"]),
                "guest is not a fresh isolated ARM64 environment")
        expected_trials = [f"interop-{v}-{n or 'valid'}" for v, n in native.CASES]
        seen = read(raw / "compatibility.json")
        require(seen["path"] == "open-veth" and [row["id"] for row in seen["results"]] == expected_trials
                and seen["staged_sha256"] == {key: live[key] for key in ("candidate-core", "cli", "core")},
                "incomplete admission schedule")
        require({p.name for p in raw.iterdir() if p.is_dir()} == {*expected_trials, "public"},
                "different trial inventory")
        require(file_digest(raw / "public/ca.pem") != file_digest(raw / "public/wrong-ca.pem")
                and file_digest(raw / "public/ech-config-list.bin") != file_digest(raw / "public/stale-ech-config-list.bin"),
                "negative control equals valid material")
        subprocess.run(["openssl", "verify", "-no_check_time", "-purpose", "sslserver",
                        "-CAfile", str(raw / "public/ca.pem"), "-verify_hostname", "wss.dpi.test",
                        str(raw / "public/leaf.pem")], check=True, capture_output=True, text=True)
        trusted = read(raw / expected_trials[0] / "native-wss.json")["processes"]["server"]["pin_sha256"]
        trials = [{**native.verify_trial(raw, inputs, variant, negative, trusted),
                   **verify_buffer(raw, variant, negative, inputs)} for variant, negative in native.CASES]
    return {"verified": True, "accepted": True, "scope": "buffered native WSS admission on an isolated clean link",
            "accepted_core_sha256": CORE, "baseline_core_sha256": live["core"], "cli_sha256": live["cli"],
            "registration_sha256": file_digest(root / "registration.json"),
            "archive_sha256": file_digest(root / "raw.tar.gz"),
            "candidate_build_sha256": file_digest(BUILD), "trials": trials}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("evidence", type=Path)
    args = cli.parse_args()
    result = verify_archive(args.evidence)
    if (args.evidence / "result.json").exists():
        require(result == read(args.evidence / "result.json"), "published admission receipt differs")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
