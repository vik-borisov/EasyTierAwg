#!/usr/bin/env python3
"""Verify the QUIC integration design and independently check the six smoke trials."""

import argparse
from copy import deepcopy
import json
from pathlib import Path
import re
import signal
import subprocess
import tempfile

import smoke_host as runner
import quic_version as quic
import wire_evidence as wire


HERE = Path(__file__).resolve().parent
REQUIREMENTS = {"udp-demux", "manual-config", "quic-transport", "peer-admission", "rfc9369"}
VERSIONS = {"v1": "0x00000001", "v2": "0x6b3343cf"}
require, read = runner.check.require, runner.check.read
sha = runner.check.file_digest


def git(checkout, *args):
    return subprocess.check_output(["git", "-C", str(checkout), *args], text=True).strip()


def verify_design(design):
    base = design["base_revision"]
    product = Path(design["product_checkout"])
    uri = runner.BASE_URI
    require(bool(re.fullmatch(r"[a-f0-9]{40}", base)), "full base commit required")
    require(design["base_ref"] == "origin/main" and git(runner.REPO, "rev-parse", design["base_ref"]) == base,
            "recorded origin/main differs from the base")
    require(Path(design["planning_checkout"]) == runner.REPO and product.is_dir(), "missing product checkout")
    require(git(product, "branch", "--show-current") == design["product_branch"] and
            git(product, "merge-base", "HEAD", base) == base, "product checkout is not based on recorded main")
    client, listener = design["client"], design["listener"]
    require(client == {"default": uri, "explicit_v2": uri + "?version=2", "fallback_to_v1": False},
            "wrong client version contract")
    require(listener == {"default": uri, "allow_v2": uri + "?allow_v2=true",
                         "allowed_versions": ["v1", "v2"], "discovered_peer": uri}, "wrong listener contract")
    require(all(design["uri_rules"][rule] for rule in ("fragment", "invalid_or_repeated_query", "discovery")),
            "missing URI persistence or validation contract")
    dependency = design["quinn_proto"]
    source = product / dependency["path"]
    require(source.is_relative_to(product) and (source / "Cargo.toml").is_file() and
            (source / "LICENSE-APACHE").is_file() and (source / "LICENSE-MIT").is_file() and
            re.fullmatch(r"[a-f0-9]{64}", dependency["crate_sha256"]), "missing pinned, licensed dependency")
    require(dependency["version"] == "0.11.19" and dependency["origin"].endswith("quinn-proto-0.11.19.crate"),
            "wrong dependency provenance")


def check_processes(folder, slot, registration, observed):
    require(set(observed) == {"client", "server"}, "missing peer process")
    for role, record in observed.items():
        name = "candidate-core" if slot["variant"] == "v2" else "core"
        require(record["samefile"] is True and record["sha256"] == registration["core_sha256"] and
                record["binary"] == name == Path(record["exe"]).name and
                record["assigned_namespace"] == record["netns_inode"] > 0 and
                type(record["pid"]) is int and record["pid"] > 0 and
                type(record["returncode"]) is int and record["returncode"] in (0, -signal.SIGTERM),
                f"{role}: wrong live ELF, PID, namespace or exit status")
        flags = record["flags"]
        require(record["secure"] is True and flags["enable_encryption"] is True and flags["no_tun"] is False
                and flags["disable_p2p"] is True and flags["mtu"] == 1280, f"{role}: wrong peer profile")
        require(record["peers"] == ([slot["client_uri"]] if role == "client" else []) and
                record["listeners"] == ([slot["listener_uri"]] if role == "server" else []),
                f"{role}: effective URI differs from the declared configuration")
        require(not (folder / f"pin-{role}.log").read_text().strip(), f"{role}: reported peer pin failure")
    client, server = observed["client"], observed["server"]
    require(client["pid"] != server["pid"] and client["netns_inode"] != server["netns_inode"],
            "endpoints must be separate processes and namespaces")
    for key in ("peer_pin_sha256", "secret_sha256"):
        require(client[key] == server[key] and re.fullmatch(r"[a-f0-9]{64}", server[key]),
                f"missing or mismatched {key}")


def check_delivery(folder, row, endpoint):
    require(endpoint == row["application"] and endpoint["nonce"] == row["pair"],
            "endpoint receipt and registered payload differ")
    require(endpoint["delivered"] is True and runner.check.verify_overlay(folder, row, endpoint),
            "two complete TUN receipts within four seconds are required")
    return endpoint["b_to_a"]["last_byte_monotonic_ns"] - row["t0_ns"]


def check_version(version, expected):
    require(version["proposed_versions"] == [expected] and version["negotiated_version"] == expected,
            "client proposal or reciprocal wire handshake does not match the selected version")


def check_socket(folder, role, port, pid):
    lines = (folder / f"sockets-{role}.txt").read_text().splitlines()
    require(type(port) is int and 0 < port <= 65535 and any(
        len(line.split()) >= 5 and line.split()[3].rsplit(":", 1)[-1] == str(port)
        and f"pid={pid}," in line for line in lines), f"{role}: native core UDP socket is missing")


def verify_trial(folder, slot, registration):
    row, endpoint = read(folder / "row.json"), read(folder / "endpoint.json")
    require(all(row.get(key) == value for key, value in slot.items()) and
            (row["client_ip"], row["server_ip"], row["server_port"], row["l4"]) ==
            ("192.0.2.1", "192.0.2.2", 443, "UDP"), "runtime trial differs from registration")
    observed = read(folder / "processes.json")
    check_processes(folder, slot, registration, observed)
    elapsed = check_delivery(folder, row, endpoint)
    for side in ("left", "right"):
        require(wire.capture(folder, side, row), f"{side}: no complete UDP capture")
    version = quic.read_version(folder, row)
    check_version(version, VERSIONS[slot["variant"]])
    check_socket(folder, "server", row["server_port"], observed["server"]["pid"])
    check_socket(folder, "client", quic.cli_port(row), observed["client"]["pid"])
    return {
        "id": slot["id"], "variant": slot["variant"], "application_ns": elapsed,
        "version": version, "admitted": True, "routes": endpoint["routes"],
        "a_to_b": endpoint["a_to_b"], "b_to_a": endpoint["b_to_a"],
        "uris": {"client": slot["client_uri"], "listener": slot["listener_uri"]},
        "elf_sha256": {role: record["sha256"] for role, record in observed.items()},
        "returncodes": {role: record["returncode"] for role, record in observed.items()},
    }


def verify_smoke(evidence, builds):
    registration = read(evidence / "registration.json")
    expected = runner.schedule()
    staged = registration["staged_sha256"]
    require(builds["design_sha256"] == sha(HERE / "design.json") and
            registration["runner_sha256"] == sha(Path(runner.__file__)) and
            all(staged[name] == sha(source) for name, source in runner.source_files().items()),
            "smoke or build provenance differs from the checked-in inputs")
    require(registration["schema"] == 1 and registration["schedule"] == expected and
            registration["source_revision"] == builds["product_revision"] and
            registration["deadline_ns"] == runner.check.DEADLINE and
            registration["size_per_direction"] == runner.check.SIZE and registration["external_nic"] is False,
            "evidence registration differs from the integrated build or smoke contract")
    require(registration["image_sha256"] == read(runner.PHASE1 / "provision/provision.json")["image_sha256"],
            "unregistered guest image")
    require(registration["core_sha256"] == staged["core"] == staged["candidate-core"] ==
            builds["executables"]["easytier-core"] and registration["cli_sha256"] == staged["cli"] ==
            builds["executables"]["easytier-cli"], "staged binary differs from the build attestation")
    require({item["name"] for item in builds["regressions"] if item["exit"] == 0} >= REQUIREMENTS and
            all(item["exit"] == 0 for item in builds["regressions"]), "required product regressions are incomplete")
    with runner.check.evidence_directory(evidence) as raw:
        manifest = read(raw / "manifest.json")
        runner.check.verify_files(raw, manifest["sha256"])
        require(read(raw / "inputs.json") == manifest["inputs"] == registration and
                read(raw / "schedule.json") == manifest["schedule"] == expected, "guest inputs differ from registration")
        guest = read(raw / "guest-runtime.json")
        require(guest["initial_interfaces"] == ["lo"] and guest["boot_id"], "guest isolation is unconfirmed")
        require({path.name for path in (raw / "trials").iterdir()} == {slot["id"] for slot in expected},
                "missing or extra trial directory")
        trials = [verify_trial(raw / "trials" / slot["id"], slot, registration) for slot in expected]
    return {
        "verified": True, "product_revision": builds["product_revision"], "guest": guest,
        "regressions": builds["regressions"], "attempts": trials,
        "raw_sha256": sha(evidence / "raw.tar.gz"), "registration_sha256": sha(evidence / "registration.json"),
    }


def self_test():
    def rejected(function, *args):
        try:
            function(*args)
        except (ValueError, FileNotFoundError):
            return
        raise ValueError(f"{function.__name__} accepted a corrupted fixture")

    slots = runner.schedule()
    require(len(slots) == 6 and all(sum(s["variant"] == variant for s in slots) == 3 for variant in VERSIONS),
            "smoke schedule must contain three trials per version")
    slot = slots[0]
    versions = {"proposed_versions": [VERSIONS["v1"]], "negotiated_version": VERSIONS["v1"]}
    check_version(versions, VERSIONS["v1"])
    rejected(check_version, versions, VERSIONS["v2"])
    digest = "1" * 64
    observed = {}
    with tempfile.TemporaryDirectory() as work:
        folder = Path(work)
        for index, role in enumerate(("client", "server"), 1):
            (folder / f"pin-{role}.log").touch()
            observed[role] = {
                "pid": index + 10, "netns_inode": index, "assigned_namespace": index, "returncode": -15,
                "samefile": True, "sha256": digest, "binary": "core", "exe": "/lab/core",
                "secure": True, "flags": {"enable_encryption": True, "no_tun": False, "disable_p2p": True, "mtu": 1280},
                "peers": [slot["client_uri"]] if role == "client" else [],
                "listeners": [slot["listener_uri"]] if role == "server" else [],
                "peer_pin_sha256": digest, "secret_sha256": digest,
            }
        check_processes(folder, slot, {"core_sha256": digest}, observed)
        bad = deepcopy(observed)
        bad["client"]["sha256"] = "0" * 64
        rejected(check_processes, folder, slot, {"core_sha256": digest}, bad)
        endpoint = {
            "nonce": slot["pair"], "delivered": True, "tunnels": [[{"tunnel_type": "quic"}]] * 2,
            "routes": ["10.203.42.2 dev dpitun src 10.203.42.1", "10.203.42.1 dev dpitun src 10.203.42.2"],
        }
        for index, (role, side, field) in enumerate((
                ("client", "server", "a_to_b"), ("server", "client", "b_to_a")), 1):
            endpoint[field] = {
                "bytes": runner.check.SIZE, "sha256": runner.check.expected_hash(role, slot["pair"]),
                "first_byte_monotonic_ns": 10 * index, "last_byte_monotonic_ns": 10 * index + 1,
            }
            (folder / f"rx-{side}.json").write_text(json.dumps(endpoint[field]))
        row = dict(slot, application=endpoint, t0_ns=1, end={"mono_ns": 8_000_000_000, "error_ns": 0})
        require(check_delivery(folder, row, endpoint) == 20, "valid receipt fixture failed")
        endpoint["b_to_a"]["last_byte_monotonic_ns"] = 4_000_000_002
        (folder / "rx-client.json").write_text(json.dumps(endpoint["b_to_a"]))
        rejected(check_delivery, folder, row, endpoint)
        (folder / "rx-client.json").unlink()
        rejected(check_delivery, folder, row, endpoint)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--design", action="store_true")
    mode.add_argument("--self-test", action="store_true")
    mode.add_argument("--smoke", type=Path)
    args = parser.parse_args()
    if args.design:
        verify_design(read(HERE / "design.json"))
    elif args.self_test:
        self_test()
    else:
        result = verify_smoke(args.smoke, read(HERE / "builds.json"))
        print(json.dumps(result, indent=2, sort_keys=True))
        return
    print(json.dumps({"verified": True}))


if __name__ == "__main__":
    main()
