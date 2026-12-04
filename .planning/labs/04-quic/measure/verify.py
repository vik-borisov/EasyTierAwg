#!/usr/bin/env python3
"""Verify offline QUIC interoperability evidence, or replay a recorded classifier observation."""

import argparse
from collections import Counter
from contextlib import redirect_stdout
import importlib
import io
import json
from pathlib import Path
import re
import shutil
import sys
import tarfile
import tempfile

import host
import check
import quic_version as quic
import wire_evidence

V = {"v1": "0x00000001", "v2": "0x6b3343cf"}
ERRORS = (OSError, ValueError, KeyError, TypeError, IndexError, tarfile.TarError, EOFError)
require, read = check.require, check.read


def identity(directory, row, inputs):
    observed = read(directory / "processes.json")
    binary = "candidate-core" if row["variant"] == "v2" else "core"
    auth = row["authentication"]
    pinned = auth in ("valid-pin", "wrong-pin")
    require(set(observed) == {"client", "server"}, "missing peer process")
    uri = f"quic://{row['server_ip']}:443"
    for role, p in observed.items():
        require(p["samefile"] is True and p["binary"] == binary and Path(p["exe"]).name == binary and
                p["sha256"] == inputs["staged_sha256"][binary] and type(p["pid"]) is int and p["pid"] > 0 and
                p["assigned_namespace"] == p["netns_inode"] > 0, f"{role}: wrong live executable or netns")
        flags = p["flags"]
        require(flags["enable_encryption"] is True and flags["no_tun"] is False and flags["mtu"] == 1280 and
                flags["disable_p2p"] is True and p["secure"] == pinned,
                f"{role}: unexpected transport/admission profile")
        require(p["peers"] == ([uri] if role == "client" else []) and
                p["listeners"] == ([uri] if role == "server" else []), f"{role}: unexpected URI")
        if not pinned:
            require(p["peer_pin_sha256"] is None, f"{role}: baseline was changed to explicit pinning")
        else:
            require(re.fullmatch(r"[a-f0-9]{64}", p["peer_pin_sha256"]), f"{role}: missing public key proof")
    a, b = observed["client"], observed["server"]
    require(a["assigned_namespace"] != b["assigned_namespace"] and a["pid"] != b["pid"], "identical endpoint process")
    require(all(re.fullmatch(r"[a-f0-9]{64}", p["secret_sha256"]) for p in (a, b)) and
            ((a["secret_sha256"] != b["secret_sha256"]) == (auth == "wrong-secret")),
            "network credentials do not match the declared trial")
    if pinned:
        require((a["peer_pin_sha256"] == b["peer_pin_sha256"]) == (auth == "valid-pin"), "wrong pin relation")
    sockets = (directory / "sockets-server.txt").read_text().splitlines()
    require(any(len(line.split()) >= 5 and re.sub(r"%dpi-link(?=:\d+$)", "", line.split()[3]) in
                (f"{row['server_ip']}:443", "0.0.0.0:443", "*:443", "[::]:443") and
                f"pid={b['pid']}," in line for line in sockets), "native core does not own UDP 443")
    return observed


def inspect_slot(directory, slot, inputs):
    row = read(directory / "row.json")
    require(all(row.get(k) == v for k, v in slot.items()) and row["l4"] == "UDP" and row["server_port"] == 443,
            "metadata or transport differ from registered slot")
    app = read(directory / "endpoint.json")
    require(app == row["application"] and app["nonce"] == slot["pair"], "wrong endpoint evidence or payload identity")
    processes = identity(directory, row, inputs)
    datagrams = {}
    for side in ("left", "right"):
        packets = wire_evidence.capture(directory, side, row)
        datagrams[side] = {role: sum(len(times) for (key, _, _), times in packets.items()
                                     if key[0] == row[role + "_ip"]) for role in ("client", "server")}
    delivered = check.verify_overlay(directory, row, app)
    require(delivered == app["delivered"], "delivery and independent payload checks disagree")
    version = quic.read_version(directory, row)
    require(version["proposed_versions"], "no visible client QUIC Initial")
    active = quic.cli_port(row)
    wanted = V[row["variant"]]
    if delivered:
        require(active and version["negotiated_version"] == wanted, "accepted native socket negotiated a different/unknown version")
        pid = processes["client"]["pid"]
        sockets = (directory / "sockets-client.txt").read_text().splitlines()
        require(any(len(line.split()) >= 5 and line.split()[3].rsplit(":", 1)[-1] == str(active)
                    and f"pid={pid}," in line for line in sockets), "active CLI UDP port does not belong to native client")
    receipts = [side for side in ("client", "server") if (directory / f"rx-{side}.json").exists()]
    pin_failure = bool(re.search(r"(?:pinned remote static pubkey mismatch|peer static pubkey mismatch)",
                                 (directory / "pin-client.log").read_text(), re.I))
    admitted = None
    before_rejection = []
    admission_check = "not-tested"
    secret_failure = {}
    if "admission_guest.py" in inputs["staged_sha256"]:
        for side in ("client", "server"):
            lines = (directory / f"secret-{side}.log").read_text().splitlines()
            require(all(re.fullmatch(r"(authentication failed: invalid network secret proof|invalid network secret digest|"
                r"foreign network secret mismatch|secret[- ]digest mismatch|network identity (?:mismatch|not match)|"
                r"network secret(?:s)? (?:mismatch|does not match)|network name mismatch)", s, re.I) for s in lines),
                f"{side}: unexpected network credential diagnostic")
            secret_failure[side] = sorted(set(lines))
    if row["authentication"] in ("wrong-pin", "wrong-secret"):
        left, right = (quic.read_headers(directory / f"{side}.pcap", row) for side in ("left", "right"))
        ports = {h.port for h in left if h.kind == "initial" and h.direction == "client"}
        for port in sorted(ports):
            for value, _, _ in quic.confirmed_chains(left, right, port):
                before_rejection.append({"client_port": port, "version": quic.version_text(value)})
        if delivered or receipts or any(app["tunnels"]):
            admitted, admission_check = True, "unexpected-admission"
        elif not before_rejection:
            admission_check = ("not-reached-no-server-datagram" if all(s["server"] == 0 for s in datagrams.values())
                               else "transport-completion-unconfirmed")
            require(not pin_failure and not any(secret_failure.values()), "admission diagnostic without completed transport")
        else:
            require(all(c["version"] == wanted for c in before_rejection), "incorrect version before admission attempt")
            admitted = False
            specific = pin_failure if row["authentication"] == "wrong-pin" else any(
                marker.lower() not in ("invalid network secret digest", "network name mismatch")
                for markers in secret_failure.values() for marker in markers)
            admission_check = ("pin-rejected" if row["authentication"] == "wrong-pin" else "secret-rejected") if specific else "no-overlay-after-handshake-cause-unconfirmed"
    elif delivered:
        require(not pin_failure, "specific peer rejection accompanied claimed delivery")
        admitted = True
    return {"delivered": delivered, "admitted": admitted, "stage": app["stage"], "negotiated_version": version["negotiated_version"],
            "offered_versions": version["proposed_versions"], "receipts": receipts, "client_port": active,
            "handshakes_before_rejection": before_rejection, "peer_pin_rejection": pin_failure,
            "admission_check": admission_check, "network_secret_diagnostic": secret_failure, "captured_udp_datagrams": datagrams,
            "credential_sha256": {role: {k: processes[role][k] for k in ("secret_sha256", "peer_pin_sha256")}
                                  for role in ("client", "server")}}


def clean(path, mode, snapshot=None):
    root = path / "evidence" if (path / "evidence/manifest.json").is_file() else path
    expected = host.schedule(mode)
    errors = []
    inputs = {}
    if snapshot is None and (path.parent / "build-snapshot").is_dir():
        snapshot = path.parent / "build-snapshot"
    with check.evidence_directory(root) as raw:
        try:
            host.register()
            manifest = read(raw / "manifest.json")
            inputs = read(raw / "inputs.json")
            check.verify_files(raw, manifest["sha256"])
            require(read(raw / "schedule.json") == manifest["schedule"] == expected and inputs == manifest["inputs"],
                    "inputs or schedule differ")
            require(inputs["build"] == read(host.lab.BUILD), "noncanonical baseline")
            base, candidate, staged = inputs["build"], inputs["candidate_build"], inputs["staged_sha256"]
            host.check_candidate(candidate, base, snapshot)
            require(candidate["source"] == base["source"] and candidate["target"] == base["target"] and
                    candidate["profile"] == base["profile"] and "quic-v2-lab" in candidate["features"] and
                    staged["candidate-core"] == candidate["executables"]["easytier-core"] != staged["core"] and
                    staged["core"] == base["executables"]["easytier-core"] and staged["cli"] == base["executables"]["easytier-cli"],
                    "unexpected build, feature or staged binaries")
            scripts = {name: snapshot / "guest" / name if snapshot else src for name, src in host.source_files(mode == "admission").items()}
            require(inputs["image_sha256"] == read(host.PHASE1 / "provision/provision.json")["image_sha256"] and
                    all(staged[name] == check.file_digest(src) for name, src in scripts.items()), "guest sources/image changed")
            actual = sorted(p.name for p in (raw / "trials").iterdir() if p.is_dir())
            require(actual == sorted(s["id"] for s in expected), "missing or extra trial rows")
        except ERRORS as error:
            errors.append(str(error))
        attempts = []
        for slot in expected:
            result = dict(slot)
            directory = raw / "trials" / slot["id"]
            if not directory.is_dir():
                result.update(status="unrun")
            else:
                try:
                    result.update(inspect_slot(directory, slot, inputs), status="valid")
                except ERRORS as error:
                    result.update(status="invalid", reason=str(error))
            attempts.append(result)
    if mode == "admission":
        complete = [a for a in attempts if a["status"] == "valid"]
        for case in ("valid-pin", "wrong-pin", "matching-secret", "wrong-secret"):
            pair = [a for a in complete if a["authentication"] == case]
            if len(pair) == 2 and pair[0]["credential_sha256"] != pair[1]["credential_sha256"]:
                errors.append(f"{case}: credentials changed between v1 and v2")
        for key in ("secret_sha256", "peer_pin_sha256"):
            values = {a["credential_sha256"]["server"][key] for a in complete
                      if a["credential_sha256"]["server"][key] is not None}
            if len(values) > 1:
                errors.append(f"server {key} changed within the admission comparison")
    valid = not errors and all(r["status"] == "valid" for r in attempts)
    negative = {"wrong-pin": "pin-rejected", "wrong-secret": "secret-rejected"}
    compatible = valid and all(r["admission_check"] == negative[r["authentication"]] if r["authentication"] in negative
                               else r["delivered"] for r in attempts)
    return {"verified": valid, "compatible": compatible, "mode": mode, "condition": "clean isolated native peers",
            "errors": errors, "registered": len(attempts), "status_counts": dict(Counter(r["status"] for r in attempts)),
            "attempts": attempts}


def classifier_archive(path):
    """Replay stored nDPI telemetry. No traffic is generated and no policy is loaded."""
    with check.evidence_directory(path) as raw:
        manifest = check.verify_run(raw)
        require(manifest["inputs"].get("classifier") == "ndpi", "expected archived locked nDPI observations")
        require("candidate_build" not in manifest["inputs"] and all("variant" not in s for s in manifest["schedule"]),
                "this replay entry point supports Phase 1 baseline observations")
        rows = []
        for slot in manifest["schedule"]:
            directory = raw / "trials" / slot["id"]
            try:
                trial = check.check_trial(directory, slot)
                out = {"id": slot["id"], "arm": slot["arm"], "case": slot["case"], "status": "valid",
                       "matched": trial["matched"], "drop_proved": trial["drop_proved"], "rule_id": trial["rule_id"],
                       "recorded_endpoint_delivered": trial["delivered"]}
                if slot["case"] == "overlay":
                    version = quic.read_version(directory, read(directory / "row.json"))
                    out.update(proposed_versions=version["proposed_versions"], negotiated_version=version["negotiated_version"])
            except ERRORS as error:
                out = {"id": slot["id"], "status": "invalid", "reason": str(error)}
            rows.append(out)
        return {"verified": all(r["status"] == "valid" for r in rows), "condition": "offline replay of recorded observations",
                "source_core_sha256": manifest["inputs"]["staged_sha256"]["core"],
                "classifier_sha256": manifest["engine"]["ndpi"]["classifier_lock_sha256"], "attempts": rows}


def archive_set(root):
    results = []
    for attempt, modes in (("attempt-01", ("pilot",)), ("attempt-02", host.MODES)):
        for mode in modes:
            path = root / attempt / mode
            saved = (path.parent if attempt == "attempt-01" else path) / "verification.json"
            replay = clean(path, mode)
            require(read(saved) == replay and replay["verified"], f"{attempt}/{mode}: retained observation differs from replay")
            counts = {variant: {"registered": 0, "delivered": 0} for variant in V}
            for slot in replay["attempts"]:
                counter = counts[slot["variant"]]
                counter["registered"] += 1
                counter["delivered"] += int(slot["delivered"])
            results.append({"attempt": attempt, "mode": mode, "compatible": replay["compatible"],
                            "archive_sha256": check.file_digest(path / "raw.tar.gz"), "counts": counts})
    return {"verified": True, "scope": "reproduction of five saved isolated-link observations", "runs": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--self-test", action="store_true")
    action.add_argument("--interop", type=Path)
    action.add_argument("--classifier-evidence", type=Path)
    action.add_argument("--archive-set", type=Path, help="recompute and compare all five retained runs")
    action.add_argument("--freeze-inputs", type=Path, help="directory with the original inputs.json or packed raw.tar.gz")
    parser.add_argument("--build-snapshot", type=Path)
    parser.add_argument("--mode", choices=host.MODES)
    args = parser.parse_args()
    if args.archive_set:
        print(json.dumps(archive_set(args.archive_set), sort_keys=True))
        return 0
    if args.freeze_inputs:
        if not args.build_snapshot:
            parser.error("--freeze-inputs requires --build-snapshot")
        with check.evidence_directory(args.freeze_inputs) as raw:
            host.freeze(read(raw / "inputs.json"), args.build_snapshot)
        print(json.dumps({"frozen": True, "path": str(args.build_snapshot)}))
        return 0
    if args.self_test:
        host.register()
        require(len(host.schedule("pilot")) == 4, "incomplete admission control plan")
        extra = host.schedule("admission")
        require(len(extra) == 8 and all({s["variant"] for s in extra if s["authentication"] == case} == {"v1", "v2"}
                for case in ("valid-pin", "wrong-pin", "matching-secret", "wrong-secret")),
                "incomplete separate authentication comparison")
        for block in host.SEEDS:
            rows = host.schedule(block)
            require(len(rows) == 20 and Counter(x["variant"] for x in rows[::2]) == {"v1": 5, "v2": 5},
                    "unbalanced compatibility pairs")
            require(all(a["pair"] == b["pair"] and a["variant"] != b["variant"] for a, b in zip(rows[::2], rows[1::2])),
                    "malformed compatibility pair")
        with redirect_stdout(io.StringIO()):
            quic.self_test()
        with tempfile.TemporaryDirectory() as workdir:
            work = Path(workdir)
            for name, path in host.source_files().items():
                shutil.copyfile(path, work / name)
            sys.path.insert(0, str(work))
            try:
                guest = importlib.import_module("interop_guest")
                for auth in ("network-secret", "valid-pin", "wrong-pin"):
                    for side in (0, 1):
                        path = guest.pilot.lab.node_config(work, side, "quic", "fixed-secret")
                        before = path.read_bytes()
                        guest.peer_config(path, side, auth, ("valid-private", "valid-public"), ("other-private", "other-public"))
                        config = path.read_text()
                        require('network_secret = "fixed-secret"' in config, "network secret changed")
                        if auth == "network-secret":
                            require(path.read_bytes() == before, "stock QUIC profile bytes changed")
                        elif side == 0:
                            pin = "other-public" if auth == "wrong-pin" else "valid-public"
                            require(f'peer_public_key = "{pin}"' in config.split("[[peer]]")[1].split("[secure_mode]")[0]
                                    and config.endswith("[secure_mode]\nenabled = true\n"), "wrong pin config")
                        else:
                            require(config.endswith('[secure_mode]\nenabled = true\nlocal_private_key = "valid-private"\n'),
                                    "wrong secure server config")
            finally:
                sys.path.pop(0)
        print(json.dumps({"verified": True, "checks": ["registration", "QUIC packet chains and ambiguous/missing delivery",
                                                       "byte-identical native profile and positive/negative pin fixture"]}))
        return 0
    if args.interop and not args.mode:
        parser.error("--interop requires --mode")
    result = clean(args.interop, args.mode, args.build_snapshot) if args.interop else classifier_archive(args.classifier_evidence)
    print(json.dumps(result, sort_keys=True))
    return int(not result["verified"] or result.get("compatible") is False)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ERRORS as error:
        print(json.dumps({"verified": False, "errors": [str(error)]}))
        sys.exit(1)
