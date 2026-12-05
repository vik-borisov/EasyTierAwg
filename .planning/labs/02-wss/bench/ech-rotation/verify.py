#!/usr/bin/env python3
"""Recompute the isolated 02-14 WSS ECH rotation observation from raw evidence."""

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import tempfile
from urllib.parse import urlsplit
from uuid import UUID

HERE = Path(__file__).resolve().parent
WSS = HERE.parents[1]
PHASE1 = WSS.parent / "01-dpi"
PAIRED = WSS / "evidence/ech-paired/result.json"
BUILD = WSS / "bench/socket-profile/control/build.json"
SPEC = importlib.util.spec_from_file_location("rotation_native_check", WSS / "interop/verify.py")
native = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(native)
read, require, sha = native.read, native.require, native.file_digest
BLOCKS = ("block-1", "block-2")
SCENARIOS = {
    "baseline-aa": ("A", "A", None),
    "stale-live-ab": ("A", "B", "stale"),
    "stale-fresh-ab": ("A", "B", "stale"),
    "updated-bb": ("B", "B", None),
    "wrong-ca-bb": ("B", "B", "wrong-ca"),
    "wrong-peer-bb": ("B", "B", "wrong-peer"),
    "restored-bb": ("B", "B", None),
    "rollback-aa": ("A", "A", None),
}
LIVE_UPDATE = "updated-live-bb"
OBSERVATIONS = {
    "probe_interval_ns": 1_000_000_000,
    "delivery_deadline_ns": 4_000_000_000,
    "recovery_deadline_ns": 30_000_000_000,
    "negative_window_ns": 30_000_000_000,
    "payload_bytes": 262_144,
}
ROLES = ("client", "server")
INNER = ("10.203.42.1", "10.203.42.2")
HEX = re.compile(r"[0-9a-f]{64}")
DATA_ERRORS = (ValueError, KeyError, TypeError, OSError, AttributeError, IndexError)


def registration(path):
    observed = read(path)
    paired = read(PAIRED)
    build = read(BUILD)["executables"]
    expected = {
        "schema": 1,
        "blocks": list(BLOCKS),
        "scenarios": list(SCENARIOS),
        "observations": OBSERVATIONS,
        "image_sha256": read(PHASE1 / "provision/provision.json")["image_sha256"],
        "core_sha256": build["easytier-core"],
        "cli_sha256": build["easytier-cli"],
        "paired_result_sha256": sha(PAIRED),
    }
    require(paired["main"]["status"] == "observed_pass" and paired["builds"]["E"] == expected["core_sha256"],
            "02-13 evidence does not establish this candidate")
    require(all(observed[key] == value for key, value in expected.items()), "wrong rotation registration")
    staged = observed["staged_sha256"]
    require(staged and all(HEX.fullmatch(digest) for digest in staged.values()), "invalid staged file hashes")
    require(staged["candidate-core" if "candidate-core" in staged else "core"] == expected["core_sha256"]
            and staged["cli"] == expected["cli_sha256"], "staged binary differs from registered candidate")
    paired_registration = PAIRED.with_name("registration.json")
    paired_files = read(paired_registration)["staged_sha256"]
    require(paired["registration_sha256"] == sha(paired_registration)
            and all(staged[name] == paired_files[name] for name in (
                "dpi0_lab.py", "dpi1_lab.py", "pilot_guest.py", "ech_material.py", "wss_guest.py"))
            and staged["rotation_guest.py"] == sha(HERE / "guest.py")
            and observed["runner_sha256"] == sha(HERE / "host.py"),
            "registered sources differ from the accepted fixtures or rotation runner")
    return observed


def public_inputs(folder):
    expected = {"ca.pem", "leaf.pem", "wrong-ca.pem"} | {
        f"{label}-{suffix}.bin" for label in ("A", "B") for suffix in ("config", "list")
    }
    require({item.name for item in folder.iterdir()} == expected, "different public configuration inventory")
    public = {name: sha(folder / name) for name in expected}
    require(public["ca.pem"] != public["wrong-ca.pem"], "bad CA equals trusted CA")
    keys = []
    for label in ("A", "B"):
        config = (folder / f"{label}-config.bin").read_bytes()
        config_list = (folder / f"{label}-list.bin").read_bytes()
        # This fixture uses one ECHConfig for one X25519 public key. Both halves
        # must refer to the same config, even when their config_id is identical.
        require(len(config) > 41 and config[:2] == b"\xfe\x0d"
                and int.from_bytes(config[2:4], "big") == len(config) - 4
                and config[5:9] == b"\x00\x20\x00\x20"
                and config_list == len(config).to_bytes(2, "big") + config,
                f"invalid public config/list pair {label}")
        keys.append(config[9:41])
    require(keys[0] != keys[1], "the rotation kept the same X25519 public key")
    return public


def mono(value):
    return type(value) is int and value >= 0


def process_identity(record):
    start_ticks = record["proc_start_ticks"]
    require(type(record["pid"]) is int and record["pid"] > 0
            and (type(start_ticks) is int or isinstance(start_ticks, str) and start_ticks.isdecimal())
            and int(start_ticks) > 0, "missing process identity")
    return (record["pid"], int(start_ticks))


def processes(records, core, public):
    identities = set()
    server_pins = set()
    for record in records.values():
        ident = process_identity(record)
        require(ident not in identities, "two run IDs label one OS process")
        identities.add(ident)
        role = record["role"]
        require(role in ROLES and record["sha256"] == core, "unexpected role or actual ELF")
        label = record["config_label"]
        suffix = "list" if role == "client" else "config"
        require(label in ("A", "B") and record["ech_config_sha256"] == public[f"{label}-{suffix}.bin"],
                "process ECH configuration differs from launch identity")
        started, ready, stop, exited = (record[key] for key in
                                       ("start_mono_ns", "ready_mono_ns", "stop_order_mono_ns", "exited_mono_ns"))
        require(mono(started) and mono(exited) and started <= exited
                and (ready is None and role == "client" or mono(ready) and started <= ready <= exited)
                and mono(stop) and started <= stop <= exited and type(record["returncode"]) is int,
                "process clock or exit status is inconsistent")
        require(record["write_buffer_bytes"] == (16_384 if role == "server" else 0)
                and type(record["netns_inode"]) is int and record["netns_inode"] > 0,
                "wrong server buffer or namespace")
        trust = record["trust"]
        flags = trust["flags"]
        require(trust["secure_mode"] is True and flags["enable_encryption"] is True
                and flags["dev_name"] == "dpitun" and flags["no_tun"] is False
                and HEX.fullmatch(trust["pin_sha256"]), "unsecured process or unexpected TUN")
        if role == "server":
            require(trust["leaf_sha256"] == public["leaf.pem"], "certificate changed across launches")
            server_pins.add(trust["pin_sha256"])
        else:
            peers = trust["peers"]
            require(len(peers) == 1, "unexpected WSS peer inventory")
            peer = urlsplit(peers[0])
            require(peer.scheme == "wss" and peer.hostname == "wss.dpi.test"
                    and peer.fragment == "easytier-tls=verify", "WSS certificate name or verification mode changed")
    require(len(server_pins) == 1, "server peer key changed or is absent")
    return server_pins.pop()


def accepted(log, role):
    return set(re.findall(rf"wss_ech=accepted role={role} local_addr={native.ADDRESS} "
                          rf"peer_addr={native.ADDRESS} inner_name=wss\.dpi\.test(?=\s|$)", log))


def socket_proof(logs):
    client = accepted(logs["client"], "client")
    server = accepted(logs["server"], "server")
    return client, client & {(remote, local) for local, remote in server}


def attempts(path):
    log = path.read_text()
    require("0 packets dropped by kernel" in log, "incomplete TCP reconnect capture")
    syns = re.findall(r"^\d+(?:\.\d+)?\s+IP\s+(\S+) > (\S+): Flags \[S\], seq (\d+)",
                      log, re.M)
    captured = re.search(r"^\s*(\d+) packets? captured\b", log, re.M)
    require(captured and int(captured[1]) == len(syns), "uncounted TCP reconnect packets")
    sockets = {(":".join(left.rsplit(".", 1)), ":".join(right.rsplit(".", 1))) for left, right, _ in syns}
    return {"tcp_attempts": len(set(syns)), "tcp_syn_retransmits": len(syns) - len(set(syns))}, sockets


def receipt(observed, nonce, sender, started, finished):
    payload = hashlib.shake_256(f"dpi-baseline/{nonce}/{sender}".encode()).digest(OBSERVATIONS["payload_bytes"])
    first, last = (observed[key] for key in ("first_byte_monotonic_ns", "last_byte_monotonic_ns"))
    require(observed["bytes"] == len(payload) and observed["sha256"] == hashlib.sha256(payload).hexdigest(),
            "unexpected receiver byte count or SHA-256")
    require(mono(first) and mono(last) and started <= first <= last <= finished,
            "receiver time lies outside its probe")
    return first, last


def verify_probe(probe, common):
    started, finished = (probe[key] for key in ("started_ns", "finished_ns"))
    require(mono(started) and mono(finished) and started <= finished, "invalid probe time")
    nonce = probe["nonce"]
    require(isinstance(nonce, str) and nonce, "missing probe identity")
    a_to_b = probe.get("a_to_b")
    b_to_a = probe.get("b_to_a")
    received = sum(row["bytes"] for row in (a_to_b, b_to_a) if row is not None)
    request = receipt(a_to_b, nonce, "client", started, finished) if a_to_b is not None else None
    response = receipt(b_to_a, nonce, "server", started, finished) if b_to_a is not None else None
    tunnels = probe["tunnels"]
    require(isinstance(tunnels, list) and len(tunnels) == 2 and all(isinstance(row, list) for row in tunnels),
            "probe does not observe both endpoints")
    if not (request and response):
        return {"received_bytes": received, "admitted": all(tunnels), "verified_delivery": False,
                "completed_ns": None}
    require(request[1] <= response[0], "response started before full request")
    routes = probe["routes"]
    require(len(routes) == 2 and all(
        route.split()[0:1] == [INNER[1 - side]] and re.search(r"\bdev dpitun\b", route)
        and re.search(rf"\bsrc {re.escape(INNER[side])}\b", route)
        for side, route in enumerate(routes)
    ), "missing exact bidirectional TUN routes")
    require(all(len(row) == 1 and row[0]["tunnel_type"] == "wss" for row in tunnels),
            "delivery did not use a single WSS tunnel")
    client, server = (row[0] for row in tunnels)
    pair = (native.tuple_from_cli(server, "resolved_remote_addr"),
            native.tuple_from_cli(client, "resolved_remote_addr"))
    require(pair in common, "delivering WSS socket lacks mutual ECH acceptance")
    return {"received_bytes": received, "admitted": True, "verified_delivery": True, "completed_ns": response[1]}


def trust_for_scenario(record, trusted_pin, wrong_pin, public, negative):
    require(record["server"]["trust"]["pin_sha256"] == trusted_pin, "wrong server key")
    ca = "wrong-ca.pem" if negative == "wrong-ca" else "ca.pem"
    pin = wrong_pin if negative == "wrong-peer" else trusted_pin
    trust = record["client"]["trust"]
    require(trust["ca_sha256"] == public[ca] and trust["pin_sha256"] == pin,
            "incorrect client CA or pin for scenario")


def verdict(negative, started, ended, ready, probes, logs, client_ech, common):
    counts = {
        "payload_bytes": sum(probe["received_bytes"] for probe in probes),
        "admitted_probes": sum(probe["admitted"] for probe in probes),
    }
    if negative:
        reason = re.search(native.ERRORS[negative], logs["client"], re.I)
        if counts["payload_bytes"] or counts["admitted_probes"]:
            status, failure = "observed_fail", "rejection window admitted WSS or delivered useful data"
        elif ended - started < OBSERVATIONS["negative_window_ns"]:
            status, failure = "inconclusive", "rejection window ended early"
        elif not reason:
            status, failure = "inconclusive", "expected endpoint rejection missing"
        elif bool(common) != (negative == "wrong-peer") or (negative != "wrong-peer" and client_ech):
            status, failure = "observed_fail", "ECH evidence does not agree with the expected rejection layer"
        else:
            status, failure = "observed_pass", None
        return {**counts, "status": status, "reason": failure, "endpoint_rejection": reason[0] if reason else None}
    deliveries = [probe["completed_ns"] for probe in probes if probe["verified_delivery"]]
    delay = min(deliveries) - ready if deliveries else None
    require(delay is None or delay >= 0, "delivery predates scenario readiness")
    if delay is not None and delay <= OBSERVATIONS["delivery_deadline_ns"]:
        status, failure = "observed_pass", None
    elif delay is not None or ended - ready >= OBSERVATIONS["recovery_deadline_ns"]:
        status, failure = "observed_fail", "verified delivery missed its deadline"
    else:
        status, failure = "inconclusive", "recovery window ended before a delivery or timeout"
    return {**counts, "status": status, "reason": failure, "delivery_delay_ns": delay,
            "delivered_within_recovery_window": delay is not None and delay <= OBSERVATIONS["recovery_deadline_ns"],
            "first_verified_delivery_ns": min(deliveries) if deliveries else None}


def verify_scenario(root, scenario, records, public, trusted_pin, wrong_pin, boot_id):
    ident = scenario["id"]
    live_update = ident == LIVE_UPDATE
    left, right, negative = ("B", "B", None) if live_update else SCENARIOS[ident]
    peer = {role: records[scenario[role]] for role in ROLES}
    require(all(peer[role]["role"] == role for role in ROLES), "scenario references the wrong process role")
    require(peer["client"]["netns_inode"] != peer["server"]["netns_inode"],
            "client and server share a namespace")
    require(peer["client"]["trust"]["network_secret_sha256"] == peer["server"]["trust"]["network_secret_sha256"],
            "client and server network identity differ")
    trust_for_scenario(peer, trusted_pin, wrong_pin, public, negative)
    require(peer["client"]["config_label"] == ("A" if live_update else left)
            and peer["server"]["config_label"] == right and
            scenario["server_ech_config_sha256"] == public[f"{right}-config.bin"]
            and scenario["client_ech_config_sha256"] == public[f"{left}-list.bin"],
            "scenario uses a different public ECH configuration")
    started, ended, ready = (scenario[key] for key in ("start_ns", "end_ns", "delivery_deadline_start_ns"))
    require(all(mono(point) for point in (started, ended, ready)) and started <= ended and ready <= ended,
            "invalid scenario clock interval")
    require(all(ended <= row["exited_mono_ns"] for row in peer.values()), "scenario outlived its recorded process")
    elapsed_start = ready
    if negative:
        require(max(peer["client"]["start_mono_ns"], peer["server"]["ready_mono_ns"]) <= started,
                "rejection window includes process setup")
        elapsed_start = started
    elif live_update:
        require(ready == started and peer["client"]["start_mono_ns"] < started,
                "live refresh is not attributed to the existing client and replacement time")
    else:
        require(started <= ready == peer["client"]["start_mono_ns"]
                and peer["server"]["ready_mono_ns"] <= ready,
                "delivery deadline does not start at the fresh client launch")
    folder = root / "scenarios" / ident
    logs = {role: (folder / f"tls-{role}.log").read_text() for role in ROLES}
    client_ech, common = socket_proof(logs)
    transport_attempts, attempts_sockets = attempts(folder / "tcp-syn.txt")
    require(common <= attempts_sockets, "mutually accepted ECH socket absent from this scenario's SYN capture")
    probes = scenario["probes"]
    require(probes and all(started <= item["started_ns"] <= item["finished_ns"] <= ended for item in probes),
            "missing probes or a probe outside its scenario")
    require(all(item["nonce"] == f"dpi-wss-rotation/{boot_id}/{ident}/{index}"
                for index, item in enumerate(probes, start=1))
            and all(a["started_ns"] <= b["started_ns"] for a, b in zip(probes, probes[1:])),
            "duplicate or out-of-order probe")
    checked = [verify_probe(item, common) for item in probes]
    result = verdict(negative, started, ended, elapsed_start, checked, logs, client_ech, common)
    if transport_attempts["tcp_attempts"] == 0:
        result.update(status="inconclusive", reason="no TCP attempt captured in the observation window")
    failures = [p["finished_ns"] for p, verdict_row in zip(probes, checked)
                if not verdict_row["verified_delivery"]]
    return {**result, **transport_attempts, "id": ident, "client": scenario["client"], "server": scenario["server"],
            "start_ns": started, "end_ns": ended, "ready_ns": elapsed_start, "probes": len(probes),
            "first_non_delivery_probe_ns": failures[0] if failures else None,
            "last_non_delivery_probe_ns": failures[-1] if failures else None,
            "mutual_ech_socket_count": len(common)}


def transition_evidence(rows, records, updates=()):
    baseline, live, fresh, updated, _, _, restored, rollback = rows
    require(live["client"] == baseline["client"] != fresh["client"]
            and live["server"] == fresh["server"] == updated["server"] == restored["server"]
            and live["server"] != baseline["server"] != rollback["server"]
            and rollback["server"] != restored["server"], "wrong restart, live-client, or rollback identity")
    old, new = records[baseline["server"]], records[live["server"]]
    remaining = records[live["client"]]
    require(old["stop_order_mono_ns"] is not None and old["exited_mono_ns"] <= new["start_mono_ns"]
            and remaining["start_mono_ns"] <= old["stop_order_mono_ns"] <= remaining["exited_mono_ns"]
            and new["ready_mono_ns"] <= remaining["exited_mono_ns"],
            "baseline client did not survive the recorded server-only restart")
    first_recovery = next((item for item in (*updates, updated, restored, rollback)
                          if item.get("first_verified_delivery_ns") is not None), None)
    last_delivery = baseline.get("first_verified_delivery_ns")
    first_miss = live["first_non_delivery_probe_ns"]
    recovery_bracket = None
    if first_recovery is not None:
        preceding = (live, *updates, fresh, updated, restored, rollback)
        missed = [item["last_non_delivery_probe_ns"] for item in preceding
                  if item.get("last_non_delivery_probe_ns") is not None
                  and item["last_non_delivery_probe_ns"] < first_recovery["first_verified_delivery_ns"]]
        if missed:
            recovery_bracket = [max(missed), first_recovery["first_verified_delivery_ns"]]
    return {
        "last_verified_before_restart_ns": last_delivery,
        "server_stop_order_ns": old["stop_order_mono_ns"],
        "server_a_exit_ns": old["exited_mono_ns"],
        "server_b_start_ns": new["start_mono_ns"],
        "server_b_ready_ns": new["ready_mono_ns"],
        "server_b_startup_ns": new["ready_mono_ns"] - new["start_mono_ns"],
        "server_restart_interval_ns": new["ready_mono_ns"] - old["stop_order_mono_ns"],
        "first_stale_non_delivery_probe_ns": first_miss,
        "first_verified_after_update_ns": updated.get("first_verified_delivery_ns"),
        "interruption_start_bracket_ns": [last_delivery, first_miss] if None not in (last_delivery, first_miss) else None,
        "recovery_bracket_ns": recovery_bracket,
        "stale_live_window_ns": live["end_ns"] - live["start_ns"],
        "stale_fresh_window_ns": fresh["end_ns"] - fresh["start_ns"],
        "fresh_client_b_start_to_first_delivery_ns": updated.get("delivery_delay_ns"),
    }


def verify_block(directory, registered, block):
    packed = directory / "raw.tar.gz"
    require(packed.is_file(), f"{block}: missing raw archive")
    with native.evidence_directory(directory) as root:
        manifest = read(root / "manifest.json")
        native.verify_files(root, manifest["sha256"])
        require(read(root / "inputs.json") == registered, f"{block}: archived inputs differ")
        rotation = read(root / "rotation.json")
        require(rotation["schema"] == 1 and rotation["block"] == block
                and UUID(rotation["boot_id"]).int and rotation["initial_interfaces"] == ["lo"]
                and rotation["core_sha256"] == registered["core_sha256"], f"{block}: wrong VM or candidate")
        public = public_inputs(root / "public")
        records = rotation["processes"]
        trusted_pin = processes(records, registered["core_sha256"], public)
        scenarios = rotation["scenarios"]
        require([row["id"] for row in scenarios] == list(SCENARIOS), f"{block}: incomplete registered schedule")
        wrong_peer = next(row for row in scenarios if row["id"] == "wrong-peer-bb")
        wrong_pin = records[wrong_peer["client"]]["trust"]["pin_sha256"]
        require(trusted_pin != wrong_pin, "negative peer key equals the trusted key")
        boot = rotation["boot_id"]
        outcomes = [verify_scenario(root, row, records, public, trusted_pin, wrong_pin, boot) for row in scenarios]
        require(all(a["end_ns"] <= b["start_ns"] for a, b in zip(outcomes, outcomes[1:])),
                "registered scenario clock order was violated")
        updates = rotation.get("client_update", [])
        require(len(updates) <= 1, "duplicate live-client update")
        checked_updates = []
        if updates:
            live = updates[0]
            require(live["id"] == LIVE_UPDATE
                    and live["client"] == outcomes[1]["client"] and live["server"] == outcomes[1]["server"]
                    and outcomes[1]["end_ns"] <= live["start_ns"] <= live["end_ns"] <= outcomes[2]["start_ns"],
                    "live refresh process identity or timing differs from the stale observation")
            checked_updates.append(verify_scenario(root, live, records, public, trusted_pin, wrong_pin, boot))
        return {"boot_id": boot, "archive_sha256": sha(packed), "public_sha256": public,
                "scenarios": outcomes, "transition": transition_evidence(outcomes, records, checked_updates),
                "client_update": checked_updates}


def verify(root):
    registered = registration(root / "registration.json")
    outcomes = {}
    boot_ids = set()
    for block in BLOCKS:
        try:
            outcome = verify_block(root / block, registered, block)
            require(outcome["boot_id"] not in boot_ids, "the rotation reused the same VM boot")
            boot_ids.add(outcome["boot_id"])
            outcomes[block] = outcome
        except DATA_ERRORS as error:
            outcomes[block] = {"error": str(error)}
    statuses = {row["status"] for result in outcomes.values() for row in result.get("scenarios", [])}
    if any("error" in result for result in outcomes.values()) or "inconclusive" in statuses:
        status = "inconclusive"
    else:
        status = "observed_fail" if "observed_fail" in statuses else "observed_pass"
    return {"schema": 1, "status": status, "registration_sha256": sha(root / "registration.json"),
            "core_sha256": registered["core_sha256"], "blocks": outcomes}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path, nargs="?")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--write-result", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        from test_verify import self_test

        print(json.dumps(self_test()))
        return
    if args.evidence is None:
        parser.error("provide the evidence root")
    try:
        result = verify(args.evidence)
        if args.write_result:
            with tempfile.NamedTemporaryFile("w", dir=args.evidence, delete=False) as output:
                temporary = Path(output.name)
                try:
                    output.write(json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
                    output.close()
                    temporary.replace(args.evidence / "result.json")
                finally:
                    temporary.unlink(missing_ok=True)
        elif (args.evidence / "result.json").exists():
            require(read(args.evidence / "result.json") == result, "saved result differs from recomputation")
        print(json.dumps(result, ensure_ascii=False))
        if result["status"] == "inconclusive":
            raise SystemExit(1)
    except DATA_ERRORS as error:
        parser.exit(1, f"invalid rotation evidence: {error}\n")


if __name__ == "__main__":
    main()
