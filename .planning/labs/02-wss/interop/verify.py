#!/usr/bin/env python3
"""Verify the open-link WSS admission results and both receivers' payload hashes."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
PHASE1 = HERE.parents[1] / "01-dpi"
sys.path.insert(0, str(PHASE1))
from check import evidence_directory, file_digest, read, require, verify_files

CASES = (
    ("baseline", None), ("candidate", None), ("candidate", "wrong-ca"),
    ("candidate", "stale"), ("candidate", "wrong-peer"),
)
ERRORS = {
    "wrong-ca": r"UnknownIssuer|BadSignature|invalid peer certificate|certificate verify failed",
    "stale": r"ServerRejectedEncryptedClientHello|server rejected encrypted client hello",
    "wrong-peer": r"(?:pinned remote static|peer static) pubkey mismatch",
}
SIZE = 256 * 1024
ADDRESS = r"([0-9.]+:[0-9]+)"


def receipt(trial, role, nonce):
    observed = read(trial / f"rx-{role}.json")
    sender = "server" if role == "client" else "client"
    expected = hashlib.shake_256(f"dpi-baseline/{nonce}/{sender}".encode()).digest(SIZE)
    require(observed["bytes"] == SIZE and observed["sha256"] == hashlib.sha256(expected).hexdigest(),
            f"{nonce}: {role} payload differs")


def tuple_from_cli(tunnel, key):
    uri = urlsplit(tunnel[key]["url"])
    require(uri.scheme == "wss", "wrong CLI transport")
    return f"{uri.hostname}:{uri.port or 443}"


def verify_trial(raw, inputs, variant, negative, trusted_pin):
    nonce = f"interop-{variant}-{negative or 'valid'}"
    trial = raw / nonce
    app = read(trial / "delivery.json")
    proof = read(trial / "native-wss.json")
    require(proof["variant"] == variant and proof["negative"] == negative, f"{nonce}: unexpected case")
    peers = proof["processes"]
    require(set(peers) == {"client", "server"}, f"{nonce}: missing process")
    require(peers["client"]["netns_inode"] != peers["server"]["netns_inode"], "peers share a namespace")
    binary = "candidate-core" if variant == "candidate" else "core"
    matches = {}
    for role, process in peers.items():
        require(process["secure_mode"] and process["flags"]["enable_encryption"] and process["samefile"]
                and process["binary"] == binary and process["sha256"] == inputs["staged_sha256"][binary]
                and process["netns_inode"] == process["namespace_inode"], f"{nonce}: unexpected {role} process")
        require({"pid": process["pid"], "exe": process["exe"], "netns_inode": process["netns_inode"]}
                in read(trial / f"namespace-{role}.json"), f"{role}: process absent from namespace")
        if role == "server":
            listeners = (trial / "listeners-server.txt").read_text().splitlines()
            bound = [line for line in listeners if len(line.split()) >= 6 and line.split()[0] == "tcp"
                     and re.sub(r"%[\w.-]+(?=:)", "", line.split()[4])
                     in {"198.51.100.2:443", "0.0.0.0:443", "*:443", "[::]:443"}]
            require(len(bound) == 1 and f"pid={process['pid']}," in bound[0], "WSS server does not own TCP 443")
        rules = (trial / f"iptables-{role}.txt").read_text()
        require(not any(line.startswith("-A ") for line in rules.splitlines()), "filtered namespace")
        log = (trial / f"tls-{role}.log").read_text()
        matches[role] = set(re.findall(rf"wss_ech=accepted role={role} local_addr={ADDRESS} "
                                       rf"peer_addr={ADDRESS} inner_name=wss\.dpi\.test(?=\s|$)", log))
        if variant == "candidate":
            config = "ech-config.bin" if role == "server" else (
                "stale-ech-config-list.bin" if negative == "stale" else "ech-config-list.bin")
            require(process["ech_config_sha256"] == file_digest(raw / "public" / config),
                    f"{nonce}: wrong {role} ECH config")
        else:
            require(not process["env_names"] and not matches[role], "baseline unexpectedly configured for ECH")
    client, server = peers["client"], peers["server"]
    require(server["pin_sha256"] == trusted_pin and
            (client["pin_sha256"] == trusted_pin) == (negative != "wrong-peer"), "incorrect peer pin control")
    ca = "wrong-ca.pem" if negative == "wrong-ca" else "ca.pem"
    require(client["ca_sha256"] == file_digest(raw / "public" / ca)
            and server["leaf_sha256"] == file_digest(raw / "public/leaf.pem"), "incorrect WSS trust inputs")
    require(client["network_secret_sha256"] == server["network_secret_sha256"], "network identities differ")
    common = matches["client"] & {(remote, local) for local, remote in matches["server"]}
    if negative:
        require(app["tunnels"] == [[], []] and not app["delivered"] and not list(trial.glob("rx-*.json")),
                f"{nonce}: negative admitted a session")
        reason = re.search(ERRORS[negative], (trial / "tls-client.log").read_text(), re.I)
        require(reason, f"{nonce}: expected endpoint rejection absent")
        if negative == "wrong-peer":
            require(common, "peer pin rejection did not follow a mutually accepted ECH handshake")
        else:
            require(not matches["client"], f"{nonce}: invalid TLS inputs admitted")
        return {"trial": nonce, "result": "rejected", "endpoint_reason": reason[0],
                "ech_accepted_both": bool(common), "payload_bytes": 0}
    require(app["delivered"] and all(len(ts) == 1 and ts[0]["tunnel_type"] == "wss"
                                     for ts in app["tunnels"]), "missing admitted WSS peer")
    require(len(app["routes"]) == 2 and all("dev dpitun" in route for route in app["routes"]),
            "missing bidirectional TUN routes")
    for role in peers:
        receipt(trial, role, nonce)
    if variant == "candidate":
        left, right = (role[0] for role in app["tunnels"])
        remote_client = tuple_from_cli(right, "resolved_remote_addr")
        remote_server = tuple_from_cli(left, "resolved_remote_addr")
        require((remote_client, remote_server) in common, "active WSS tuple lacks ECH confirmation from both peers")
    return {"trial": nonce, "result": "admitted", "ech_accepted_both": bool(common),
            "verified_bytes_per_direction": SIZE}


def verify(root):
    with evidence_directory(root) as raw:
        verify_files(raw, read(raw / "manifest.json")["sha256"])
        inputs = read(raw / "inputs.json")
        candidate = HERE.parent / "build.json"
        baseline = HERE.parents[2] / "spikes/014-merged-wss/evidence/merged-build.json"
        require(inputs["candidate_build_sha256"] == file_digest(candidate)
                and inputs["baseline_build_sha256"] == file_digest(baseline)
                and inputs["image_sha256"] == read(PHASE1 / "provision/provision.json")["image_sha256"],
                "different build or guest")
        live = inputs["staged_sha256"]
        require(live["candidate-core"] == read(candidate)["executables"]["easytier-core"]
                and live["core"] == read(baseline)["executables"]["easytier-core"]
                and live["cli"] == read(baseline)["executables"]["easytier-cli"], "unexpected staged binary")
        seen = read(raw / "compatibility.json")
        expected = [f"interop-{v}-{n or 'valid'}" for v, n in CASES]
        require(seen["path"] == "open-veth" and [item["id"] for item in seen["results"]] == expected,
                "compatibility schedule differs")
        require(file_digest(raw / "public/ca.pem") != file_digest(raw / "public/wrong-ca.pem")
                and file_digest(raw / "public/ech-config-list.bin") != file_digest(raw / "public/stale-ech-config-list.bin"),
                "negative control equals valid material")
        trusted = read(raw / expected[0] / "native-wss.json")["processes"]["server"]["pin_sha256"]
        return {"verified": True, "path": "open-veth", "trials": [
            verify_trial(raw, inputs, variant, negative, trusted) for variant, negative in CASES]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    print(json.dumps(verify(parser.parse_args().evidence), ensure_ascii=False, indent=2))
