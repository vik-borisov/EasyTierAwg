#!/usr/bin/env python3
"""Verify WSS test sessions, controls and observed TLS fields from a run."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlparse

from tls_capture import inspect_capture


CORE_SHA = "6835afa6dedce505f1ea65ff30c1db8e8b32a57419355e48b80710fe7f917434"
CLI_SHA = "83af61a5b456ab5f6479da499e5b266d5f48eb0903ab0b2f2d764573c9bf59f5"
WEB_SHA = "5c34f691e37751b6f44d1c66b20fe7e3dc65f70530d6c58535aa58a5e7b1613c"
WS_ACCEPT = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
SIZE = 256 * 1024
CONDITIONS = ("open", "udp-blocked", "udp-blocked-loss")
ARMS = {(mode, condition) for mode in ("direct", "edge") for condition in CONDITIONS}


def payload_valid(row, nonce):
    for direction, sender in (("a_to_b", "client"), ("b_to_a", "server")):
        value = row.get(direction, {})
        body = hashlib.shake_256(f"dpi-baseline/{nonce}/{sender}".encode()).digest(SIZE)
        if value.get("bytes") != SIZE or value.get("sha256") != hashlib.sha256(body).hexdigest():
            return False
    return len(row.get("routes", [])) == 2 and all(" dev dpitun " in route for route in row["routes"])


def capture_profile(root, name, metadata, problems):
    selected = {}
    for end in ("a", "b"):
        file = root / f"{name}-{end}.pcap"
        if not file.exists():
            problems.append(f"missing packet capture {file.name}")
            continue
        data = inspect_capture(file, metadata["outer_port"])
        flows = [flow for flow in data["flows"] if flow["client_hello"] and flow["server_hello"]
                 and not flow["server_hello"]["hello_retry_request"]]
        if len(flows) != 1:
            problems.append(f"expected one complete TLS handshake in {file.name}, got {len(flows)}")
            continue
        flow = flows[0]
        hello = flow["client_hello"]
        server = flow["server_hello"]
        if (hello["sni"] != [metadata["host"]] or "TLS1.3" not in hello["offered_versions"]
                or server["negotiated_version"] != "TLS1.3"):
            problems.append(f"unexpected TLS profile in {file.name}")
        selected[end] = {"sni": hello["sni"], "offered_alpn": hello["offered_alpn"],
                         "offered_versions": hello["offered_versions"], "negotiated_version": server["negotiated_version"],
                         "tcp_first_payload_lengths": flow["tcp_first_payload_lengths"]}
    return selected


def verify_controls(root, metadata, profiles, problems):
    file = root / "controls.json"
    if not file.is_file():
        problems.append("missing control results")
        return {}
    controls = json.loads(file.read_text())
    web = {"website": 200, "path-no-upgrade": 404, "unknown-path": 404, "websocket-upgrade": 101}
    results = {}
    for name, status in web.items():
        row = controls.get(name, {})
        valid = row.get("status") == status and row.get("alpn") == "http/1.1" and row.get("tls_version") == "TLSv1.3"
        if name == "website":
            valid &= row.get("bytes") == SIZE and row.get("sha256") == WEB_SHA
        if name == "websocket-upgrade":
            valid &= row.get("websocket_accept") == WS_ACCEPT
        results[name] = valid
        if not valid:
            problems.append(f"failed web control {name}")
        if name in ("website", "websocket-upgrade"):
            profiles[f"control-{name}"] = capture_profile(root, f"control-{name}", metadata, problems)
    for name in ("wrong-hostname", "unknown-ca", "wrong-overlay-secret", "authorized"):
        row = controls.get(name, {})
        expected = 1 if name == "authorized" else 0
        valid = row.get("client_peer_count") == row.get("server_peer_count") == expected
        if expected:
            valid &= payload_valid(row, "dpi1/authorized")
        results[name] = valid
        if not valid:
            problems.append(f"failed admission control {name}")
    return results


def negative_stages(root, metadata, problems):
    file = root / "control-text-logs.json"
    records = json.loads(file.read_text()) if file.is_file() else {}
    observed = {}
    for name, sni in (("wrong-hostname", "wrong-edge.test"), ("unknown-ca", metadata["host"])):
        path = root / f"control-{name}-a.pcap"
        flows = inspect_capture(path, metadata["outer_port"])["flows"] if path.is_file() else []
        clients = {flow["client"] for flow in flows if flow["client_hello"] and flow["client_hello"]["sni"] == [sni]
                   and flow["server_hello"] and flow["server_hello"]["negotiated_version"] == "TLS1.3"}
        matches = {client for client in clients if any(f"TLS handshake error from {client}:" in line
                                                        for line in records.get("edge.log", []))}
        observed[name] = {"tls_handshake_failures": len(matches)}
        if not matches:
            problems.append(f"missing TLS-stage rejection evidence for {name}")
    errors = [line for line in records.get("node-1-server.log", [])
              if "authentication failed: invalid network secret proof" in line]
    observed["wrong-overlay-secret"] = {"backend_authentication_rejections": len(errors)}
    if not errors:
        problems.append("missing backend admission rejection for the wrong overlay secret")
    return observed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--edge-sha256", required=True, help="expected SHA-256 of the HTTPS fixture")
    args = parser.parse_args()
    root = args.evidence
    metadata = json.loads((root / "lab-manifest.json").read_text())
    problems = []
    profiles = {}
    if (metadata["core_sha256"], metadata["cli_sha256"], metadata["edge_sha256"]) != (CORE_SHA, CLI_SHA, args.edge_sha256):
        problems.append("fixture hashes differ from the expected inputs")
    if {tuple(arm) for arm in metadata["arms"]} != ARMS or metadata["trials"] < 1:
        problems.append("incomplete transport matrix")
    for mode, condition in sorted(ARMS):
        name = f"{mode}-{condition}"
        path = root / f"{name}.jsonl"
        rows = [json.loads(line) for line in path.read_text().splitlines()] if path.is_file() else []
        if [row["trial"] for row in rows] != list(range(1, metadata["trials"] + 1)):
            problems.append(f"incomplete trial sequence for {name}")
        for row in rows:
            nonce = f"dpi1/{metadata['seed']}/{mode}/{condition}/{row['trial']}"
            expected = [["wss"], ["wss" if mode == "direct" else "ws"]]
            kinds = [[link["tunnel_type"] for link in links] for links in row.get("tunnels", [])]
            if (not row["ok"] or (row["mode"], row["condition"]) != (mode, condition)
                    or kinds != expected or not payload_valid(row, nonce)):
                problems.append(f"invalid delivery in {name} trial {row['trial']}")
                continue
            remote = urlparse(row["tunnels"][0][0]["resolved_remote_addr"]["url"])
            if (remote.scheme, remote.hostname, remote.port) != ("wss", metadata["underlay"][1], metadata["outer_port"]):
                problems.append(f"unexpected public socket in {name} trial {row['trial']}")
        profiles[name] = capture_profile(root, name, metadata, problems)
        if condition.endswith("-loss"):
            stats = root / f"{name}-netem.json"
            rules = json.loads(stats.read_text()) if stats.is_file() else []
            if len(rules) != 2 or any("netem" not in rule or "20ms" not in rule or "loss 1%" not in rule for rule in rules):
                problems.append(f"undocumented netem rules for {name}")
            elif not any(int(count) > 0 for rule in rules for count in re.findall(r"\bdropped (\d+)", rule)):
                problems.append(f"no observed packet drop for {name}")
    controls = verify_controls(root, metadata, profiles, problems)
    stages = negative_stages(root, metadata, problems)
    print(json.dumps({"ok": not problems, "profiles": profiles, "controls": controls,
                      "negative_stages": stages, "problems": problems},
                     indent=2, sort_keys=True))
    return int(bool(problems))


if __name__ == "__main__":
    sys.exit(main())
