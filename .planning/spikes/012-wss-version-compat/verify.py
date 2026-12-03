#!/usr/bin/env python3
"""Verify Spike 012 trial evidence offline and summarize the observed WSS stages."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import re


REVISIONS = {
    "main": "33aa1cecb4b62fd90fee953bc4a23c4bc97b05f4",
    "privacy": "97754601fd4dab63c8f1d338a7a116cbcc266c12",
}
ARMS = tuple(product(REVISIONS, repeat=2))
SIZE = 256 * 1024
TUN_DESTINATIONS = ("10.203.42.2", "10.203.42.1")
SHA256 = re.compile(r"[a-f0-9]{64}")
STAGES = ("listener", "tls", "http-upgrade", "overlay", "tun", "delivered")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def valid_sha256(value):
    return isinstance(value, str) and SHA256.fullmatch(value) is not None


def verified_artifact(root, ref, trial_id, name):
    relative = Path(ref["path"])
    path = (root / relative).resolve()
    require(not relative.is_absolute() and path.is_relative_to(root),
            f"{trial_id}: {name} is outside the evidence directory")
    require(path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == ref["sha256"],
            f"{trial_id}: missing or corrupt {name} artifact")
    return path


def inspect_ingress(path, trial_id):
    sessions = read_jsonl(path)
    for session in sessions:
        require(session["trial"] == trial_id and session["kind"] == "easytier",
                f"{trial_id}: unrelated session in ingress trace")
        require(session["tls"] == "TLSv1.3", f"{trial_id}: unexpected ingress TLS version")
        require(type(session.get("upgraded", False)) is bool,
                f"{trial_id}: invalid ingress Upgrade flag")
    return len(sessions), sum(session.get("upgraded", False) for session in sessions)


def received_payload(observed, nonce, sender, trial_id):
    if observed is None:
        return False
    size = observed["bytes"]
    digest = observed["sha256"]
    require(type(size) is int and 0 <= size <= SIZE and valid_sha256(digest),
            f"{trial_id}: invalid {sender} payload evidence")
    expected = hashlib.shake_256(f"dpi-baseline/{nonce}/{sender}".encode()).digest(size)
    return size == SIZE and digest == hashlib.sha256(expected).hexdigest()


def inspect_trial(root, row, trial_id, seed):
    nonce = f"dpi12/{seed}/{trial_id}"
    require(row["nonce"] == nonce, f"{trial_id}: nonce does not match the trial and seed")
    paths = {name: verified_artifact(root, row["artifacts"][name], trial_id, name)
             for name in ("ingress", "diagnostics")}
    require(len(set(paths.values())) == len(paths), f"{trial_id}: reused evidence path")
    diagnostics = read_json(paths["diagnostics"])
    require(isinstance(diagnostics, dict) and set(diagnostics) == {"client", "server", "ingress"} and all(
        isinstance(markers, list) and all(isinstance(marker, str) for marker in markers)
        for markers in diagnostics.values()
    ), f"{trial_id}: diagnostics must contain side-specific marker lists")

    tls_sessions, upgrades = inspect_ingress(paths["ingress"], trial_id)
    for key, observed in (("tls", tls_sessions > 0), ("http_upgrade", upgrades > 0)):
        require(row[key] is observed, f"{trial_id}: {key} disagrees with ingress evidence")
    ready = row["ingress_ready"]
    require(type(ready) is bool and (ready or tls_sessions == 0),
            f"{trial_id}: invalid ingress readiness observation")

    tunnels, cli, routes = row["tunnels"], row["cli_observed"], row["routes"]
    require(isinstance(tunnels, list) and len(tunnels) == 2 and all(
        isinstance(side, list) and all(isinstance(transport, str) for transport in side)
        for side in tunnels
    ), f"{trial_id}: invalid two-sided tunnel observations")
    require(isinstance(cli, list) and len(cli) == 2 and all(type(value) is bool for value in cli),
            f"{trial_id}: invalid CLI observations")
    attempts = row["cli_attempts"]
    require(isinstance(attempts, list) and len(attempts) == 2 and all(
        type(count) is int and count >= int(observed) for count, observed in zip(attempts, cli)
    ), f"{trial_id}: invalid CLI attempt counts")
    require(isinstance(routes, list) and len(routes) <= 2 and all(isinstance(route, str) for route in routes),
            f"{trial_id}: invalid TUN route observations")
    require(all(observed or not side for observed, side in zip(cli, tunnels)),
            f"{trial_id}: tunnel details were recorded without a successful CLI observation")
    # These are the last successful CLI snapshots for each side. The runner
    # requires a single polling cycle to confirm both sides together.
    overlay = row["overlay"]
    require(type(overlay) is bool and (not overlay or (all(cli) and tunnels == [["wss"], ["wss"]])),
            f"{trial_id}: overlay success without two-sided WSS evidence")
    tun_routes = len(routes) == 2 and all(
        route.startswith(f"{destination} ") and re.search(r"\bdev dpitun\b", route)
        for route, destination in zip(routes, TUN_DESTINATIONS)
    )
    a_to_b = received_payload(row["a_to_b"], nonce, "client", trial_id)
    b_to_a = received_payload(row["b_to_a"], nonce, "server", trial_id)
    require(not overlay or upgrades > 0, f"{trial_id}: overlay without observed WSS Upgrade")
    require(not (a_to_b or b_to_a) or (overlay and tun_routes),
            f"{trial_id}: verified TUN payload without two-sided overlay and routes")

    stage = row["stage"]
    if not tls_sessions:
        expected_stage = "tls" if ready else "listener"
    else:
        if not upgrades:
            expected_stage = "http-upgrade"
        elif not overlay:
            expected_stage = "overlay"
        elif not tun_routes or not (a_to_b and b_to_a):
            expected_stage = "tun"
        else:
            expected_stage = "delivered"
    require(stage == expected_stage, f"{trial_id}: expected failure or success stage {expected_stage}, got {stage}")
    return stage, tls_sessions, upgrades, diagnostics, paths


def inspect_series(root, name, expected_count):
    root = root.resolve()
    manifest = read_json(root / "manifest.json")
    count = manifest["trials_per_arm"]
    seed = manifest["seed"]
    require(type(manifest["schema_version"]) is int and manifest["schema_version"] == 1,
            f"{name}: unsupported manifest schema")
    require(manifest["series"] == name and manifest["backend"] == "wss" and manifest["payload_bytes"] == SIZE,
            f"{name}: unexpected series identifier, transport, or payload length")
    require(type(seed) is int and type(count) is int and count > 0, f"{name}: invalid seed or trial count")
    require(expected_count is None or count == expected_count, f"{name}: expected {expected_count} trials per arm")

    revisions = manifest["revisions"]
    require(set(revisions) == set(REVISIONS), f"{name}: incorrect build roles")
    for role, commit in REVISIONS.items():
        require(revisions[role]["commit"] == commit and all(
            valid_sha256(revisions[role][key]) for key in ("core_sha256", "cli_sha256")
        ), f"{name}: incorrect {role} revision or build SHA-256")
    require(revisions["main"]["core_sha256"] != revisions["privacy"]["core_sha256"],
            f"{name}: both revisions use the same core executable")

    arm_results = {f"{client}-to-{server}": {
        "stages": dict.fromkeys(STAGES, 0), "ingress_tls_sessions": 0, "http_101_responses": 0,
        "trials_with_tls": 0, "trials_with_http_101": 0,
        "trials_with_two_cli_observations": 0, "diagnostic_markers": Counter(), "runner_errors": Counter(),
    } for client, server in ARMS}
    seen_trials = set()
    seen_paths = set()
    for row in read_jsonl(root / "trials.jsonl"):
        client, server, trial = row["client"], row["server"], row["trial"]
        require((client, server) in ARMS and type(trial) is int and 1 <= trial <= count,
                f"{name}: unexpected trial arm or number")
        arm_key = f"{client}-to-{server}"
        trial_id = f"{arm_key}-{trial:02d}"
        require(row["trial_id"] == trial_id and trial_id not in seen_trials,
                f"{name}: duplicate or invalid trial id {trial_id}")
        seen_trials.add(trial_id)
        require(row["client_revision"] == REVISIONS[client] and row["server_revision"] == REVISIONS[server],
                f"{name}/{trial_id}: revisions do not match the ordered arm")

        label = f"{name}/{trial_id}"
        try:
            stage, tls, upgrades, diagnostics, paths = inspect_trial(root, row, trial_id, seed)
        except (KeyError, TypeError) as error:
            raise ValueError(f"{label}: malformed trial evidence ({error})") from error
        require(seen_paths.isdisjoint(paths.values()), f"{label}: evidence path reused between trials")
        seen_paths.update(paths.values())
        arm = arm_results[arm_key]
        arm["stages"][stage] += 1
        arm["ingress_tls_sessions"] += tls
        arm["http_101_responses"] += upgrades
        arm["trials_with_tls"] += bool(tls)
        arm["trials_with_http_101"] += bool(upgrades)
        arm["trials_with_two_cli_observations"] += all(row["cli_observed"])
        arm["diagnostic_markers"].update(
            f"{side}/{marker}" for side, markers in diagnostics.items() for marker in set(markers)
        )
        if "runner_error" in row:
            phase, error = row["runner_error_context"], row["runner_error"]
            require(isinstance(phase, str) and isinstance(error, str), f"{label}: invalid runner error context")
            arm["runner_errors"][f"{phase}/{error}"] += 1

    require(len(seen_trials) == len(ARMS) * count, f"{name}: incomplete trial matrix")
    for role in REVISIONS:
        require(arm_results[f"{role}-to-{role}"]["stages"]["delivered"] > 0,
                f"{name}: the homogeneous {role} control delivered no verified payload")
    return manifest, {"seed": seed, "trials_per_arm": count, "arms": arm_results}


def verify_builds(revisions, path):
    builds = read_json(path)
    require(set(builds) == set(REVISIONS), "build provenance has incorrect roles")
    for role, commit in REVISIONS.items():
        build = builds[role]
        require(build["source"] == commit and build["target"] == "aarch64-unknown-linux-musl",
                f"{role}: unexpected staged revision or target")
        for app in ("core", "cli"):
            require(build["executables"][f"easytier-{app}"] == revisions[role][f"{app}_sha256"],
                    f"{role}: manifest SHA-256 disagrees with provenance for {app}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--primary", type=Path, required=True, help="directory of the main evidence series")
    parser.add_argument("--replay", type=Path, required=True, help="directory of the replay evidence series")
    parser.add_argument("--diagnostic", type=Path, help="optional diagnostic evidence, one trial per ordered arm")
    parser.add_argument("--trials", type=int, help="expected main trials per ordered arm")
    parser.add_argument("--replay-trials", type=int, help="expected replay trials per ordered arm")
    parser.add_argument("--builds", type=Path, help="staged builds.json (defaults to the shared parent, if present)")
    args = parser.parse_args()
    try:
        main_manifest, primary = inspect_series(args.primary, "main", args.trials)
        replay_manifest, replay = inspect_series(args.replay, "replay", args.replay_trials)
        require(main_manifest["revisions"] == replay_manifest["revisions"], "main and replay use different builds")
        require(primary["seed"] != replay["seed"], "main and replay use the same payload seed")
        require(all(main_manifest[key] == replay_manifest[key] for key in ("hostname", "port", "edge_sha256")),
                "main and replay use different endpoints or edge implementations")
        builds = args.builds
        parent = args.primary.resolve().parent
        if builds is None and parent == args.replay.resolve().parent and (parent / "builds.json").is_file():
            builds = parent / "builds.json"
        if builds is not None:
            verify_builds(main_manifest["revisions"], builds)
        summary = {"verified": True, "build_provenance_checked": builds is not None, "main": primary, "replay": replay}
        if args.diagnostic is not None:
            manifest, diagnostic = inspect_series(args.diagnostic, "main", 1)
            require(manifest["revisions"] == main_manifest["revisions"], "diagnostic series uses different builds")
            require(diagnostic["seed"] not in (primary["seed"], replay["seed"]),
                    "diagnostic series reuses a payload seed")
            require(all(manifest[key] == main_manifest[key] for key in ("hostname", "port", "edge_sha256")),
                    "diagnostic series uses a different endpoint or edge implementation")
            summary["diagnostic"] = diagnostic
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"Verification failed: {error}\n")
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
