#!/usr/bin/env python3
"""Verify the integrated GSD 019 transport matrix and underlying payloads."""

import argparse
from collections import Counter
import hashlib
import importlib.util
import json
from pathlib import Path
import re

from run_vm import HERE, PRIOR, REVISION


spec = importlib.util.spec_from_file_location("dpi012_verify", PRIOR / "verify.py")
compat = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compat)
compat.REVISIONS = {"main": REVISION, "privacy": REVISION}


def verify_tcp(root: Path, series: str, expected_count: int, wss_manifest: dict) -> dict:
    manifest = compat.read_json(root / "manifest.json")
    compat.require(manifest["series"] == series and manifest["backend"] == "tcp",
                   f"{series}: expected TCP results")
    compat.require(manifest["trials_per_arm"] == expected_count,
                   f"{series}: unexpected TCP trial count")
    for shared in ("schema_version", "seed", "payload_bytes", "revisions", "wait_seconds"):
        compat.require(manifest[shared] == wss_manifest[shared],
                       f"{series}: WSS/TCP {shared} mismatch")
    observed = {f"{client}-to-{server}": Counter() for client, server in compat.ARMS}
    seen = set()
    for row in compat.read_jsonl(root / "trials.jsonl"):
        client, server, trial = row["client"], row["server"], row["trial"]
        trial_id = f"{client}-to-{server}-{trial:02d}"
        compat.require((client, server) in compat.ARMS and 1 <= trial <= expected_count
                       and trial_id not in seen and row["trial_id"] == trial_id,
                       f"{series}: invalid or repeated TCP trial")
        seen.add(trial_id)
        compat.require(row["nonce"] == f"dpi12/{manifest['seed']}/{trial_id}"
                       and row["cli_observed"] == [True, True],
                       f"{trial_id}: invalid two-sided observation")
        delivered = row["stage"] == "delivered"
        compat.require(row["overlay"] is delivered and row["stage"] in {"overlay", "delivered"},
                       f"{trial_id}: invalid TCP outcome")
        if delivered:
            routes = row["routes"]
            compat.require(row["tunnels"] == [["tcp"], ["tcp"]] and len(routes) == 2 and all(
                route.startswith(f"{destination} ") and re.search(r"\bdev dpitun\b", route)
                for route, destination in zip(routes, compat.TUN_DESTINATIONS)
            ), f"{trial_id}: unexpected TCP tunnel or TUN routes")
            for sender, direction in (("client", "a_to_b"), ("server", "b_to_a")):
                compat.require(compat.received_payload(row[direction], row["nonce"], sender, trial_id),
                               f"{trial_id}: invalid {direction} payload")
        else:
            compat.require(not row["routes"] and row["a_to_b"] is None and row["b_to_a"] is None,
                           f"{trial_id}: transfer evidence without an overlay")
            compat.require(any("peer handshake headers must be anonymous" in messages
                               for messages in row["diagnostics"].values()),
                           f"{trial_id}: absence of a reproduced admission mismatch")
        observed[f"{client}-to-{server}"][row["stage"]] += 1
    compat.require(len(seen) == len(compat.ARMS) * expected_count, f"{series}: incomplete TCP matrix")
    for role in compat.REVISIONS:
        compat.require(observed[f"{role}-to-{role}"]["delivered"] == expected_count,
                       f"{series}: homogeneous TCP control did not always deliver")
    return observed


def verify(root: Path, trials: dict[str, int], *, wss_only: bool = False) -> dict:
    builds = compat.read_json(root / "builds.json")
    patch_digest = hashlib.sha256((HERE / "candidate.patch").read_bytes()).hexdigest()
    compat.require(builds["privacy"].get("patch_sha256") == patch_digest,
                   "candidate provenance does not match the published patch")
    compat.require(builds["main"]["executables"]["easytier-cli"]
                   == builds["privacy"]["executables"]["easytier-cli"],
                   "the comparison must use the same compatible CLI")
    report = {}
    seeds = set()
    for series, count in trials.items():
        scope = report[series] = {}
        wss_manifest, wss = compat.inspect_series(root / series / "wss", series, count)
        compat.verify_builds(wss_manifest["revisions"], root / "builds.json")
        compat.require(wss["seed"] not in seeds, "main and replay seeds must be distinct")
        seeds.add(wss["seed"])
        for arm_name, arm in wss["arms"].items():
            compat.require(arm["trials_with_http_101"] == count and not arm["runner_errors"],
                           f"{series}/{arm_name}: incomplete WSS observation")
            initiator, responder = arm_name.split("-to-")
            if initiator == responder:
                compat.require(arm["stages"]["delivered"] == count,
                               f"{series}/{arm_name}: homogeneous WSS control did not always deliver")
            if arm["stages"]["overlay"]:
                compat.require(any(
                    key.endswith("/peer handshake headers must be anonymous")
                    for key in arm["diagnostic_markers"]
                ), f"{series}/{arm_name}: WSS failure lacked an admission mismatch")
        scope["wss"] = wss
        if not wss_only:
            scope["tcp"] = verify_tcp(root / series / "tcp", series, count, wss_manifest)
    mixed = ("main-to-privacy", "privacy-to-main")
    return {
        "revision": REVISION,
        "transports": ["wss"] if wss_only else ["wss", "tcp"],
        "base_to_anonymous_rolling_upgrade_passed": all(
            result["wss"]["arms"][arm]["stages"]["delivered"] == trials[series]
            and (wss_only or result["tcp"][arm]["delivered"] == trials[series])
            for series, result in report.items()
            for arm in mixed
        ),
        "series": report,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--replay-trials", type=int, default=2)
    parser.add_argument("--wss-only", action="store_true")
    args = parser.parse_args()
    counts = {"main": args.trials, "replay": args.replay_trials}
    print(json.dumps(verify(args.evidence, counts, wss_only=args.wss_only), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
