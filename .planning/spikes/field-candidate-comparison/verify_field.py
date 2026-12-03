#!/usr/bin/env python3
"""Evaluate archived main/candidate field observations without opening sockets."""

import argparse
from collections import Counter, defaultdict
from datetime import datetime
import hashlib
import ipaddress
import json
from pathlib import Path
import re


ARMS = ("main", "candidate")
SIDES = ("client", "ingress")
SIZE = 256 * 1024
MIN_PAIRS = 20
MIN_GAIN_PP = 20
MAX_PAIR_SECONDS = 120
STAGES = {"connect", "tls", "transport", "admission", "routing", "transfer"}
SHA = re.compile(r"[0-9a-f]{64}")
REV = re.compile(r"[0-9a-f]{40}")
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}")
HOST = re.compile(r"[a-z0-9.-]+")
ASN = re.compile(r"AS[1-9][0-9]*")
TRANSPORT = re.compile(r"[a-z][a-z0-9+_-]*")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def valid(value, pattern):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def parse_time(value):
    parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
    require(parsed.utcoffset() is not None, "timestamps need a UTC offset")
    return parsed


def address_set(values):
    require(isinstance(values, list) and all(isinstance(value, str) for value in values),
            "addresses must be a list of IP strings")
    parsed = {ipaddress.ip_address(value) for value in values}
    require(len(parsed) == len(values), "duplicate addresses")
    return parsed


def scope_key(record):
    keys = ("hostname", "port", "service_path", "access_id", "access_asn", "route_id", "attempt_timeout_seconds")
    fields = tuple(record[key] for key in keys)
    host, port, path, access, asn, route, timeout = fields
    require(valid(host, HOST) and "." in host, "hostname must be a lowercase DNS name")
    require(type(port) is int and 1 <= port <= 65535, "invalid ingress port")
    require(isinstance(path, str) and path.startswith("/") and not any(c in path for c in "?#\r\n"),
            "expected an HTTP path without query or fragment")
    require(valid(access, LABEL) and valid(route, LABEL) and valid(asn, ASN),
            "invalid access, ASN, or route identifier")
    require(type(timeout) is int and 0 < timeout <= MAX_PAIR_SECONDS, "invalid per-attempt timeout")
    return fields


def validate_arms(arms):
    require(set(arms) == set(ARMS), "declare main and candidate arms")
    for arm, build in arms.items():
        require(valid(build["config_sha256"], SHA), f"{arm}: configuration SHA-256 missing")
        require(set(build["nodes"]) == set(SIDES), f"{arm}: declare both client and ingress builds")
        for node in build["nodes"].values():
            require(valid(node["revision"], REV) and all(valid(node[key], SHA) for key in ("core_sha256", "cli_sha256")),
                    f"{arm}: pin full source revision and binary SHA-256 for both sides")
            if node.get("patch_sha256") is not None:
                require(valid(node["patch_sha256"], SHA), f"{arm}: invalid patch SHA-256")
        require(isinstance(build["transports"], list) and bool(build["transports"])
                and all(valid(tunnel, TRANSPORT) for tunnel in build["transports"]),
                f"{arm}: declare permitted observed transport names")
    baseline = arms["main"]["nodes"].values()
    require(len({node["revision"] for node in baseline}) == 1 and all(node.get("patch_sha256") is None for node in baseline),
            "baseline must use one unpatched main revision on both sides")
    require(any(arms["main"][key] != arms["candidate"][key] for key in ("nodes", "config_sha256")),
            "arms have the same build and configuration")


def spike_013_mismatch(arms, addresses):
    spikes = Path(__file__).resolve().parents[1]
    experiment = spikes / "013-wss-address-recovery"
    manifests = {
        "main": spikes / "012-wss-version-compat/evidence/main-build.json",
        "candidate": experiment / "evidence/candidate-build.json",
    }
    pins = {}
    for role, path in manifests.items():
        build = json.loads(path.read_text())
        pins[role] = {"revision": build["source"], "patch_sha256": build.get("patch_sha256"),
                      "core_sha256": build["executables"]["easytier-core"],
                      "cli_sha256": build["executables"]["easytier-cli"]}
    require(pins["candidate"]["patch_sha256"] == hashlib.sha256((experiment / "candidate.patch").read_bytes()).hexdigest(),
            "GSD 013 manifest disagrees with candidate.patch")
    if not any(n >= 2 for n in Counter(addr.version for addr in addresses).values()):
        return "no_same_family_address_alternative"
    if arms["main"]["config_sha256"] != arms["candidate"]["config_sha256"]:
        return "different_field_configurations"
    for role, arm in arms.items():
        if set(arm["transports"]) != {"wss"}:
            return "unexpected_field_transport"
        for side, node in arm["nodes"].items():
            observed = {key: node.get(key) for key in pins[role]}
            allowed = (pins[role], pins["main"]) if side == "ingress" else (pins[role],)
            if observed not in allowed:
                return f"{role}/{side}/build_differs_from_gsd_013"
    return None


def order_for_window(seed, count):
    ranked = sorted(range(count), key=lambda index: hashlib.sha256(f"{seed}/{index}".encode()).digest())
    main_first = set(ranked[: (count + 1) // 2])
    return [ARMS if index in main_first else ARMS[::-1] for index in range(count)]


def expected_sha(window, pair, sender):
    nonce = f"dpi-field-candidate/{window}/{pair}"
    data = hashlib.shake_256(f"dpi-baseline/{nonce}/{sender}".encode()).digest(SIZE)
    return hashlib.sha256(data).hexdigest()


def artifact_path(root, record):
    if not isinstance(record, dict) or not isinstance(record.get("path"), str):
        return None
    relative = Path(record["path"])
    try:
        path = (root / relative).resolve()
    except (OSError, RuntimeError):
        return None
    if relative.is_absolute() or not path.is_relative_to(root) or not path.is_file():
        return None
    return path


def artifact_span(record):
    span = record.get("lines")
    if (isinstance(span, list) and len(span) == 2 and all(type(line) is int for line in span)
            and 1 <= span[0] <= span[1]):
        return tuple(span)
    return None


class Evidence:
    def __init__(self, root, windows, *, check_binaries=False):
        self.root = root.resolve()
        self.check_binaries = check_binaries
        self.references = defaultdict(list)
        self.shared = {}
        self.conflicts = set()
        for window in windows:
            for pair in window["pairs"]:
                for trial in pair["attempts"].values():
                    proofs = trial.get("artifacts")
                    if not isinstance(proofs, dict):
                        continue
                    for record in proofs.values():
                        if path := artifact_path(self.root, record):
                            self.references[path].append(artifact_span(record))
        for path, spans in self.references.items():
            if len(spans) < 2:
                continue
            if None in spans:
                self.conflicts.add(path)
                continue
            ordered = sorted(spans)
            if any(left[1] >= right[0] for left, right in zip(ordered, ordered[1:])):
                self.conflicts.add(path)

    def artifact(self, path):
        if path in self.shared:
            return self.shared[path]
        try:
            data = path.read_bytes()
        except OSError:
            return None, []
        artifact = (hashlib.sha256(data).hexdigest(), data.splitlines())
        if len(self.references[path]) > 1:
            self.shared[path] = artifact
        return artifact

    def issue(self, proofs, attempt_id, nodes):
        if not isinstance(proofs, dict) or set(proofs) != set(SIDES):
            return "missing_or_corrupt_endpoint_evidence"
        for side, record in proofs.items():
            path = artifact_path(self.root, record)
            if path is None or not valid(record.get("sha256"), SHA):
                return "missing_or_corrupt_endpoint_evidence"
            if path in self.conflicts:
                return "reused_evidence_without_distinct_ranges"
            digest, lines = self.artifact(path)
            if digest != record["sha256"]:
                return "missing_or_corrupt_endpoint_evidence"
            if "lines" in record:
                span = artifact_span(record)
                if span is None or span[1] > len(lines):
                    return "invalid_evidence_range"
                lines = lines[span[0] - 1:span[1]]
            markers = [line for line in lines if line.startswith(b"attempt_id=")]
            if markers != [f"attempt_id={attempt_id} side={side}".encode()]:
                return "evidence_not_bound_to_attempt"
            if self.check_binaries:
                for key in ("core_sha256", "cli_sha256"):
                    prefix = f"{key}=".encode()
                    recorded = [line[len(prefix):] for line in lines if line.startswith(prefix)]
                    if recorded != [nodes[side][key].encode()]:
                        return f"{side}/{key}_differs_from_binary_evidence"
        return None


def delivery_verified(record, arm, scope, attempted, window_id, pair_id):
    selected, routes = record.get("selected"), record.get("tun_routes")
    if not isinstance(selected, dict) or not isinstance(routes, dict):
        return False
    if (selected.get("direct") is not True or selected.get("transport") not in arm["transports"]
            or selected.get("authenticated_peer") != scope["authenticated_peer"]):
        return False
    address = selected.get("destination_ip")
    if not isinstance(address, str):
        return False
    try:
        destination = ipaddress.ip_address(address)
    except ValueError:
        return False
    if destination not in attempted:
        return False
    for side, opposite, direction, sender in (("client", "ingress", "b_to_a", "server"),
                                               ("ingress", "client", "a_to_b", "client")):
        target = scope["tun"][side]
        route = routes.get(side)
        if route != {"source": target["ip"], "destination": scope["tun"][opposite]["ip"], "device": target["device"]}:
            return False
        data = record.get(direction)
        if (not isinstance(data, dict) or data.get("bytes") != SIZE
                or data.get("sha256") != expected_sha(window_id, pair_id, sender)):
            return False
    return True


def attempt_outcome(record, arm, scope, expected_scope, addresses, evidence, window_id, pair_id, elapsed_seconds):
    if scope_key(record) != expected_scope or address_set(record["resolved_ips"]) != addresses:
        return "ineligible", "different_access_endpoint_rrset_or_timeout"
    attempted = record["attempted_ips"]
    require(isinstance(attempted, list) and all(isinstance(value, str) for value in attempted),
            "attempted_ips must be a list of IP strings")
    attempted = {ipaddress.ip_address(value) for value in attempted}
    if not attempted or not attempted.issubset(addresses):
        return "ineligible", "no_qualified_observed_destination"
    if record.get("build") != {key: arm[key] for key in ("nodes", "config_sha256")}:
        return "ineligible", "different_or_unconfirmed_build"
    if any(record.get(key) is not True for key in ("cold_session", "listener_ready", "explicit_peer_checked")):
        return "ineligible", "unconfirmed_fresh_session_listener_or_peer"
    if issue := evidence.issue(record.get("artifacts"), record["id"], arm["nodes"]):
        return "ineligible", issue

    observed = record.get("outcome")
    if observed == "delivered" and delivery_verified(record, arm, scope, attempted, window_id, pair_id):
        if elapsed_seconds > scope["attempt_timeout_seconds"]:
            return "failed", "late"
        return "delivered", ""
    if observed == "failed" and record.get("failure_stage") in STAGES:
        if not (record.get("a_to_b") and record.get("b_to_a")):
            return "failed", record["failure_stage"]
    return "ineligible", "unverified_delivery_or_failure"


def inspect_window(window, arms, scope, evidence, seen_pairs, seen_attempts):
    label, seed, target = window["id"], window["seed"], window["planned_pairs"]
    start, end = parse_time(window["starts_at"]), parse_time(window["ends_at"])
    require(valid(label, LABEL) and type(seed) is int and start < end, "invalid window ID, seed, or interval")
    require(type(target) is int and target >= MIN_PAIRS, f"{label}: predeclare at least 20 paired trials")
    pairs = window["pairs"]
    require(isinstance(pairs, list) and len(pairs) <= target, f"{label}: invalid paired observation list")
    expected_scope = scope_key(scope)
    addresses = address_set(scope["owned_ips"])
    counts, exclusions, failure_stages = Counter(), Counter(), Counter()
    attempted_destinations = {arm: Counter() for arm in ARMS}
    selected_destinations = {arm: Counter() for arm in ARMS}
    selected_transports = {arm: Counter() for arm in ARMS}
    previous_end = start
    for pair, order in zip(pairs, order_for_window(seed, target)):
        pair_id, attempts = pair["id"], pair["attempts"]
        require(valid(pair_id, LABEL) and pair_id not in seen_pairs, f"{label}: duplicate or invalid pair ID")
        require(set(attempts) == set(ARMS), f"{pair_id}: exactly two arms required")
        seen_pairs.add(pair_id)
        times = {}
        for arm in order:
            trial = attempts[arm]
            attempt_id = trial["id"]
            require(valid(attempt_id, LABEL) and attempt_id not in seen_attempts, f"{pair_id}: repeated or invalid attempt ID")
            seen_attempts.add(attempt_id)
            began, finished = parse_time(trial["started_at"]), parse_time(trial["finished_at"])
            require(previous_end <= began < finished <= end, f"{pair_id}: timing violates window or planned arm order")
            previous_end = finished
            times[arm] = (began, finished)
        if (times[order[1]][0] - times[order[0]][0]).total_seconds() > MAX_PAIR_SECONDS:
            exclusions["pair_starts_too_far_apart"] += 1
            continue

        outcomes = {}
        for arm in ARMS:
            began, finished = times[arm]
            elapsed = (finished - began).total_seconds()
            outcomes[arm] = attempt_outcome(attempts[arm], arms[arm], scope, expected_scope, addresses,
                                            evidence, label, pair_id, elapsed)
        if any(outcome == "ineligible" for outcome, _ in outcomes.values()):
            for arm, (outcome, reason) in outcomes.items():
                if outcome == "ineligible":
                    exclusions[f"{arm}/{reason}"] += 1
            continue
        counts[tuple(outcomes[arm][0] for arm in ARMS)] += 1
        for arm, (outcome, reason) in outcomes.items():
            trial = attempts[arm]
            attempted_destinations[arm].update({str(ipaddress.ip_address(value)) for value in trial["attempted_ips"]})
            if outcome == "failed":
                failure_stages[f"{arm}/{reason}"] += 1
            else:
                destination = ipaddress.ip_address(trial["selected"]["destination_ip"])
                selected_destinations[arm][str(destination)] += 1
                selected_transports[arm][trial["selected"]["transport"]] += 1

    usable = sum(counts.values())
    both, main_only, candidate_only, neither = (counts["delivered", "delivered"], counts["delivered", "failed"],
                                                 counts["failed", "delivered"], counts["failed", "failed"])
    main_delivered, candidate_delivered = both + main_only, both + candidate_only
    main_failures = usable - main_delivered
    gain = candidate_delivered - main_delivered
    if exclusions:
        verdict, reason = "INELIGIBLE", "unqualified_recorded_pairs"
    elif usable < target:
        verdict, reason = "INCONCLUSIVE", "incomplete_paired_window"
    elif main_failures == 0:
        verdict, reason = "INCONCLUSIVE", "main_failure_not_reproduced"
    elif 100 * gain >= MIN_GAIN_PP * usable:
        verdict, reason = "PASS", "delivery_gain_reached"
    else:
        verdict, reason = "FAIL", "delivery_gain_below_threshold"
    return (start, end), {
        "id": label, "seed": seed, "verdict": verdict, "reason": reason,
        "planned_pairs": target, "recorded_pairs": len(pairs), "usable_pairs": usable,
        "both_delivered": both, "main_only": main_only, "candidate_only": candidate_only, "neither_delivered": neither,
        "main_delivered": main_delivered, "candidate_delivered": candidate_delivered, "main_failures": main_failures,
        "gain_pp": 100 * gain / usable if usable else None,
        "excluded_observations_by_reason": dict(exclusions), "failure_stages": dict(failure_stages),
        "late_deliveries": {arm: failure_stages[f"{arm}/late"] for arm in ARMS},
        "trials_by_attempted_destination": attempted_destinations,
        "deliveries_by_selected_destination": selected_destinations,
        "deliveries_by_selected_transport": selected_transports,
    }


def evaluate(document, evidence, *, spike=None):
    require(spike in (None, "013"), "unknown spike profile")
    kind, windows = document["kind"], document["windows"]
    require(type(document["schema"]) is int and document["schema"] == 1 and kind in ("field", "fixture", "offline"),
            "expected schema 1 and a field, fixture, or offline kind")
    require(isinstance(windows, list) and len(windows) <= 2, "expected up to two independent windows")
    require(all(isinstance(window["pairs"], list) for window in windows), "each window needs a list of pairs")
    result = {"kind": kind, "windows": [], "operator_attribution": "unestablished",
              "pairs_recorded": sum(len(window["pairs"]) for window in windows),
              "minimum_gain_pp_per_window": MIN_GAIN_PP, "maximum_pair_start_gap_seconds": MAX_PAIR_SECONDS}
    if spike:
        result["spike"] = spike
    if not any(window["pairs"] for window in windows):
        return dict(result, verdict="NO_DATA", reason="no_observed_pairs")

    scope, arms = document["scope"], document["arms"]
    addresses = address_set(scope["owned_ips"])
    require(bool(addresses) and valid(scope["authenticated_peer"], SHA),
            "declare the owned IP set and authenticated peer fingerprint")
    require(set(scope["tun"]) == set(SIDES), "declare both TUN addresses and devices")
    for tun in scope["tun"].values():
        ipaddress.ip_address(tun["ip"])
        require(valid(tun["device"], LABEL), "invalid TUN interface")
    require(scope["tun"]["client"]["ip"] != scope["tun"]["ingress"]["ip"], "TUN addresses must differ")
    validate_arms(arms)
    if spike == "013":
        mismatch = spike_013_mismatch(arms, addresses)
        if mismatch:
            return dict(result, verdict="INELIGIBLE", reason=mismatch)
    evidence = Evidence(evidence, windows, check_binaries=spike == "013")
    seen_pairs, seen_attempts = set(), set()
    times = []
    for window in windows:
        interval, metrics = inspect_window(window, arms, scope, evidence, seen_pairs, seen_attempts)
        times.append(interval)
        result["windows"].append(metrics)
    if len(windows) == 2:
        initial, repeat = windows
        require(initial["id"] != repeat["id"] and initial["seed"] != repeat["seed"] and times[0][1] <= times[1][0],
                "repeat must use a distinct ID and seed in a later, nonoverlapping window")

    decisions = {window["verdict"] for window in result["windows"]}
    if kind != "field":
        verdict, reason = "INELIGIBLE", "not_field_observations"
    elif scope.get("owned_test_ingress") is not True:
        verdict, reason = "INELIGIBLE", "ingress_ownership_unconfirmed"
    elif "INELIGIBLE" in decisions:
        verdict, reason = "INELIGIBLE", "unqualified_recorded_pairs"
    elif len(windows) < 2 or "INCONCLUSIVE" in decisions:
        verdict, reason = "INCONCLUSIVE", "two_qualified_windows_with_main_failure_required"
    elif decisions == {"PASS"}:
        verdict, reason = "PASS", "delivery_gain_reached_in_each_window"
    else:
        verdict, reason = "FAIL", "delivery_gain_below_threshold_in_at_least_one_window"
    return dict(result, verdict=verdict, reason=reason)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("observations", nargs="?", type=Path)
    parser.add_argument("--evidence-dir", type=Path, help="directory of referenced evidence files, defaults to observations directory")
    parser.add_argument("--spike", choices=("013",), help="bind observations to the measured spike builds and configuration conditions")
    parser.add_argument("--plan", nargs=2, type=int, metavar=("PAIRS", "SEED"), help="print a predeclared balanced trial order")
    args = parser.parse_args()
    if args.plan is not None:
        count, seed = args.plan
        if args.observations or args.evidence_dir or args.spike or count < MIN_PAIRS:
            parser.error("--plan requires at least 20 trials and no input or evidence directory")
        print(json.dumps(order_for_window(seed, count)))
        return 0
    if args.observations is None:
        parser.error("provide observations or --plan PAIRS SEED")
    try:
        doc = json.loads(args.observations.read_text(encoding="utf-8"))
        result = evaluate(doc, (args.evidence_dir or args.observations.parent).resolve(), spike=args.spike)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.exit(3, f"Invalid field observations: {error}\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return {"PASS": 0, "FAIL": 1}.get(result["verdict"], 2)


if __name__ == "__main__":
    raise SystemExit(main())
