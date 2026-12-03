#!/usr/bin/env python3
"""Verify measured browser controls and apply historical fixed GSD 009 rules."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from corpus import PATTERNS, payload, sizes


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True)


def verify(directory):
    manifest = json.loads((directory / "manifest.json").read_text())
    plan = json.loads((directory / "plan.json").read_text())
    rules = json.loads((directory / "fixed-rules.json").read_text())
    browsers = json.loads((directory / "browsers.json").read_text())
    rows = [json.loads(line) for line in (directory / "sessions.jsonl").read_text().splitlines()]
    errors = []

    def need(condition, message):
        if not condition:
            errors.append(message)

    need(manifest["kind"] == "loopback-control-corpus" and manifest["hostname"] == "dpi-edge.localhost"
         and manifest["port"] == 4433 and manifest["session_tickets"] == 0, "scope and cold TLS settings")
    need(manifest["plan_sha256"] == sha(directory / "plan.json") and
         manifest["rules_sha256"] == sha(directory / "fixed-rules.json"), "predeclared plan and rules")
    need(manifest["cert_sha256"] == sha(directory / "leaf.pem"), "certificate fingerprint")
    need(rules["rules"]["baseline"]["after_upgrade"] == [71] and
         rules["rules"]["variant"]["after_upgrade"] == [87], "historical record-length rules")
    need(rules["rules"]["baseline"]["hello"] == [[240, [], ["TLS1.3", "TLS1.2"]]] and
         rules["rules"]["variant"]["hello"] == [[232, [], ["TLS1.3"]]], "historical TLS rules")
    expected_groups = {f"b{build}-{pattern}" for build in (1208, 1248) for pattern in PATTERNS}
    need(set(plan) == set(browsers) == expected_groups and manifest["cohorts"] == 8 and
         manifest["sessions_per_cohort"] == 12, "complete browser/pattern matrix")
    expected = {(group, index) for group in expected_groups for index in range(12)}
    need(len(rows) == len(expected), "one trace per planned WSS session")
    connections = {tuple(row["tls_connection_peer"]) for row in rows}
    need(len(connections) == len(rows), "distinct observed TLS socket endpoints")
    report = {group: {"browser_sha256": browsers[group]["sha256"], "pattern": plan[group]["pattern"],
                     "sessions": 0, "verified_application_messages": 0, "first_client_record_lengths": Counter(),
                     "fixed_rule_false_positives": {role: {stage: 0 for stage in ("hello", "after_upgrade")}
                                                    for role in ("baseline", "variant")}}
              for group in expected_groups}
    for group in expected_groups:
        need((directory / f"done-{group}").is_file() and not (directory / f"error-{group}").exists(),
             f"{group}: browser completed byte checks")
        need(browsers[group]["sessions"] == 12 and browsers[group]["fresh_profile"] is True,
             f"{group}: browser provenance")
        need(plan[group]["messages"] == [sizes(plan[group]["pattern"], index) for index in range(12)],
             f"{group}: deterministic application plan")
    need(len({browsers[group]["sha256"] for group in expected_groups}) == 2, "two browser binaries")
    for row in rows:
        key = (row["group"], row["index"])
        need(key in expected, f"unexpected or duplicate session {key}")
        expected.discard(key)
        group, index = key
        stats = report[group]
        need(row.get("completed") is True and "error" not in row and row["resumed"] is False
             and row["tls"] == "TLSv1.3" and row["upgraded"] is True, f"{key}: completed fresh TLS/WSS")
        need(row["pattern"] == plan[group]["pattern"], f"{key}: pattern identity")
        expected_messages = [{"bytes": size, "sha256": hashlib.sha256(payload(index, message, size)).hexdigest()}
                             for message, size in enumerate(sizes(row["pattern"], index))]
        need(row["messages"] == expected_messages, f"{key}: verified messages")
        hello = row["hello"]
        need(hello["sni"] == [manifest["hostname"]] and "TLS1.3" in hello["offered_versions"],
             f"{key}: ClientHello identity")
        need(row["records"][0][:2] == ["c", 22], f"{key}: ClientHello record")
        after = row["after_upgrade"]
        need(after and after[0][0] == "s" and any(direction == "c" for direction, _ in after),
             f"{key}: post-Upgrade records")
        records = [[direction, size] for direction, record_type, size in row["records"] if record_type == 23]
        need(any(records[start:start + len(after)] == after for start in range(len(records))),
             f"{key}: TLS record alignment")
        first_length = next(size for direction, size in after if direction == "c")
        features = {"hello": [row["records"][0][2], hello["offered_alpn"], hello["offered_versions"]],
                    "after_upgrade": first_length}
        stats["sessions"] += 1
        stats["verified_application_messages"] += len(row["messages"])
        stats["first_client_record_lengths"][first_length] += 1
        for role, stages in rules["rules"].items():
            for stage, selected in stages.items():
                stats["fixed_rule_false_positives"][role][stage] += int(canonical(features[stage]) in
                                                                     {canonical(value) for value in selected})
    need(not expected, f"missing sessions {len(expected)}")
    return {"ok": not errors, "errors": errors, "sessions": len(rows),
            "distinct_tls_socket_endpoints": len(connections),
            "application_messages": sum(row["verified_application_messages"] for row in report.values()),
            "cohorts": report, "scope": "two browser binaries, four synthetic applications, one loopback host and date",
            "new_easytier_or_shaping_candidate_measured": False,
            "evidence_sha256": {path.name: sha(path) for path in (directory / "manifest.json",
                directory / "plan.json", directory / "fixed-rules.json", directory / "browsers.json",
                directory / "sessions.jsonl")}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()
    result = verify(args.evidence)
    print(json.dumps(result, indent=2, sort_keys=True))
    raise SystemExit(0 if result["ok"] else 1)
