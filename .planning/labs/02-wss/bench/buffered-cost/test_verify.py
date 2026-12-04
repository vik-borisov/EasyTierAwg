#!/usr/bin/env python3
"""Exercise cost thresholds and verify semantic corruption checks on copies of real attempts."""

import argparse
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
from tempfile import TemporaryDirectory

spec = spec_from_file_location("buffered_cost_checks", Path(__file__).with_name("verify.py"))
checks = module_from_spec(spec)
spec.loader.exec_module(checks)


def rejects(action, message):
    try:
        action()
    except ValueError as error:
        if message not in str(error):
            raise AssertionError(f"expected {message}, got {error!s}") from error
    else:
        raise AssertionError(f"accepted corrupted proof: {message}")


def gate_cases():
    report = {"series": {}, "limits": checks.LIMITS, "decision": "PASS"}
    for series, loads in checks.EXPECTED.items():
        report["series"][series] = {}
        for work, n in loads.items():
            builds = {mode: {name: 1.0 if mode == "main" else lim for name, lim in checks.LIMITS.items()}
                      for mode in ("main", "candidate")}
            for entry in builds.values():
                entry.update(attempted=n, delivered=n)
            report["series"][series][work] = {"per_build": builds, "candidate_over_main": dict(checks.LIMITS),
                    "pass": True, "gates": {key: True for key in checks.LIMITS}}
    assert checks.verify_gates(report) == 12
    sample = report["series"]["replay"]["bulk"]
    key = "goodput_median_mbps"
    sample["per_build"]["candidate"][key] = sample["candidate_over_main"][key] = .849999
    rejects(lambda: checks.verify_gates(report), "reported budget gate mismatch")
    sample["gates"][key] = sample["pass"] = False
    report["decision"] = "FAIL"
    assert checks.verify_gates(report) == 11
    wrong = deepcopy(report)
    wrong["limits"] = dict(checks.LIMITS, goodput_median_mbps=.8)
    rejects(lambda: checks.verify_gates(wrong), "changed budget")


def archive_cases(root):
    with checks.evidence_directory(root / "accepted") as raw:
        checks.verify_files(raw, checks.read(raw / "manifest.json")["sha256"])
        folder = raw / "main/evidence/main-short"
        public = {p.name: checks.file_digest(p) for p in (folder / "public").iterdir()}
        pair = [json.loads(line) for line in (folder / "trials.jsonl").read_text().splitlines()[:2]]
        checks.verify_pair_identity(pair, public)
        rejects(lambda: checks.verify_pair_identity(pair[:1], public), "missing member of adjacent pair")
        candidate = next(r for r in pair if r["build"] == "candidate")
        for field, value, message in (("core_sha256", checks.BASE_CORE, "wrong live ELF"),
                                      ("write_buffer_markers", [], "no buffer proof"),
                                      ("write_buffer_env", None, "buffer disabled")):
            copy = deepcopy(candidate)
            copy["buffered_cost"]["server"][field] = value
            rejects(lambda: checks.verify_runtime(copy, public), message)
        copy = deepcopy(candidate)
        copy["buffered_cost"]["server"]["write_buffer_markers"] = [
            "wss_server_write_buffer=16384 role=server local_addr=192.0.2.2:4433 peer_addr=192.0.2.1:1"]
        rejects(lambda: checks.verify_runtime(copy, public), "no buffer proof")
        # Rehash the altered log so only the missing ECH acceptance can invalidate the row.
        with TemporaryDirectory() as work:
            copy = deepcopy(candidate)
            for role, proof in copy["native_tls"].items():
                log = Path(work) / proof["path"]
                log.parent.mkdir(exist_ok=True)
                original = (folder / proof["path"]).read_text()
                log.write_text(original if role == "client" else original.replace("accepted", "rejected"))
                proof["sha256"] = checks.file_digest(log)
            rejects(lambda: checks.cost.check_peers(Path(work), copy), "server: missing unambiguous ECH acceptance")
        copy = deepcopy(pair)
        for peer in copy[0]["buffered_cost"].values():
            peer["peer_pin_sha256"] = "0" * 64
        rejects(lambda: checks.verify_pair_identity(copy, public), "identity changed within an adjacent pair")
    published = checks.read(root / "result.json")
    damaged = deepcopy(published)
    ratio = damaged["series"]["main"]["short"]["candidate_over_main"]
    ratio["wire_median_bytes"] += .001
    rejects(lambda: checks.verify_gates(damaged), "ratio mismatch")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", nargs="?", type=Path)
    options = parser.parse_args()
    gate_cases()
    if options.archive:
        archive_cases(options.archive)
    print("PASS")
