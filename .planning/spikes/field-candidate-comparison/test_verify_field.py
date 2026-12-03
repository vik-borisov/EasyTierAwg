from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
import unittest

from verify_field import ARMS, SIZE, evaluate, expected_sha, order_for_window


def example(root, *, wins=(4, 4), main_failed=4, kind="fixture", count=20, timeout=45, durations=None):
    scope = {
        "hostname": "ingress.example.test", "port": 443, "service_path": "/peer",
        "access_id": "test-access", "access_asn": "AS64496", "route_id": "test-route",
        "attempt_timeout_seconds": timeout,
        "owned_test_ingress": True, "owned_ips": ["192.0.2.1", "192.0.2.2"],
        "authenticated_peer": "a" * 64,
        "tun": {"client": {"ip": "10.203.42.1", "device": "dpitun"},
                "ingress": {"ip": "10.203.42.2", "device": "dpitun"}},
    }
    main = {"revision": "1" * 40, "core_sha256": "2" * 64, "cli_sha256": "3" * 64}
    candidate = dict(main, core_sha256="4" * 64, patch_sha256="5" * 64)
    builds = {
        "main": {"nodes": {"client": main, "ingress": main}, "config_sha256": "6" * 64, "transports": ["wss"]},
        "candidate": {"nodes": {"client": candidate, "ingress": main}, "config_sha256": "6" * 64,
                      "transports": ["wss"]},
    }
    windows = []
    for window_index, gain in enumerate(wins):
        start = datetime(2026, 12, 3 + window_index, 12, tzinfo=timezone.utc)
        window_id = f"w{window_index}"
        seed = 1200 + window_index
        pairs = []
        for index, order in enumerate(order_for_window(seed, count)):
            pair_id = f"{window_id}-p{index}"
            attempts = {}
            for position, arm in enumerate(order):
                began = start + timedelta(seconds=index * 12 + position * 5)
                duration = durations[arm] if durations else 4
                attempt_id = f"{pair_id}-{arm}"
                attempt = {
                    key: scope[key] for key in ("hostname", "port", "service_path", "access_id", "access_asn", "route_id",
                                                "attempt_timeout_seconds")
                }
                attempt.update(id=attempt_id, started_at=began.isoformat(),
                               finished_at=(began + timedelta(seconds=duration)).isoformat(),
                               resolved_ips=list(scope["owned_ips"]), cold_session=True,
                               listener_ready=True, explicit_peer_checked=True,
                               build={key: builds[arm][key] for key in ("nodes", "config_sha256")}, artifacts={})
                for side in ("client", "ingress"):
                    name = f"{attempt_id}-{side}.log"
                    data = f"attempt_id={attempt_id} side={side}\nsynthetic observation\n".encode()
                    (root / name).write_bytes(data)
                    attempt["artifacts"][side] = {"path": name, "sha256": hashlib.sha256(data).hexdigest()}
                choice = scope["owned_ips"][ARMS.index(arm)]
                attempt["attempted_ips"] = [choice]
                failures = main_failed if arm == "main" else max(0, main_failed - gain)
                if index < failures:
                    attempt.update(outcome="failed", failure_stage="connect")
                else:
                    attempt.update(outcome="delivered", selected={"direct": True, "transport": "wss",
                                   "authenticated_peer": scope["authenticated_peer"], "destination_ip": choice},
                                   tun_routes={
                                       "client": {"source": "10.203.42.1", "destination": "10.203.42.2", "device": "dpitun"},
                                       "ingress": {"source": "10.203.42.2", "destination": "10.203.42.1", "device": "dpitun"},
                                   })
                    for direction, sender in (("a_to_b", "client"), ("b_to_a", "server")):
                        attempt[direction] = {"bytes": SIZE, "sha256": expected_sha(window_id, pair_id, sender)}
                attempts[arm] = attempt
            pairs.append({"id": pair_id, "attempts": attempts})
        windows.append({"id": window_id, "seed": seed, "planned_pairs": count, "pairs": pairs,
                        "starts_at": start.isoformat(), "ends_at": (start + timedelta(seconds=count * 12 + 60)).isoformat()})
    return {"schema": 1, "kind": kind, "scope": scope, "arms": builds, "windows": windows}


def sync_013_build_evidence(root, document):
    for window in document["windows"]:
        for pair in window["pairs"]:
            for arm, attempt in pair["attempts"].items():
                build = document["arms"][arm]
                attempt["build"] = deepcopy({key: build[key] for key in ("nodes", "config_sha256")})
                for side, artifact in attempt["artifacts"].items():
                    node = build["nodes"][side]
                    data = (
                        f"attempt_id={attempt['id']} side={side}\n"
                        f"core_sha256={node['core_sha256']}\n"
                        f"cli_sha256={node['cli_sha256']}\n"
                        "synthetic observation\n"
                    ).encode()
                    (root / artifact["path"]).write_bytes(data)
                    artifact["sha256"] = hashlib.sha256(data).hexdigest()


def example_013(root):
    spikes = Path(__file__).resolve().parents[1]
    filenames = {
        "main": spikes / "012-wss-version-compat/evidence/main-build.json",
        "candidate": spikes / "013-wss-address-recovery/evidence/candidate-build.json",
    }
    pins = {}
    for arm, path in filenames.items():
        manifest = json.loads(path.read_text())
        pins[arm] = {
            "revision": manifest["source"],
            "core_sha256": manifest["executables"]["easytier-core"],
            "cli_sha256": manifest["executables"]["easytier-cli"],
        }
        if arm == "candidate":
            pins[arm]["patch_sha256"] = manifest["patch_sha256"]

    document = example(root, kind="field")
    for arm in ARMS:
        document["arms"][arm]["nodes"] = {"client": dict(pins[arm]), "ingress": dict(pins["main"])}
    sync_013_build_evidence(root, document)
    return document


class FieldComparisonTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()

    def test_exact_gain_per_window_with_different_selected_addresses(self):
        observation = example(self.root, kind="field")
        result = evaluate(observation, self.root)
        self.assertEqual(result["verdict"], "PASS")
        self.assertEqual([window["gain_pp"] for window in result["windows"]], [20, 20])
        self.assertEqual(result["windows"][0]["deliveries_by_selected_destination"],
                         {"main": {"192.0.2.1": 16}, "candidate": {"192.0.2.2": 20}})

    def test_a_pooled_positive_cannot_substitute_for_independent_repeat(self):
        result = evaluate(example(self.root, kind="field", main_failed=7, wins=(7, 3)), self.root)
        self.assertEqual(result["verdict"], "FAIL")
        self.assertEqual([window["gain_pp"] for window in result["windows"]], [35, 15])

    def test_no_data_and_no_failure_are_distinct(self):
        self.assertEqual(evaluate({"schema": 1, "kind": "offline", "windows": []}, self.root)["verdict"], "NO_DATA")
        result = evaluate(example(self.root, kind="field", main_failed=0, wins=(0, 0)), self.root)
        self.assertEqual(result["verdict"], "INCONCLUSIVE")
        self.assertEqual(result["windows"][0]["reason"], "main_failure_not_reproduced")

    def test_fixture_cannot_claim_field_pass(self):
        self.assertEqual(evaluate(example(self.root), self.root)["verdict"], "INELIGIBLE")

    def test_mismatched_rrset_or_destination_excludes_the_pair(self):
        document = example(self.root, kind="field")
        first = document["windows"][0]["pairs"][0]["attempts"]["candidate"]
        first["resolved_ips"] = ["192.0.2.2"]
        self.assertIn("candidate/different_access_endpoint_rrset_or_timeout",
                      evaluate(document, self.root)["windows"][0]["excluded_observations_by_reason"])
        first["resolved_ips"].append("192.0.2.1")
        first["attempted_ips"] = ["198.51.100.1"]
        self.assertIn("candidate/no_qualified_observed_destination",
                      evaluate(document, self.root)["windows"][0]["excluded_observations_by_reason"])

    def test_tun_routes_and_reverse_hash_are_checked(self):
        document = example(self.root, kind="field")
        first = document["windows"][0]["pairs"][0]["attempts"]["candidate"]
        first["b_to_a"]["sha256"] = first["a_to_b"]["sha256"]
        self.assertEqual(evaluate(document, self.root)["verdict"], "INELIGIBLE")
        first["b_to_a"]["sha256"] = expected_sha("w0", "w0-p0", "server")
        first["tun_routes"]["client"]["device"] = "eth0"
        self.assertEqual(evaluate(document, self.root)["verdict"], "INELIGIBLE")

    def test_repeated_seed_and_missing_second_window(self):
        document = example(self.root, kind="field")
        document["windows"][1]["seed"] = document["windows"][0]["seed"]
        with self.assertRaises(ValueError):
            evaluate(document, self.root)
        document["windows"].pop()
        self.assertEqual(evaluate(document, self.root)["verdict"], "INCONCLUSIVE")

    def test_distinct_ownership_and_evidence_hash_are_required(self):
        document = example(self.root, kind="field")
        document["scope"]["owned_test_ingress"] = False
        self.assertEqual(evaluate(document, self.root)["verdict"], "INELIGIBLE")
        document["scope"]["owned_test_ingress"] = True
        proof = document["windows"][0]["pairs"][0]["attempts"]["candidate"]["artifacts"]["client"]
        (self.root / proof["path"]).write_text("altered evidence")
        self.assertIn("candidate/missing_or_corrupt_endpoint_evidence",
                      evaluate(document, self.root)["windows"][0]["excluded_observations_by_reason"])

    def test_paired_scope_and_build_pins_remain_fixed(self):
        document = example(self.root, kind="field")
        trial = document["windows"][1]["pairs"][0]["attempts"]["candidate"]
        trial["route_id"] = "other-egress"
        self.assertIn("candidate/different_access_endpoint_rrset_or_timeout",
                      evaluate(document, self.root)["windows"][1]["excluded_observations_by_reason"])
        trial["route_id"] = document["scope"]["route_id"]
        trial["build"] = {key: document["arms"]["main"][key] for key in ("nodes", "config_sha256")}
        self.assertIn("candidate/different_or_unconfirmed_build",
                      evaluate(document, self.root)["windows"][1]["excluded_observations_by_reason"])

    def test_hash_derivation_matches_existing_exchange(self):
        existing = Path(__file__).resolve().parents[1] / "001-dpi-baseline" / "run_lab.py"
        payload = runpy.run_path(str(existing))["payload"]
        nonce = "dpi-field-candidate/window/pair"
        for side in ("client", "server"):
            self.assertEqual(expected_sha("window", "pair", side),
                             hashlib.sha256(payload(side, nonce)).hexdigest())
        pair = example(self.root)["windows"][0]["pairs"][-1]["attempts"]
        self.assertEqual(pair["main"]["a_to_b"], pair["candidate"]["a_to_b"])
        self.assertEqual(pair["main"]["b_to_a"], pair["candidate"]["b_to_a"])
        self.assertNotEqual(pair["main"]["a_to_b"], pair["main"]["b_to_a"])

    def test_delivery_after_deadline_counts_as_late_failure(self):
        document = example(self.root, kind="field", timeout=3, durations={"main": 3, "candidate": 4})
        result = evaluate(document, self.root)
        self.assertEqual(result["verdict"], "FAIL")
        for window in result["windows"]:
            self.assertEqual(window["main_delivered"], 16)
            self.assertEqual(window["candidate_delivered"], 0)
            self.assertEqual(window["late_deliveries"], {"main": 0, "candidate": 20})
            self.assertEqual(window["failure_stages"]["candidate/late"], 20)

    def test_unverified_late_delivery_is_excluded(self):
        document = example(self.root, kind="field", timeout=3, durations={"main": 3, "candidate": 4})
        first, second = [pair["attempts"]["candidate"] for pair in document["windows"][0]["pairs"][:2]]
        first["b_to_a"]["sha256"] = "f" * 64
        second["selected"].pop("destination_ip")
        result = evaluate(document, self.root)
        self.assertEqual(result["verdict"], "INELIGIBLE")
        self.assertEqual(result["windows"][0]["late_deliveries"]["candidate"], 18)
        self.assertIn("candidate/unverified_delivery_or_failure", result["windows"][0]["excluded_observations_by_reason"])

    def test_large_predeclared_windows_are_eligible(self):
        result = evaluate(example(self.root, kind="field", count=35, main_failed=7, wins=(7, 7)), self.root)
        self.assertEqual(result["verdict"], "PASS")
        self.assertEqual(result["windows"][1]["usable_pairs"], 35)

    def test_proof_marker_must_name_this_attempt_and_side(self):
        document = example(self.root, kind="field")
        proof = document["windows"][0]["pairs"][0]["attempts"]["candidate"]["artifacts"]["client"]
        content = b"attempt_id=other side=client\nobservation\n"
        (self.root / proof["path"]).write_bytes(content)
        proof["sha256"] = hashlib.sha256(content).hexdigest()
        result = evaluate(document, self.root)
        self.assertIn("candidate/evidence_not_bound_to_attempt", result["windows"][0]["excluded_observations_by_reason"])

    def test_shared_log_requires_separate_ranges(self):
        document = example(self.root, kind="field")
        first, second = [pair["attempts"]["candidate"] for pair in document["windows"][0]["pairs"][:2]]
        content = b"".join((self.root / trial["artifacts"]["client"]["path"]).read_bytes() for trial in (first, second))
        (self.root / "shared-client.log").write_bytes(content)
        identity = {"path": "shared-client.log", "sha256": hashlib.sha256(content).hexdigest()}
        first["artifacts"]["client"] = dict(identity, lines=[1, 2])
        second["artifacts"]["client"] = dict(identity, lines=[3, 4])
        self.assertEqual(evaluate(document, self.root)["verdict"], "PASS")
        second["artifacts"]["client"]["lines"] = [2, 4]
        reason = "candidate/reused_evidence_without_distinct_ranges"
        self.assertIn(reason, evaluate(document, self.root)["windows"][0]["excluded_observations_by_reason"])
        second["artifacts"]["client"] = identity
        self.assertIn(reason, evaluate(document, self.root)["windows"][0]["excluded_observations_by_reason"])

    def test_spike_013_accepts_manifest_builds_with_either_pinned_ingress(self):
        known = example_013(self.root)
        for ingress_build in ARMS:
            with self.subTest(ingress_build=ingress_build):
                document = deepcopy(known)
                arm = document["arms"]["candidate"]
                arm["nodes"]["ingress"] = dict(document["arms"][ingress_build]["nodes"]["client"])
                sync_013_build_evidence(self.root, document)
                result = evaluate(document, self.root, spike="013")
                self.assertEqual(result["verdict"], "PASS")
                self.assertEqual([window["gain_pp"] for window in result["windows"]], [20, 20])

    def test_spike_013_no_data_does_not_require_builds(self):
        document = {"schema": 1, "kind": "offline", "windows": []}
        self.assertEqual(evaluate(document, self.root, spike="013")["verdict"], "NO_DATA")

    def test_spike_013_rejects_consistently_substituted_candidate_pins(self):
        known = example_013(self.root)
        replacements = {
            "revision": "1" * 40,
            "core_sha256": "2" * 64,
            "cli_sha256": "3" * 64,
            "patch_sha256": "4" * 64,
        }
        for pin, value in replacements.items():
            with self.subTest(pin=pin):
                document = deepcopy(known)
                document["arms"]["candidate"]["nodes"]["client"][pin] = value
                sync_013_build_evidence(self.root, document)
                self.assertEqual(evaluate(document, self.root)["verdict"], "PASS")
                self.assertEqual(evaluate(document, self.root, spike="013")["verdict"], "INELIGIBLE")

    def test_spike_013_rejects_consistently_substituted_main_and_ingress(self):
        known = example_013(self.root)
        for wrong_role in ("main", "ingress"):
            with self.subTest(wrong_role=wrong_role):
                document = deepcopy(known)
                arms = document["arms"]
                if wrong_role == "main":
                    for node in arms["main"]["nodes"].values():
                        node["core_sha256"] = "2" * 64
                else:
                    arms["candidate"]["nodes"]["ingress"]["core_sha256"] = "2" * 64
                sync_013_build_evidence(self.root, document)
                self.assertEqual(evaluate(document, self.root)["verdict"], "PASS")
                self.assertEqual(evaluate(document, self.root, spike="013")["verdict"], "INELIGIBLE")

    def test_spike_013_requires_identical_configuration_and_only_wss(self):
        known = example_013(self.root)
        cases = (
            ("candidate", "config_sha256", "7" * 64),
            ("main", "transports", ["wss", "quic"]),
            ("candidate", "transports", ["wss", "quic"]),
        )
        for arm, field, value in cases:
            with self.subTest(arm=arm, field=field):
                document = deepcopy(known)
                document["arms"][arm][field] = value
                sync_013_build_evidence(self.root, document)
                self.assertEqual(evaluate(document, self.root)["verdict"], "PASS")
                self.assertEqual(evaluate(document, self.root, spike="013")["verdict"], "INELIGIBLE")

    def test_spike_013_rejects_wrong_binary_sha_in_attempt_log(self):
        document = example_013(self.root)
        trial = document["windows"][0]["pairs"][0]["attempts"]["candidate"]
        artifact = trial["artifacts"]["client"]
        path = self.root / artifact["path"]
        original = path.read_bytes()
        node = trial["build"]["nodes"]["client"]
        for field in ("core_sha256", "cli_sha256"):
            with self.subTest(field=field):
                edited = original.replace(f"{field}={node[field]}\n".encode(),
                                          f"{field}={'f' * 64}\n".encode())
                self.assertNotEqual(edited, original)
                path.write_bytes(edited)
                artifact["sha256"] = hashlib.sha256(edited).hexdigest()
                self.assertEqual(evaluate(document, self.root)["verdict"], "PASS")
                self.assertEqual(evaluate(document, self.root, spike="013")["verdict"], "INELIGIBLE")

    def test_spike_013_requires_one_marker_for_each_binary_in_attempt_log(self):
        document = example_013(self.root)
        trial = document["windows"][0]["pairs"][0]["attempts"]["candidate"]
        artifact = trial["artifacts"]["ingress"]
        path = self.root / artifact["path"]
        original = path.read_bytes()
        marker = f"cli_sha256={trial['build']['nodes']['ingress']['cli_sha256']}\n".encode()
        cases = {"absent": original.replace(marker, b""), "duplicate": original + marker}
        for case, edited in cases.items():
            with self.subTest(case=case):
                self.assertNotEqual(edited, original)
                path.write_bytes(edited)
                artifact["sha256"] = hashlib.sha256(edited).hexdigest()
                self.assertEqual(evaluate(document, self.root)["verdict"], "PASS")
                self.assertEqual(evaluate(document, self.root, spike="013")["verdict"], "INELIGIBLE")

    def test_spike_013_requires_two_owned_addresses_even_with_consistent_observations(self):
        document = example_013(self.root)
        address = document["scope"]["owned_ips"][0]
        document["scope"]["owned_ips"] = [address]
        for window in document["windows"]:
            for pair in window["pairs"]:
                for attempt in pair["attempts"].values():
                    attempt["resolved_ips"] = [address]
                    attempt["attempted_ips"] = [address]
                    if "selected" in attempt:
                        attempt["selected"]["destination_ip"] = address
        self.assertEqual(evaluate(document, self.root)["verdict"], "PASS")
        self.assertEqual(evaluate(document, self.root, spike="013")["verdict"], "INELIGIBLE")


if __name__ == "__main__":
    unittest.main()
