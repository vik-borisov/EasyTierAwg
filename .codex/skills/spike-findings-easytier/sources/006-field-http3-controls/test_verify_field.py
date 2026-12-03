import unittest

from verify_field import H3_SHA256, SIZE, evaluate, expected_payload


CHECKSUM = "a" * 64
TEST_SCOPE = {"access_id": "test-as64500", "destination_ip": "192.0.2.2", "udp_port": 31123}


def observations(kind="fixture", count=20, failures=20):
    pairs = []
    for index in range(count):
        trial = f"round-{index}"
        common = dict(
            TEST_SCOPE, time=f"2026-12-02T09:{index:02}:00Z", fresh_session=True,
            client_capture_sha256=CHECKSUM, ingress_capture_sha256=CHECKSUM,
        )
        h3 = dict(
            common, attempt_id=f"h3-{index}", outcome="success", http_version="HTTP/3",
            alpn="h3", status=200, tls_verified=True, bytes=SIZE, sha256=H3_SHA256,
        )
        easytier = dict(common, attempt_id=f"et-{index}", mode="quic")
        if index < failures:
            easytier.update(outcome="failure", stage="outer-timeout", explicit_peer_checked=True, listener_ready=True)
        else:
            easytier.update(
                outcome="success", observed_transport="quic", tun_route_verified=True,
                a_to_b={"bytes": SIZE, "sha256": expected_payload(trial, "client")},
                b_to_a={"bytes": SIZE, "sha256": expected_payload(trial, "server")},
            )
        pairs.append({"id": trial, "h3": h3, "easytier": easytier})
    builds = {"easytier_core_sha256": CHECKSUM, "h3_control_sha256": CHECKSUM}
    return {
        "schema": 1, "kind": kind, "rounds": pairs,
        "path": dict(TEST_SCOPE, name="synthetic", access_asn="AS64500", owned_test_ingress=True),
        "builds": builds,
        "reference": {
            "kind": "clean-field", "clean_path_artifact_sha256": CHECKSUM,
            "successful_modes": ["quic"], "builds": dict(builds),
        },
    }


class VerifyFieldTest(unittest.TestCase):
    def test_comparable_h3_gain_does_not_attribute_operator(self):
        report = evaluate(observations("field", failures=5))
        quic = report["comparisons"]["quic"]
        self.assertEqual(quic["field_decision"], "PASS")
        self.assertEqual(quic["h3_advantage_pp"], 25)
        self.assertEqual((quic["h3_deliveries"], quic["easytier_deliveries"], quic["usable_pairs"]), (20, 15, 20))
        self.assertEqual(report["operator_attribution"], "unestablished")
        self.assertEqual(report["differential_failure_stages"], {"quic/outer-timeout": 5})

    def test_equal_delivery_fails_the_pilot_criterion(self):
        quic = evaluate(observations("field", failures=0))["comparisons"]["quic"]
        self.assertEqual(quic["field_decision"], "FAIL")
        self.assertEqual(quic["both_delivered"], 20)

    def test_fixture_cannot_be_promoted_to_field_evidence(self):
        quic = evaluate(observations())["comparisons"]["quic"]
        self.assertEqual(quic["pilot_signal"], "PASS")
        self.assertEqual(quic["field_decision"], "INCONCLUSIVE")

    def test_http_fallback_and_unconfirmed_admission_are_excluded(self):
        doc = observations("field")
        doc["rounds"][0]["h3"].update(http_version="HTTP/2", alpn="h2")
        doc["rounds"][1]["easytier"]["stage"] = "admission"
        doc["rounds"][2]["h3"]["udp_port"] = 443
        out = evaluate(doc)
        self.assertEqual(out["comparisons"]["quic"]["field_decision"], "INCONCLUSIVE")
        self.assertEqual(out["excluded_pairs"], {
            "unverified_control_or_transport_outcome": 2, "different_access_or_ingress": 1,
        })

    def test_unreliable_h3_control_is_inconclusive(self):
        doc = observations("field")
        for pair in doc["rounds"][:2]:
            pair["h3"].update(outcome="failure", stage="outer-timeout")
        quic = evaluate(doc)["comparisons"]["quic"]
        self.assertEqual(quic["reason"], "h3_control_did_not_hold")
        self.assertEqual(quic["field_decision"], "INCONCLUSIVE")

    def test_reused_attempt_is_rejected(self):
        doc = observations()
        doc["rounds"][1]["h3"]["attempt_id"] = doc["rounds"][0]["h3"]["attempt_id"]
        with self.assertRaisesRegex(ValueError, "attempt IDs must be unique"):
            evaluate(doc)

    def test_awg_requires_matching_effective_profile_at_both_ends(self):
        for mode, expected in (("awg", "none"), ("awg-imit", "quic")):
            doc = observations("field", count=1, failures=0)
            record = doc["rounds"][0]["easytier"]
            record.update(mode=mode, observed_transport="awg")
            for profiles, usable in (({}, 0), ({"client": "quic", "server": "none"}, 0),
                                     ({"client": expected, "server": expected}, 1)):
                with self.subTest(mode=mode, profiles=profiles):
                    record["effective_imitation"] = profiles
                    self.assertEqual(evaluate(doc)["comparisons"][mode]["usable_pairs"], usable)

    def test_modified_hash_or_missing_reference_cannot_satisfy_readiness(self):
        doc = observations("field", failures=0)
        doc["rounds"][0]["easytier"]["b_to_a"]["sha256"] = CHECKSUM
        self.assertEqual(evaluate(doc)["comparisons"]["quic"]["usable_pairs"], 19)
        doc = observations("field", failures=5)
        doc["reference"]["successful_modes"].clear()
        quic = evaluate(doc)["comparisons"]["quic"]
        self.assertEqual(quic["pilot_signal"], "PASS")
        self.assertEqual(quic["field_decision"], "INCONCLUSIVE")
        doc = observations("field", failures=5)
        doc["reference"]["builds"]["h3_control_sha256"] = "b" * 64
        self.assertEqual(evaluate(doc)["comparisons"]["quic"]["field_decision"], "INCONCLUSIVE")


if __name__ == "__main__":
    unittest.main()
