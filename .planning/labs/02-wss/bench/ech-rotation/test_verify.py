"""Synthetic evidence mutations for the 02-14 rotation verifier."""

import copy
import hashlib
from pathlib import Path
import tempfile
import unittest

from verify import (
    OBSERVATIONS, attempts, public_inputs, socket_proof, transition_evidence,
    trust_for_scenario, verdict, verify_probe,
)

CLIENT = "198.51.100.1:41234"
SERVER = "198.51.100.2:443"


def handshake(role, local, remote):
    return f"wss_ech=accepted role={role} local_addr={local} peer_addr={remote} inner_name=wss.dpi.test"


def positive_probe():
    def receipt(sender, first, last):
        body = hashlib.shake_256(f"dpi-baseline/fixture-probe/{sender}".encode()).digest(262144)
        return {"bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(),
                "first_byte_monotonic_ns": first, "last_byte_monotonic_ns": last}

    def tunnel(address):
        return [{"tunnel_type": "wss", "resolved_remote_addr": {"url": f"wss://{address}/peer"}}]

    return {
        "started_ns": 10, "finished_ns": 50, "nonce": "fixture-probe",
        "a_to_b": receipt("client", 20, 25), "b_to_a": receipt("server", 26, 30),
        "tunnels": [tunnel(SERVER), tunnel(CLIENT)],
        "routes": ["10.203.42.2 dev dpitun src 10.203.42.1", "10.203.42.1 dev dpitun src 10.203.42.2"],
    }


class RotationEvidenceTest(unittest.TestCase):
    def test_delivery_needs_mutual_ech_for_the_exact_socket(self):
        log = {"client": handshake("client", CLIENT, SERVER), "server": handshake("server", SERVER, CLIENT)}
        _, common = socket_proof(log)
        probe = positive_probe()
        self.assertTrue(verify_probe(probe, common)["verified_delivery"])
        with self.assertRaisesRegex(ValueError, "lacks mutual ECH"):
            verify_probe(probe, set())
        probe["tunnels"][1][0]["resolved_remote_addr"]["url"] = "wss://198.51.100.1:9999/peer"
        with self.assertRaisesRegex(ValueError, "lacks mutual ECH"):
            verify_probe(probe, common)

    def test_corrupt_hash_and_missing_tun_are_rejected(self):
        probe = positive_probe()
        probe["b_to_a"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            verify_probe(probe, {(CLIENT, SERVER)})
        probe = positive_probe()
        probe["routes"][0] = "10.203.42.2 dev eth0 src 10.203.42.1"
        with self.assertRaisesRegex(ValueError, "TUN"):
            verify_probe(probe, {(CLIENT, SERVER)})

    def test_wrong_trust_is_not_an_attributable_rejection(self):
        public = {"ca.pem": "CA", "wrong-ca.pem": "other CA"}
        cases = {"server": {"trust": {"pin_sha256": "right"}},
                 "client": {"trust": {"pin_sha256": "wrong", "ca_sha256": "CA"}}}
        trust_for_scenario(cases, "right", "wrong", public, "wrong-peer")
        for scenario in (None, "wrong-ca", "stale"):
            with self.assertRaisesRegex(ValueError, "incorrect client CA or pin"):
                trust_for_scenario(cases, "right", "wrong", public, scenario)

    def test_negative_delivery_and_short_or_unattributed_window(self):
        good = {"received_bytes": 0, "admitted": False}
        leaked = {**good, "received_bytes": 10}
        log = {"client": "ServerRejectedEncryptedClientHello", "server": ""}
        end = OBSERVATIONS["negative_window_ns"]
        self.assertEqual(verdict("stale", 0, end, 0, [good], log, set(), set())["status"],
                         "observed_pass")
        self.assertEqual(verdict("stale", 0, end, 0, [leaked], log, set(), set())["status"],
                         "observed_fail")
        self.assertEqual(verdict("stale", 0, end - 1, 0, [good], log, set(), set())["status"],
                         "inconclusive")
        self.assertEqual(verdict("stale", 0, end, 0, [good], {"client": "", "server": ""},
                                 set(), set())["status"], "inconclusive")

    def test_public_configuration_list_matches_the_independent_key(self):
        def config(key):
            body = b"\x07\x00\x20\x00\x20" + key * 32 + b"x"
            return b"\xfe\x0d" + len(body).to_bytes(2, "big") + body

        with tempfile.TemporaryDirectory() as work:
            path = Path(work)
            for name in ("ca.pem", "leaf.pem", "wrong-ca.pem"):
                (path / name).write_text(name)
            for label, material in (("A", config(b"a")), ("B", config(b"b"))):
                (path / f"{label}-config.bin").write_bytes(material)
                (path / f"{label}-list.bin").write_bytes(len(material).to_bytes(2, "big") + material)
            self.assertNotEqual(public_inputs(path)["A-config.bin"], public_inputs(path)["B-config.bin"])
            (path / "B-list.bin").write_bytes((path / "A-list.bin").read_bytes())
            with self.assertRaisesRegex(ValueError, "pair B"):
                public_inputs(path)

    def test_disagreeing_living_client_pid_rejects_restart_attribution(self):
        rows = [
            {"server": "A", "client": "old"},
            {"server": "B", "client": "old", "first_non_delivery_probe_ns": 12, "start_ns": 10, "end_ns": 20},
            {"server": "B", "client": "fresh", "start_ns": 21, "end_ns": 30},
            {"server": "B", "client": "fresh"},
            {},
            {},
            {"server": "B", "client": "fresh"},
            {"server": "A2", "client": "fresh"},
        ]
        processes = {
            # Server B starts after reaping A. The old client lives through both.
            "A": {"stop_order_mono_ns": 5, "exited_mono_ns": 6},
            "B": {"start_mono_ns": 7, "ready_mono_ns": 8},
            "old": {"start_mono_ns": 1, "exited_mono_ns": 20},
        }
        self.assertEqual(transition_evidence(rows, processes)["server_b_startup_ns"], 1)
        replaced = copy.deepcopy(rows)
        replaced[1]["client"] = "fresh"
        with self.assertRaisesRegex(ValueError, "live-client"):
            transition_evidence(replaced, processes)

    def test_syn_retransmits_are_not_new_dials_and_capture_counts_must_match(self):
        prefix = "1700000000.123 IP 198.51.100.1.41234 > 198.51.100.2.443: Flags [S], seq "
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "tcp-syn.txt"
            samples = "".join(f"{prefix}{seq}, win 65535\n" for seq in (11, 11, 12))
            summary = "3 packets captured\n4 packets received by filter\n0 packets dropped by kernel\n"
            path.write_text(samples + summary)
            self.assertEqual(attempts(path), ({"tcp_attempts": 2, "tcp_syn_retransmits": 1}, {(CLIENT, SERVER)}))
            path.write_text(samples + summary.replace("3 packets captured", "4 packets captured"))
            with self.assertRaisesRegex(ValueError, "uncounted"):
                attempts(path)


def self_test():
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(RotationEvidenceTest)
    outcome = unittest.TextTestRunner().run(suite)
    if not outcome.wasSuccessful():
        raise SystemExit(1)
    return {"self_test": "passed", "rotation_cases": outcome.testsRun}
