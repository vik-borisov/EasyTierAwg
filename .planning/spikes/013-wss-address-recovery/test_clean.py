"""Adversarial fixtures for the independent clean-path measurements."""

import unittest

from clean_verify import ADDRESSES, OVERLAY, PORT, SIZES, SOURCE, payload_hash, sample


def tunnel(local_ip, local_port, remote_ip, remote_port):
    return {"tunnel_type": "wss", "local_addr": {"url": f"wss://{local_ip}:{local_port}"},
            "resolved_remote_addr": {"url": f"wss://{remote_ip}:{remote_port}"}}


class CleanSample(unittest.TestCase):
    def setUp(self):
        self.hashes = {side: payload_hash(42, "short", side) for side in ("client", "server")}
        self.size = SIZES["short"]
        addresses = sorted(ADDRESSES)
        dst = addresses[1]
        self.row = {
            "ok": True, "stage": "complete", "blocked_addresses": [], "fault_counters": {},
            "dns": {"order": addresses, "resolved_order": addresses,
                    "queries": [{"name": "dpi-edge.test", "type": 1, "addresses": addresses, "source": SOURCE}]},
            "tunnels": [[tunnel(SOURCE, 40123, dst, PORT)], [tunnel(dst, PORT, SOURCE, 40123)]],
            "dial": {"selected_address": dst, "server_socket": [f"{dst}:{PORT}", f"{SOURCE}:40123"]},
            "routes": [f"{dest} dev dpitun src {src}" for src, dest in (OVERLAY, OVERLAY[::-1])],
            "start_ns": 10**9, "wire_tx_bytes": [self.size + 5000, self.size + 5600],
            "a_to_b": {"bytes": self.size, "sha256": self.hashes["client"],
                       "first_byte_ns": 2 * 10**9, "last_byte_ns": 3 * 10**9},
            "b_to_a": {"bytes": self.size, "sha256": self.hashes["server"],
                       "first_byte_ns": 4 * 10**9, "last_byte_ns": 6 * 10**9},
        }
        self.row["tunnels"][0][0]["remote_addr"] = {"url": "wss://dpi-edge.test:4433/peer#easytier-tls=verify"}

    def measure(self):
        return sample(self.row, self.size, self.hashes)

    def test_receipts_define_duration_goodput_and_total_wire_bytes(self):
        self.assertEqual(self.measure(), (1000.0, 2 * self.size * 8 / 4e6, 2 * self.size + 10600))

    def test_rejects_repeated_outbound_receipt_as_reply(self):
        self.row["b_to_a"]["sha256"] = self.hashes["client"]
        with self.assertRaisesRegex(ValueError, "server payload"):
            self.measure()

    def test_requires_matching_actual_wss_peer_at_both_ends(self):
        self.row["tunnels"][1][0]["local_addr"] = {"url": "wss://192.0.2.2:4433"}
        with self.assertRaisesRegex(ValueError, "server TCP"):
            self.measure()

    def test_wildcard_listener_requires_confirmed_accepted_socket(self):
        self.row["tunnels"][1][0]["local_addr"] = {"url": "wss://0.0.0.0:4433/peer"}
        self.measure()
        self.row["dial"]["server_socket"][0] = "192.0.2.2:4433"
        with self.assertRaisesRegex(ValueError, "server TCP"):
            self.measure()

    def test_requires_easytier_lookup_during_measured_attempt(self):
        self.row["dns"]["queries"].clear()
        with self.assertRaisesRegex(ValueError, "A response"):
            self.measure()

    def test_rejects_one_way_traffic_count(self):
        self.row["wire_tx_bytes"][1] = 0
        with self.assertRaisesRegex(ValueError, "byte counters"):
            self.measure()


if __name__ == "__main__":
    unittest.main()
