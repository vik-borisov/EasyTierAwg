import copy
from pathlib import Path
import socket
import tempfile
import unittest

from lab import RoutingFixture, direct_connection


class RoutingFixtureTests(unittest.TestCase):
    def test_only_accepts_direct_inbound_awg_on_fixture_listener(self):
        listener = "awg://127.0.0.1:23456"
        route = {"hostname": "client", "peer_id": 45, "next_hop_peer_id": 45, "cost": 1}
        conn = {"conn_id": "test", "peer_id": 45,
                "tunnel": {"tunnel_type": "awg", "local_addr": {"url": listener},
                           "remote_addr": {"url": "awg://127.0.0.1:45678"}},
                "stats": {"rx_bytes": 6, "tx_bytes": 12}}
        pairs = [{"route": route, "peer": {"peer_id": 45, "conns": [conn]}}]
        proof = direct_connection(pairs, "client", listener, 2)
        self.assertEqual((proof["direct"], proof["generation"], proof["rx_bytes"], proof["tx_bytes"]),
                         (True, 2, 6, 12))
        for key, value in (("cost", 2), ("next_hop_peer_id", 9), ("hostname", "other")):
            with self.subTest(key=key):
                altered = copy.deepcopy(pairs)
                altered[0]["route"][key] = value
                self.assertFalse(direct_connection(altered, "client", listener, 2)["direct"])
        for key, value in (("is_client", True), ("is_closed", True), ("peer_id", 8)):
            with self.subTest(key=key):
                altered = copy.deepcopy(pairs)
                altered[0]["peer"]["conns"][0][key] = value
                self.assertFalse(direct_connection(altered, "client", listener, 2)["direct"])
        wrong_listener = direct_connection(pairs, "client", "awg://127.0.0.1:56789", 2)
        self.assertFalse(wrong_listener["direct"])

    def test_private_profiles_and_marker(self):
        with tempfile.TemporaryDirectory() as directory:
            with RoutingFixture(directory, "unused-core", "unused-cli") as lab:
                for path in (lab.android_profile, lab.second_profile, lab.host_profile):
                    self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                self.assertIn('"10.0.2.2/32"', lab.android_profile.read_text())
                self.assertIn(lab.awg_target, lab.android_profile.read_text())
                self.assertIn(lab.listener, lab.host_profile.read_text())
                self.assertIn(f'tcp_whitelist = ["{lab.probe_port}"]', lab.host_profile.read_text())
                with socket.create_connection(("127.0.0.1", lab.probe_port), 2) as stream:
                    stream.sendall(b"EasyTier probe\n")
                    self.assertEqual(stream.makefile("rb").readline(), (lab.marker + "\n").encode())
                with socket.create_connection(("127.0.0.1", lab.probe_port), 2) as stream:
                    stream.sendall(b"wrong request\n")
                    self.assertEqual(stream.recv(1), b"")
            self.assertEqual(list(Path(directory).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
