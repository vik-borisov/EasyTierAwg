#!/usr/bin/env python3
"""Exercise guest staging and both transport configs without starting a VM."""

import importlib.util
import re
from pathlib import Path
import shutil
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
SPIKES = HERE.parent


class FixtureTests(unittest.TestCase):
    def test_guest_runner_imports_from_seed_and_configures_both_arms(self):
        with tempfile.TemporaryDirectory(prefix="dpi019-fixture-") as scratch:
            root = Path(scratch)
            seed, guest = root / "seed", root / "guest"
            seed.mkdir()
            guest.mkdir()
            source = SPIKES / "012-wss-version-compat/run_lab.py"
            shutil.copyfile(source, seed / "dpi012_lab.py")
            for name, source in (
                ("dpi0_lab.py", SPIKES / "001-dpi-baseline/run_lab.py"),
                ("dpi1_lab.py", SPIKES / "002-wss-https-edge/run_lab.py"),
                ("tls_capture.py", SPIKES / "002-wss-https-edge/tls_capture.py"),
            ):
                shutil.copyfile(source, guest / name)
            runner = guest / "run_lab.py"
            contents = (HERE / "run_guest.py").read_text()
            source_path = 'Path("/run/lab-seed/dpi012_lab.py")'
            self.assertEqual(contents.count(source_path), 1)
            runner.write_text(contents.replace(source_path, f"Path({str(seed / 'dpi012_lab.py')!r})"))
            sys.path.insert(0, str(guest))
            self.addCleanup(sys.path.remove, str(guest))
            spec = importlib.util.spec_from_file_location("dpi019_guest_fixture", runner)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            module.experiment.node_config_stock = module.experiment.node_config
            certificates = tuple(str(root / name) for name in ("ca", "leaf", "key"))
            noise = ("test-private", "test-public")
            for role in ("main", "privacy"):
                with self.subTest(role=role):
                    wss = module.wss_config(root, 0, role, certificates, noise, "test-secret")
                    self.assertIn('#easytier-tls=verify"', wss.read_text())
                    self.assertIn(f'ca_certificate = "{certificates[0]}"', wss.read_text())
                    self.assertIn(f'peer_public_key = "{noise[1]}"', wss.read_text())
                    client_tcp = module.tcp_config(root, 0, role, certificates, noise, "test-secret")
                    server_tcp = module.tcp_config(root, 1, role, certificates, noise, "test-secret")
                    client, server = client_tcp.read_text(), server_tcp.read_text()
                    peer_uri = re.search(r'^uri = "(tcp://[^"]+)"$', client, re.MULTILINE)
                    self.assertIsNotNone(peer_uri)
                    self.assertIn(f'listeners = ["{peer_uri[1]}"]', server)
                    self.assertIn("[secure_mode]\nenabled = true", client)
                    self.assertIn(f'peer_public_key = "{noise[1]}"', client)
            listening_socket = SimpleNamespace(stdout="LISTEN 0 128 10.1.1.2:28419 0.0.0.0:*")
            with patch.object(module.experiment.lab, "command", return_value=listening_socket) as command:
                self.assertTrue(module.tcp_listens("fixture"))
                command.assert_called_once_with("ss", "-Hltn", ns="fixture")


if __name__ == "__main__":
    unittest.main()
