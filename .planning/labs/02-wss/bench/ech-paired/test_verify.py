"""Fixture mutations for the 02-13 evidence gates."""

import unittest

import verify as paired


def fixture_schedule():
    rows = []
    for run in paired.RUNS:
        modes = paired.MODES[::-1] if run == "block-2" else paired.MODES
        pilot = run == "pilot"
        for mode in modes:
            scope = f"{run}-{mode}"
            common = {"run": run, "arm": mode, "protocol": "wss"}
            for case in paired.CONTROLS:
                rows.append({**common, "case": case, "position": "before", "id": f"{scope}-before-{case}"})
            for number in range(1 if pilot else 10):
                pair = f"{scope}-{number}"
                order = paired.ARMS[number % 3:] + paired.ARMS[:number % 3]
                for arm in order:
                    rows.append({**common, "case": "overlay", "pair": pair, "id": f"{pair}-{arm}",
                                 "variant_id": arm, "variant": "candidate" if arm == "E" else "baseline"})
            if pilot and mode == "off":
                for negative in paired.NEGATIVES:
                    rows.append({**common, "case": "overlay", "id": f"{scope}-{negative}",
                                 "variant_id": "E", "variant": "candidate", "negative": negative})
            for case in paired.CONTROLS:
                rows.append({**common, "case": case, "position": "after", "id": f"{scope}-after-{case}"})
    return rows


class EvidenceTests(unittest.TestCase):
    def test_schedule_rejects_missing_or_misbound_slot(self):
        healthy = fixture_schedule()
        paired.validate_schedule(healthy)
        main_slot = next(i for i, row in enumerate(healthy)
                         if row["run"] == "block-1" and row["case"] == "overlay")
        for replacement in ([], [{**healthy[main_slot], "variant_id": "E", "variant": "candidate"}],
                            [{**healthy[main_slot], "pair": "unregistered-pair"}]):
            with self.assertRaises(ValueError):
                paired.validate_schedule(healthy[:main_slot] + replacement + healthy[main_slot + 1:])

    def test_wrong_elf_rejected(self):
        builds = paired.expected_builds()
        staged = {"core": builds["R"], "candidate-core": builds["E"],
                  "cli": paired.read(paired.BUILD_FILES["baseline"])["executables"]["easytier-cli"]}
        paired.validate_identity(builds, staged)
        with self.assertRaises(ValueError):
            paired.validate_identity(builds, {**staged, "candidate-core": builds["R"]})
        with self.assertRaises(ValueError):
            paired.validate_identity({**builds, "N": builds["R"]}, staged)

    def test_success_requires_same_socket(self):
        trial = {"server_ip": "198.51.100.2", "server_port": 443, "client_ip": "192.0.2.1"}
        proof = {"processes": {
            "client": {"write_buffer_env": None, "write_buffer_markers": [], "returncode": -15},
            "server": {"write_buffer_env": "16384", "returncode": -15, "write_buffer_markers": [
                "wss_server_write_buffer=16384 role=server local_addr=198.51.100.2:443 "
                "peer_addr=192.0.2.1:40500"]},
        }}
        paired.verify_buffer(proof, "E", 40500, trial)
        with self.assertRaises(ValueError):
            paired.verify_buffer(proof, "E", 40501, trial)
        hello = {"ech": True, "sni": [paired.native.OUTER]}
        wire = {40500: [hello], 40501: [hello]}
        paired.native.check_wire(wire, wire, {"server": {40500}, "client": {40500}}, "candidate", 40500)
        with self.assertRaises(ValueError):
            paired.native.check_wire(wire, wire, {"server": {40500}, "client": {40501}}, "candidate", 40500)

    def test_threshold_uses_registered_denominators(self):
        slots = [slot for slot in fixture_schedule() if slot["run"] == "block-1"]
        rows = [slot for slot in slots if slot["case"] == "overlay" and slot["arm"] == "on"]
        attempted = []
        for slot in rows:
            arm = slot["variant_id"]
            n = int(slot["pair"].rsplit("-", 1)[1])
            if arm == "E" and n == 9:
                continue
            attempted.append({**slot, "status": "valid", "delivered": arm == "E" and n < 2,
                              "stage": "peer-not-established"})
        summary = paired.summarize_block({"attempts": attempted}, slots)["on"]
        self.assertEqual(summary["counts"]["E"], {"registered": 10, "delivered": 2,
                                                  "not_delivered": 7, "invalid": 1})
        self.assertEqual(summary["e_minus_r_pp"], 20.0)
        self.assertEqual(paired.delta(summary["counts"], "R"), 20)
        summary["counts"]["E"]["delivered"] = 1
        self.assertLess(paired.delta(summary["counts"], "R"), 20)

    def test_failed_candidate_on_does_not_invalidate_control(self):
        slot = {"id": "sample", "arm": "on", "case": "overlay", "status": "valid",
                "delivered": False, "drop_proved": False, "matched": False}
        self.assertEqual(paired.control_failures([{**slot, "variant_id": "E"}]), [])
        self.assertTrue(paired.control_failures([{**slot, "variant_id": "R"}]))


def self_test():
    # Historical negative fixtures cover wrong payload SHA, deadlines and TUN
    # delivery. Those exact routines also validate the paired run.
    paired.check.self_test()
    result = unittest.TextTestRunner(verbosity=0).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(EvidenceTests))
    if not result.wasSuccessful():
        raise SystemExit(1)
    return {"self_test": "passed", "paired_cases": result.testsRun}
