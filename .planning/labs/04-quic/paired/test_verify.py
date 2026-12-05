"""Deterministic tests for the paired QUIC evidence verifier."""

from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest

import verify as paired
import ndpi_evidence


def schedule():
    rows = []

    def add(run, arm, case, position, label, version=None, auth=None):
        pair = f"{run}-{arm}-{label}"
        row = dict(id=f"{pair}-{version}" if version else pair, pair=pair, run=run,
                   protocol="quic", arm=arm, case=case, position=position)
        if version:
            row.update(variant=version, authentication=auth)
        rows.append(row)

    for run in paired.RUNS:
        mode_order = paired.MODES[::-1] if run == "block-2" else paired.MODES
        for arm in mode_order:
            for case in paired.CONTROLS:
                add(run, arm, case, "before", f"before-{case}")
            for index in range(1 if run == "pilot" else 10):
                versions = paired.VERSIONS if index % 2 == 0 else paired.VERSIONS[::-1]
                for version in versions:
                    add(run, arm, "overlay", "measurement", str(index), version, "network-secret")
            if run == "pilot" and arm == "off":
                for profile in sorted(paired.ADMISSION):
                    for version in paired.VERSIONS:
                        add(run, arm, "overlay", "admission", profile, version, profile)
            for case in paired.CONTROLS:
                add(run, arm, case, "after", f"after-{case}")
    return rows


class ProofTests(unittest.TestCase):
    def test_inventory_and_balanced_order(self):
        original = schedule()
        paired.validate_schedule(original)
        omitted = [row for row in original if row["id"] != "block-1-on-2-v2"]
        with self.assertRaisesRegex(ValueError, "measurement inventory"):
            paired.validate_schedule(omitted)
        wrong_order = deepcopy(original)
        at = next(i for i, row in enumerate(wrong_order) if row["id"] == "block-1-off-0-v1")
        wrong_order[at], wrong_order[at + 1] = wrong_order[at + 1], wrong_order[at]
        with self.assertRaisesRegex(ValueError, "unbalanced"):
            paired.validate_schedule(wrong_order)

    def test_lost_control(self):
        rows = [row for row in schedule() if row["id"] != "pilot-off-before-udp-pass"]
        with self.assertRaisesRegex(ValueError, "wrong before controls"):
            paired.validate_schedule(rows)

    def test_offered_version_when_blocked(self):
        slot = dict(variant="v2", authentication="network-secret", position="measurement")
        observed = {"delivered": False}
        native = dict(offered_versions=[paired.native.V["v2"]], delivered=False, negotiated_version=None)
        paired.version_and_admission(slot, native, observed)
        for invalid in ([], [paired.native.V["v1"]], list(paired.native.V.values())):
            with self.assertRaisesRegex(ValueError, "visible version"):
                paired.version_and_admission(slot, {**native, "offered_versions": invalid}, observed)

    def test_negative_requires_specific_rejection(self):
        slot = dict(variant="v2", authentication="wrong-pin", position="admission")
        observed = {"delivered": False}
        native = dict(offered_versions=[paired.native.V["v2"]], delivered=False, negotiated_version=None,
                      admission_check="pin-rejected", admitted=False, receipts=[],
                      handshakes_before_rejection=[{"version": paired.native.V["v2"]}])
        paired.version_and_admission(slot, native, observed)
        for mutation in ({"admission_check": "secret-rejected"}, {"receipts": ["client"]},
                         {"handshakes_before_rejection": []}, {"admitted": True}):
            with self.assertRaisesRegex(ValueError, "negative admission"):
                paired.version_and_admission(slot, {**native, **mutation}, observed)

    def test_no_match_is_not_drop(self):
        slots = [slot for slot in schedule() if slot["run"] == "pilot" and slot["position"] == "measurement"]
        rows = [dict(slot, status="valid", native={"credential_sha256": 1},
                     delivered=slot["arm"] == "off" or slot["variant"] == "v2",
                     drop_proved=slot["arm"] == "on" and slot["variant"] == "v1") for slot in slots]
        self.assertEqual(paired.control_failures(rows), [])
        target = next(row for row in rows if row["arm"] == "on" and row["variant"] == "v1")
        target["drop_proved"] = False
        self.assertTrue(any("correlated drop" in text for text in paired.control_failures(rows)))

    def test_registered_denominator_and_threshold(self):
        slots = [row for row in schedule() if row["run"] == "block-1"]
        slots_on = [row for row in slots if row["arm"] == "on" and row["position"] == "measurement"]
        chosen = [row for row in slots_on if row["variant"] == "v2"]
        attempts = [dict(row, status="valid", delivered=row in chosen[:2], matched=False,
                         drop_proved=False, accepted_packets=1, dropped_packets=0)
                    for row in slots_on if row != chosen[-1]]
        result = paired.summarize({"attempts": attempts}, slots)["on"]
        self.assertEqual(result["counts"]["v2"]["registered"], 10)
        self.assertEqual(result["counts"]["v2"]["invalid"], 1)
        self.assertEqual(result["gain_pp"], 20.0)
        self.assertTrue(result["gain_ge_20"])

    def test_mutated_archive(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "raw.tar.gz").write_bytes(b"modified evidence")
            (root / "SHA256SUMS").write_text(f"{'0' * 64}  raw.tar.gz\n")
            result = paired.verify_run(root, {"slots": []}, "unused", "pilot")
        self.assertFalse(result["verified"])
        self.assertIn("packed evidence checksum differs", result["reasons"])

    def test_queue_loss_is_rejected(self):
        baseline = {"forward_packets": 1, "queue_dropped": 0, "user_dropped": 0}
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)
            (path / "queue1-before.json").write_text(json.dumps(baseline))
            after = path / "queue1-after.json"
            after.write_text(json.dumps({**baseline, "forward_packets": 2}))
            paired.check.check_queue(path, "queue1")
            for key in ("queue_dropped", "user_dropped"):
                after.write_text(json.dumps({**baseline, "forward_packets": 2, key: 1}))
                with self.assertRaisesRegex(ValueError, "NFQUEUE lost packets"):
                    paired.check.check_queue(path, "queue1")


def self_test():
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ProofTests)
    result = unittest.TextTestRunner().run(suite)
    paired.require(result.wasSuccessful(), "paired QUIC evidence fixtures failed")
    with redirect_stdout(StringIO()):
        paired.check.self_test()
        ndpi_evidence.self_test()
        paired.native.quic.self_test()
    return {"self_test": "passed", "paired_cases": result.testsRun}
