#!/usr/bin/env python3
"""Check paired effects, conservative intervals and rejection of altered observations."""
from importlib.util import module_from_spec, spec_from_file_location
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import shutil
import unittest

spec = spec_from_file_location("first_byte_offline", Path(__file__).with_name("verify.py"))
fb = module_from_spec(spec)
spec.loader.exec_module(fb)


class AnalysisTests(unittest.TestCase):
    def test_bounds_and_nearest_rank_p95(self):
        self.assertEqual(fb.distribution(range(1, 21))["p95"], 19)
        self.assertEqual(fb.difference((10, 20), (2, 4)), (6, 18))
        with self.assertRaisesRegex(ValueError, "reversed"):
            fb.interval_summary([(2, 1)])

    def test_interaction_requires_matched_groups(self):
        rows = []
        for kind, count, modes, schemes in (("triplet", 24, "ACD", ["legacy"]), ("control", 8, "AD", ["legacy", "fast"])):
            for group in range(count):
                for mode in modes:
                    for scheme in schemes:
                        # The common 30 ms effect on both modes must cancel.
                        delay = 200 + group + int(scheme == "legacy") * (30 + int(mode == "D") * 80)
                        rows.append(dict(kind=kind, group=group, mode=mode, readiness=scheme, first_byte_ms=delay,
                                         stages={"wait": (delay - 10, delay + 10)}))
        result = fb.block_analysis(rows)
        self.assertEqual(result["controls"]["gap_reduction_ms"]["p50"], 80)
        self.assertEqual(result["controls"]["positive_groups"], 8)
        with self.assertRaisesRegex(ValueError, "incomplete group"):
            fb.block_analysis(rows[:-1])
        with self.assertRaisesRegex(ValueError, "duplicate condition"):
            fb.block_analysis(rows + [rows[-1]])


class ObservationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = fb.WSS / "evidence/first-byte/preflight-01"
        cls.archive = fb.budget.evidence_directory(root)
        raw = cls.archive.__enter__()
        cls.reg = fb.budget.read(root / "registration.json")
        cls.slot = next(s for s in cls.reg["schedule"]["block1"] if s["mode"] == "D" and s["instrumented"])
        cls.folder = raw / "block1/evidence/slots" / cls.slot["id"]
        cls.row = fb.budget.read(cls.folder / "row.json")
        cls.timeline = fb.budget.read(cls.folder / "timeline.json")
        cls.proc = fb.budget.read(cls.folder / "processes.json")

    @classmethod
    def tearDownClass(cls):
        cls.archive.__exit__(None,None,None)

    def test_substituted_admission_clock(self):
        t = deepcopy(self.timeline)
        event = next(e for e in t["source_events"]["client"]["events"] if e["kind"] == "peer_conn_added_subscriber")
        event["wall_stamp"] = "2026-01-01T00:00:00.000Z"
        with self.assertRaisesRegex(ValueError, "timestamp was substituted"):
            fb.sources(t,self.row,self.proc,fb.wall_offset(t["clock_samples"]))
        with self.assertRaisesRegex(ValueError, "common timezone"):
            fb.stamp_bounds("2026-12-04T12:30:06.010", (0,1))

    def test_substituted_socket_and_reversed_passages(self):
        t = deepcopy(self.timeline)
        positive = t["polls"][-1]
        cli = positive["cli"][0]
        conn = next(c for p in cli["rows"] for c in p["conns"] if c.get("tunnel"))
        conn["tunnel"]["resolved_remote_addr"]["url"] = "wss://192.0.2.19:4433/"
        with self.assertRaisesRegex(ValueError, "CLI socket differs"):
            fb.poll_evidence(t,self.row,self.reg["poll_interval_ms"][self.slot["readiness"]],True)
        with self.assertRaisesRegex(ValueError, "reversed clock observations"):
            fb.wall_offset(t["clock_samples"][::-1])
        s = dict(self.slot, mode="A")
        with self.assertRaisesRegex(ValueError, "slot changed"):
            fb.verified_connection(self.folder,s,self.reg)

    def test_live_binary_and_clock(self):
        sample = fb.slot_report(self.folder,self.slot,self.reg)
        self.assertIn("server_upgrade_complete_bounds_ns", sample)
        proc = deepcopy(self.proc)
        proc["client"]["pid"] += 1
        with self.assertRaisesRegex(ValueError, "belongs to another peer"):
            fb.sources(self.timeline,self.row,proc,fb.wall_offset(self.timeline["clock_samples"]))
        with TemporaryDirectory() as work:
            copy = Path(work)/"slot"
            shutil.copytree(self.folder,copy)
            proc = deepcopy(self.proc)
            proc["server"]["sha256"] = fb.budget.BASE_CORE
            (copy/"processes.json").write_text(json.dumps(proc))
            with self.assertRaisesRegex(ValueError, "core identity differs"):
                fb.verified_connection(copy,self.slot,self.reg)


if __name__ == "__main__":
    unittest.main()
