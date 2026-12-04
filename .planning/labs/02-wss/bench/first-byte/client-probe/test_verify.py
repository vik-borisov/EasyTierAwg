#!/usr/bin/env python3
"""Verify attribution thresholds and socket/time consistency of native client traces."""
from copy import deepcopy
from importlib.util import module_from_spec,spec_from_file_location
from pathlib import Path
import unittest

spec=spec_from_file_location("tls_probe_evidence",Path(__file__).with_name("verify.py"))
v=module_from_spec(spec)
spec.loader.exec_module(v)


class ProbeChecks(unittest.TestCase):
    def test_exact_socket_and_order(self):
        sample={"socket":["192.0.2.2:4433","192.0.2.1:38001"],"mode":"D","probe":True,
                "wire_ns":{"syn":[1,2]},"local_admission_bounds_ns":{"client":[3,1000]}}
        boxes={"config_total":(2,500),"ca_load":(3,10),"ech_file_read":(11,12),"ech_config_new":(13,470),
               "config_build":(471,499),"connect_constructor":(501,505),"tls_await":(506,900)}
        lines=[f"wss_client_probe=stage role=client local_addr=192.0.2.1:38001 peer_addr=192.0.2.2:4433 ech=1 stage={key} "
               f"clock=CLOCK_MONOTONIC start_ns={a} end_ns={b} elapsed_ns={b-a} clock_valid=true" for key,(a,b) in boxes.items()]
        procs={"server":{"client_probe_markers":[],"client_probe_env":None},
               "client":{"client_probe_markers":lines,"client_probe_env":"on"}}
        self.assertEqual(set(v.spans(sample,procs)),set(boxes))
        bad=deepcopy(procs)
        bad["client"]["client_probe_markers"][0]=lines[0].replace(":38001",":38002")
        with self.assertRaisesRegex(ValueError,"incomplete measurement"):
            v.spans(sample,bad)
        bad=deepcopy(procs)
        bad["client"]["client_probe_markers"] += [lines[0]]
        with self.assertRaisesRegex(ValueError,"duplicate"):
            v.spans(sample,bad)
        bad=deepcopy(procs)
        bad["client"]["client_probe_markers"][0]=lines[0].replace("start_ns=2","start_ns=0")
        with self.assertRaisesRegex(ValueError,"invalid clock"):
            v.spans(sample,bad)

    def test_decision_is_conservative(self):
        rules={"min_untraced_paired_gap_ms_exclusive":50,"max_absolute_trace_interaction_ms_exclusive":10,
               "min_stage_excess_ms":50,"min_explained_share":.75,"max_disjoint_competitor_share_exclusive":.25}
        def exact(value):
            return {"upper":{"p50":value},"lower":{"p50":value}}
        stages={k:exact(0) for k in (*v.TOP,*v.CHILDREN,"config_other","outside_measured_calls")}
        stages["ech_config_new"],stages["config_total"]=exact(98),exact(99)
        block={"wire_D_minus_A_ms":{"on":exact(100),"off":exact(100)},"stage_D_minus_A_ms":stages}
        blocks={"block1":block,"block2":deepcopy(block)}
        self.assertEqual(v.attribute(blocks,rules)["stage"],"ech_config_new")
        blocks["block2"]["wire_D_minus_A_ms"]["on"]=exact(110)
        self.assertEqual(v.attribute(blocks,rules)["decision"],"inconclusive")
        blocks["block2"]["wire_D_minus_A_ms"]["on"]=exact(100)
        blocks["block1"]["stage_D_minus_A_ms"]["outside_measured_calls"]=exact(25)
        self.assertEqual(v.attribute(blocks,rules)["decision"],"inconclusive")

    def test_archived_enabled_measurement(self):
        root=v.ORIGINAL/"client-probe"
        if not (root/"raw.tar.gz").exists():
            self.skipTest("awaiting the offline probe archive")
        reg=v.read(root/"registration.json")
        slot=next(s for s in reg["schedule"]["block1"] if s["mode"]=="D" and s["probe"])
        with v.budget.evidence_directory(root) as raw:
            path=raw/"block1/evidence/slots"/slot["id"]
            proven,processes=v.connection(path,slot,reg)
            self.assertEqual(set(v.spans(proven,processes)),set(v.TOP)|set(v.CHILDREN))
            tampered=deepcopy(processes)
            tampered["client"]["client_probe_markers"]=[s for s in tampered["client"]["client_probe_markers"]
                                                        if "stage=connect_constructor " not in s]
            with self.assertRaisesRegex(ValueError,"incomplete measurement"):
                v.spans(proven,tampered)
            tampered=deepcopy(processes)
            tampered["server"]["client_probe_env"]="on"
            with self.assertRaisesRegex(ValueError,"wrong measurement environment"):
                v.spans(proven,tampered)


if __name__=="__main__":
    unittest.main()
