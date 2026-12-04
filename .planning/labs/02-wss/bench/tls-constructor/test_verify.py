#!/usr/bin/env python3
"""Check clock attribution, invalid nesting and damaged constructor markers."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

spec=spec_from_file_location("tls_constructor_check",Path(__file__).with_name("verify.py"))
v=module_from_spec(spec)
spec.loader.exec_module(v)


class ConstructorTests(unittest.TestCase):
    def setUp(self):
        bounds={"constructor":(10,95),"hello_input":(11,12),"initial_key_share":(13,15),"ech_state":(16,87),
                "hpke_setup":(17,86),"emit_client_hello":(88,94),"ech_hello":(89,93),"hpke_seal":(90,92)}
        lines=[]
        for i,(name,(start,end)) in enumerate(bounds.items()):
            depth=0
            parent=name
            while v.PARENTS[parent]!="root":
                parent=v.PARENTS[parent]
                depth+=1
            lines.append(f"wss_tls_constructor_probe=stage role=client local_addr=client:1 peer_addr=server:4 ech=1 "
                         f"stage={name} parent={v.PARENTS[name]} seq={i} depth={depth} clock=CLOCK_MONOTONIC "
                         f"cpu_clock=CLOCK_THREAD_CPUTIME_ID start_ns={start} end_ns={end} cpu_start_ns={start} "
                         f"cpu_end_ns={end} thread_start=9 thread_end=9 clock_valid=true")
        self.proc={"client":{"constructor_probe_env":"on","constructor_probe_markers":lines,"task_tids":[9]},
                   "server":{"constructor_probe_env":None,"constructor_probe_markers":[]}}
        self.trace={"connect_constructor":(5,100,95)}
        self.sample={"probe":True,"mode":"D","socket":["server:4","client:1"]}

    def test_shapes_scope_and_order(self):
        self.assertEqual(len(v.constructor_spans(self.trace,self.sample,self.proc,1)),8)
        for fragment,replacement,error in (("local_addr=client:1","local_addr=client:2","missing constructor span"),
                ("parent=ech_state","parent=constructor","misparented"),("start_ns=17 ","start_ns=14 ","outside parent"),
                ("clock_valid=true","clock_valid=false","clocks unavailable")):
            p=deepcopy(self.proc)
            p["client"]["constructor_probe_markers"][4]=p["client"]["constructor_probe_markers"][4].replace(fragment,replacement)
            with self.assertRaisesRegex(ValueError,error):
                v.constructor_spans(self.trace,self.sample,p,1)
        p=deepcopy(self.proc)
        p["client"]["task_tids"]=[10]
        with self.assertRaisesRegex(v.UnusableObservation,"not present"):
            v.constructor_spans(self.trace,self.sample,p,1)

    def test_clock_calibration(self):
        clock={"schema":1,"clock":"CLOCK_MONOTONIC","cpu_clock":"CLOCK_THREAD_CPUTIME_ID",
               "clock_resolution_ns":1,"cpu_resolution_ns":2,"clk_tck":100,"phases":{}}
        for i,phase in enumerate(("before","after")):
            clock["phases"][phase]=[{"start_ns":i*10000+(j+1)*20,"end_ns":i*10000+(j+1)*20+12,
                  "cpu_start_ns":2+j*4,"cpu_end_ns":4+j*4,"thread_start":12,"thread_end":12} for j in range(128)]
        quality=v.clock_quality(clock)
        self.assertEqual(quality["tolerance_ns"],20)
        self.assertEqual(quality["proc_tick_ns"],10000000)
        clock["cpu_resolution_ns"]=100000
        with self.assertRaisesRegex(v.UnusableObservation,"one millisecond"):
            v.clock_quality(clock)

    def test_description_keeps_cpu_overrun_out_of_registered_result(self):
        issues=[]
        v.check_cpu_bounds("sample",100_000,100_708,708,issues)
        self.assertEqual(issues,[])
        with self.assertRaisesRegex(v.UnusableObservation,"874 ns; tolerance 708 ns"):
            v.check_cpu_bounds("sample",100_000,100_874,708,None)
        v.check_cpu_bounds("sample",100_000,100_874,708,issues)
        self.assertEqual(issues[0]["above_tolerance_ns"],166)

    def test_narrowest_qualifying_interval(self):
        metrics={n:[0,0] for n in ("outside_constructor",*v.PARENTS)}
        metrics.update({n+"_own":[0,0] for n in v.PARENTS})
        for child,parent in v.PARENTS.items():
            if parent!="root":
                metrics[parent+"_outside_"+child]=[0,0]
        for name in ("constructor","ech_state","hpke_setup"):
            metrics[name]=[98,99]
        block={"wire_gap_ms":{"off":[99,100],"on":[100,101]},"wire_trace_interaction_ms":[0,2],"stage_D_minus_A_ms":metrics}
        blocks={"block1":block,"block2":deepcopy(block)}
        self.assertEqual(v.qualify(blocks)["stage"],"hpke_setup")
        blocks["block2"]["wire_trace_interaction_ms"]=[0,10]
        self.assertEqual(v.qualify(blocks)["decision"],"inconclusive")

    def test_pilot_stop_at_overhead_limit(self):
        registration={"preflight":True,"pilot":None}
        data={"failures":[],"slots_verified":4,"blocks":{"block1":{"wire_trace_interaction_ms":[9.8,10]}},
              "calibration":{"block1":{"tolerance_ns":500}},"archive_sha256":"a"*64,"registration_sha256":"b"*64}
        with TemporaryDirectory() as work, patch.object(v,"verified_run",return_value=(registration,data)), \
                patch.object(v,"source_report",return_value={}):
            root=Path(work)
            pilot=root/"pilot"
            pilot.mkdir()
            report=v.pilot_result(pilot,{})
            self.assertFalse(report["eligible"])
            v.old.budget.cost.write(pilot/"result.json",report)
            stopped=v.verify_archive(root)
            self.assertEqual((stopped["decision"],stopped["main"],stopped["registered_slots"]),("inconclusive","not_run",0))
            self.assertNotIn("archive_sha256",stopped)
            (root/"raw.tar.gz").write_bytes(b"unexpected")
            with self.assertRaisesRegex(ValueError,"main registered after failed pilot"):
                v.verify_archive(root)

    def test_published_pilot_mutations(self):
        root=v.WSS/"evidence/tls-constructor/pilot"
        if not (root/"raw.tar.gz").exists():
            self.skipTest("awaiting pilot archive")
        reg=v.read(root/"registration.json")
        with v.old.budget.evidence_directory(root) as raw:
            path=raw/"block1/evidence"
            tolerance=v.clock_quality(v.read(path/"clock-calibration.json"))["tolerance_ns"]
            slot=next(s for s in reg["schedule"]["block1"] if s["probe"] and s["mode"]=="D")
            directory=path/"slots"/slot["id"]
            sample,procs=v.old.connection(directory,slot,reg)
            trace=v.old.spans(sample,procs)
            self.assertEqual(len(v.constructor_spans(trace,sample,procs,tolerance)),8)
            bad=deepcopy(procs)
            bad["client"]["constructor_probe_markers"]=bad["client"]["constructor_probe_markers"][:-1]
            with self.assertRaisesRegex(ValueError,"missing constructor span"):
                v.constructor_spans(trace,sample,bad,tolerance)
            bad=deepcopy(reg)
            bad["schedule"]["block1"].pop()
            with self.assertRaisesRegex(ValueError,"changed schedule"):
                v.verify_inputs(bad,v.source_report())
            wrong=deepcopy(reg)
            wrong["builds"]["candidate"]["executables"]["easytier-core"]="0"*64
            with self.assertRaisesRegex(ValueError,"ELF lineage"):
                v.verify_inputs(wrong,v.source_report())


if __name__=="__main__":
    unittest.main()
