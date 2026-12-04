#!/usr/bin/env python3
"""Focused failures for the isolated process, nested RNG call and paired verdict."""
from copy import deepcopy
from importlib.util import module_from_spec,spec_from_file_location
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import json
import unittest

spec=spec_from_file_location("keygen_verification",Path(__file__).with_name("verify.py"))
v=module_from_spec(spec)
spec.loader.exec_module(v)


def sample(mode="K",probe=True,pid=29,group=1):
    slot=dict(id=f"test-{mode}-{int(probe)}-{group}",mode=mode,probe=probe,group=group)
    def snapshot(stamp):
        return dict(pid=pid,tid_before=pid,tid_after=pid,mono_before_ns=stamp,mono_after_ns=stamp,cpu_ns=stamp,
                    error_mask=0,mono_before_errno=0,cpu_errno=0,mono_after_errno=0)
    start=1_000_000_000
    cend=start+(100_000_000 if mode=="R" else 10)
    control={"kind":"noop" if mode=="K" else "rand_fill","len":0 if mode=="K" else 32,"success":True,
             "start":snapshot(start),"end":snapshot(cend)}
    now=cend+10
    calls=[]
    for i in range(1,9):
        width=101_000_000 if mode=="K" and i==1 else 1_000_000
        end=now+width
        rng={"calls":1,"len":32,"result":1,"start":snapshot(now+5),"end":snapshot(end-1005)} if probe else None
        calls.append({"index":i,"start":snapshot(now),"end":snapshot(end),"success":True,"rng":rng})
        now=end+20
    return slot,dict(schema=1,slot_id=slot["id"],mode=mode,probe="on" if probe else "off",pid=pid,tid=pid,start_gate="stdin",
                     startup_boundary="post_exec_main_no_crypto_before_t0;pre_main_unobserved",
                     t0=snapshot(start),t1=calls[0]["end"],control=control,keygen=calls,complete=True,error=None)


class FirstKeyTests(unittest.TestCase):
    def test_trace_process_call_numbers_and_bounds(self):
        slot,raw=sample()
        result=v.verify_measurements(slot,raw,29,4)
        self.assertEqual(len(result["calls_ns"]),8)
        self.assertEqual(result["excess_ns"]["keygen"]["wall"],(100_000_000,100_000_000))
        def mutate(f,msg):
            bad=deepcopy(raw)
            f(bad)
            with self.assertRaisesRegex(ValueError,msg):
                v.verify_measurements(slot,bad,29,4)
        mutate(lambda x:x.update(pid=5),"wrong slot, process")
        mutate(lambda x:x.update(mode="R"),"wrong slot, process")
        mutate(lambda x:x["keygen"][6].update(index=5),"unexpected call number")
        mutate(lambda x:x["keygen"][0]["rng"]["end"].update(tid_after=5),"TID changed")
        mutate(lambda x:x["keygen"][0]["rng"]["start"].update(pid=30),"snapshot PID")
        mutate(lambda x:x["keygen"][0].update(rng=None),"no nested RAND")
        mutate(lambda x:x["keygen"][0]["rng"].update(calls=2),"wrong nested RAND")
        mutate(lambda x:x["keygen"][0]["rng"].update(len=31),"wrong nested RAND")
        mutate(lambda x:x["keygen"][0]["rng"]["end"].update(cpu_ns=3_000_000_000),"exceeds outer wall")
        mutate(lambda x:x["keygen"][0]["rng"].update(end=x["keygen"][1]["end"]),"outside its key")
        mutate(lambda x:x.update(t1=x["keygen"][1]["end"]),"first key's return")
        mutate(lambda x:x.update(t0=x["keygen"][0]["start"]),"control action outside")
        mutate(lambda x:x["keygen"][0]["rng"].update(data="unregistered"),"wrong nested RAND")

    def test_warm_control_and_direct_measurement_independent(self):
        rows=[]
        for g in range(1,5):
            for mode in "KR":
                for enabled in (False,True):
                    slot,raw=sample(mode,enabled,pid=100+len(rows),group=g)
                    rows.append(v.verify_measurements(slot,raw,raw["pid"],4))
        report=v.analyse_block(rows)
        score=v.assess(report)
        self.assertTrue(score["first_call_reproduced"] and score["direct_rng_qualifies"] and score["transfer_qualifies"])
        report["R_control"]["off"]["total_R_minus_K_ms"]["wall"]=[-10,0]
        self.assertFalse(v.assess(report)["transfer_qualifies"])
        self.assertTrue(v.assess(report)["direct_rng_qualifies"])
        report["K_trace_interaction_ms"]["wall"]=[-10,0]
        self.assertFalse(v.assess(report)["direct_rng_qualifies"])
        report["K_trace_interaction_ms"]["wall"]=[0,0]
        report["conditions"]["K_on"]["excess_ms"]["residual"]["wall"]=[-25,0]
        self.assertFalse(v.assess(report)["direct_rng_qualifies"])

    def test_interaction_pairs_processes_within_quartet(self):
        rows=[]
        for g in range(4):
            for mode in "KR":
                for enabled in (False,True):
                    slot,raw=sample(mode,enabled,pid=30+len(rows),group=g+1)
                    row=v.verify_measurements(slot,raw,raw["pid"],4)
                    if mode=="K":
                        value=([0,100,100,100] if enabled else [0,0,100,100])[g]*1_000_000
                        row["excess_ns"]["keygen"]["wall"]=(value,value)
                    rows.append(row)
        report=v.analyse_block(rows)
        self.assertEqual(report["K_trace_interaction_ms"]["wall"],[0,0])
        self.assertEqual(report["conditions"]["K_on"]["excess_ms"]["keygen"]["wall"],[100,100])
        self.assertEqual(report["conditions"]["K_off"]["excess_ms"]["keygen"]["wall"],[50,50])

    def test_live_binary_gate_and_preserved_abort(self):
        with TemporaryDirectory() as work:
            path=Path(work)
            slot,raw=sample()
            pid=raw["pid"]
            out,err=path/"stdout.json",path/"stderr.log"
            out.write_text(json.dumps(raw))
            err.write_bytes(b"")
            argv=["/tmp/hpke-keygen","--mode","K","--probe","on","--slot-id",slot["id"],"--wait-stdin"]
            meta={"boot_id":"boot","parent_pid":1,"executables":{"hpke-keygen":"e"*64}}
            now=raw["t0"]["mono_before_ns"]
            last=raw["keygen"][-1]["end"]["mono_after_ns"]
            proc={**slot,"pid":pid,"boot_id":"boot","launch_id":"boot/"+slot["id"],"output":"stdout.json","stderr":"stderr.log",
                  "output_sha256":v.digest(out),"stderr_sha256":v.digest(err),"requested_argv":argv,"cmdline":argv,
                  "exe_path":argv[0],"exe_sha256":"e"*64,"task_tids":[pid],"proc_start_ticks":7,"returncode":0,"exit_code":0,
                  "signal":None,"timeout":False,"errors":[],"native_complete":True,"status":"complete",
                  "start_ns":now-1000,"proof_end_ns":now-500,"gate_release_ns":now-250,"end_ns":last+10}
            def verify(record):
                (path/"process.json").write_text(json.dumps(record))
                return v.verify_process(path,slot,meta,4,{"before":[0,now-2000],"after":[last+50,last+100]})
            self.assertEqual(verify(proc)["pid"],pid)
            with self.assertRaisesRegex(ValueError,"live native ELF"):
                verify({**proc,"exe_sha256":"f"*64})
            with self.assertRaisesRegex(ValueError,"began before start gate"):
                verify({**proc,"gate_release_ns":now+1})
            out.write_bytes(b"{")
            bad={**proc,"returncode":-6,"exit_code":None,"signal":6,"status":"unusable",
                 "native_complete":False,"output_sha256":v.digest(out)}
            with self.assertRaisesRegex(v.InvalidSample,"signal=6"):
                verify(bad)
            with self.assertRaisesRegex(ValueError,"status disagrees"):
                verify({**bad,"status":"complete"})

    def test_pilot_stops_before_main_on_observer_effect(self):
        reg={"preflight":True,"pilot":None}
        data={"slots_verified":16,"calls_verified":128,"failures":[],"blocks":{"block1":{"K_trace_interaction_ms":{"wall":[-10,0]}}},
              "calibration":{"block1":{"tolerance_ns":4}},"archive_sha256":"a"*64,"registration_sha256":"b"*64}
        with TemporaryDirectory() as work, patch.object(v,"verified_run",return_value=(reg,data)), \
                patch.object(v,"source_report",return_value={}):
            root=Path(work)
            pilot=root/"pilot"
            pilot.mkdir()
            report=v.pilot_result(pilot)
            self.assertFalse(report["eligible"])
            (pilot/"result.json").write_text(json.dumps(report))
            stopped=v.verify_archive(root)
            self.assertEqual(stopped["main"],"not_run")
            self.assertNotIn("archive_sha256",stopped)

    def test_published_pilot_rejects_replaced_binary_and_removed_slot(self):
        root=v.WSS/"evidence/hpke-keygen/pilot"
        if not (root/"raw.tar.gz").exists():
            self.skipTest("awaiting pilot archive")
        actual=v.read(root/"registration.json")
        wrong=deepcopy(actual)
        wrong["executables"]["hpke-keygen"]="0"*64
        with self.assertRaisesRegex(ValueError,"changed binary"):
            v.verify_inputs(wrong)
        wrong=deepcopy(actual)
        wrong["schedule"]["block1"].pop()
        with self.assertRaisesRegex(ValueError,"changed registered process order"):
            v.verify_inputs(wrong)


if __name__=="__main__":
    unittest.main()
