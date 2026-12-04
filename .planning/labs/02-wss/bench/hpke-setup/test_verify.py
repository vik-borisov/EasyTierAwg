#!/usr/bin/env python3
"""Verify clock brackets, disjoint interval arithmetic and the paired attribution gate."""
from copy import deepcopy
from importlib.util import module_from_spec,spec_from_file_location
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import unittest
from unittest.mock import patch

spec=spec_from_file_location("hpke_verifier",Path(__file__).with_name("verify.py"))
v=module_from_spec(spec)
spec.loader.exec_module(v)


class HPKEChecks(unittest.TestCase):
    def test_native_calibration_requires_direction_in_each_window(self):
        helper="a"*64
        with TemporaryDirectory() as work:
            path=Path(work)
            wrapper={"schema":2,"helper":"clock-calibration","helper_sha256":helper,"phases":{}}
            for number,phase in enumerate(("before","after")):
                pid=200+number
                start=1_000+number*2_000_000_000
                stamp=start+100
                cpu=200
                samples=[]
                def snap():
                    return dict(pid=pid,mono_before_ns=stamp,mono_after_ns=stamp+1,cpu_ns=cpu,tid_before=pid,tid_after=pid,
                                error_mask=0,mono_before_errno=0,cpu_errno=0,mono_after_errno=0)
                for kind,n in (("fast",128),("compute",8),("sleep",8)):
                    for i in range(n):
                        before=snap()
                        stamp+=10 if kind=="fast" else 100_000_000
                        cpu+={"fast":8,"compute":99_000_000,"sleep":1_000}[kind]
                        samples.append({"kind":kind,"index":i,"requested_ns":0 if kind=="fast" else 100_000_000,
                                        "start":before,"end":snap()})
                        stamp+=5
                        cpu+=1
                out=path/f"native-clock-{phase}.json"
                err=path/f"native-clock-{phase}.stderr"
                err.touch()
                out.write_text(json.dumps({"schema":1,"pid":pid,"counts":{"fast":128,"compute":8,"sleep":8},"clock_resolution":{"mono_ns":1,"cpu_ns":2,
                               "mono_errno":0,"cpu_errno":0},"intervals":samples}))
                wrapper["phases"][phase]={"pid":pid,"exe_path":"/tmp/clock-calibration","exe_sha256":helper,
                    "start_ns":start,"end_ns":stamp+1,"returncode":0,"timeout":False,
                    "output":out.name,"output_sha256":v.digest(out),"stderr":err.name,"stderr_sha256":v.digest(err)}
            (path/"clock-calibration.json").write_text(json.dumps(wrapper))
            self.assertEqual(v.calibration(path,helper)["tolerance_ns"],6)
            raw=json.loads(out.read_text())
            for i in raw["intervals"]:
                if i["kind"]=="compute":
                    i["end"]["cpu_ns"]=i["start"]["cpu_ns"]+100
            out.write_text(json.dumps(raw))
            wrapper["phases"]["after"]["output_sha256"]=v.digest(out)
            (path/"clock-calibration.json").write_text(json.dumps(wrapper))
            with self.assertRaisesRegex(ValueError,"compute/sleep"):
                v.calibration(path,helper)

    def marked_session(self):
        ranges={}
        seq=0
        stamp=20
        def visit(name,depth):
            nonlocal seq,stamp
            entry=seq
            seq+=1
            a=stamp
            stamp+=10
            for child,parent in v.TREE.items():
                if parent==name:
                    visit(child,depth+1)
            b=stamp
            stamp+=10
            ranges[name]=(entry,depth,a,b)
        visit("constructor",0)
        marks=[]
        for stage,parent in v.TREE.items():
            idx,depth,a,b=ranges[stage]
            row={v.PREFIX:"stage","role":"client","local_addr":"127.1.1.1:100","peer_addr":"127.1.1.2:443","pid":77,
                 "ech":1,"seq":idx,"stage":stage,"parent":parent,"depth":depth,"clock":"CLOCK_MONOTONIC",
                 "cpu_clock":"CLOCK_THREAD_CPUTIME_ID","clock_valid":"true","suite_present":"true","kem_id":32,"kdf_id":1,"aead_id":1}
            for prefix,t in [("start",a),("end",b)]:
                one=dict(mono_before_ns=t,mono_after_ns=t+1,cpu_ns=t//2,tid_before=78,tid_after=78,error_mask=0,
                         mono_before_errno=0,cpu_errno=0,mono_after_errno=0)
                row.update({prefix+"_"+k:x for k,x in one.items()})
            marks.append(" ".join(f"{k}={x}" for k,x in row.items()))
        sample={"mode":"D","probe":True,"socket":["127.1.1.2:443","127.1.1.1:100"]}
        proc={"client":{"pid":77,"task_tids":[77,78],"constructor_probe_env":"on","constructor_probe_markers":marks},
              "server":{"constructor_probe_env":None,"constructor_probe_markers":[]}}
        return sample,proc

    def test_stage_tree_tuple_and_native_tid(self):
        sample,proc=self.marked_session()
        def check(values):
            with patch.object(v.old,"spans",return_value={"connect_constructor":(1,1000,998)}):
                return v.extract_spans(sample,values,{(32,1,1)},2)
        stages,suite=check(proc)
        self.assertEqual(len(stages),20)
        self.assertEqual(suite,(32,1,1))
        for initial,replacement,error in (
                ("local_addr=127.1.1.1:100","local_addr=127.1.1.1:101","missing or reordered"),
                ("start_tid_after=78","start_tid_after=79","TID changed"),
                ("parent=hpke_setup","parent=constructor","wrong, duplicate"),
                ("start_cpu_errno=0","start_cpu_errno=5","clock read reported"),
                ("kdf_id=1","kdf_id=9","selected suite")):
            broken=deepcopy(proc)
            rows=broken["client"]["constructor_probe_markers"]
            rows[5]=rows[5].replace(initial,replacement)
            with self.assertRaisesRegex(ValueError,error):
                check(broken)
        broken=deepcopy(proc)
        lines=broken["client"]["constructor_probe_markers"]
        lines[5],lines[6]=lines[6],lines[5]
        with self.assertRaisesRegex(ValueError,"missing or reordered"):
            check(broken)
        broken=deepcopy(proc)
        lines=broken["client"]["constructor_probe_markers"]
        preceding=dict(t.split("=",1) for t in lines[5].split())
        nxt=dict(t.split("=",1) for t in lines[6].split())
        nxt["start_mono_before_ns"]=preceding["end_mono_before_ns"]
        nxt["start_mono_after_ns"]=preceding["end_mono_after_ns"]
        lines[6]=" ".join(f"{k}={value}" for k,value in nxt.items())
        with self.assertRaisesRegex(ValueError,"overlapping sibling"):
            check(broken)

    def test_bracketing_replaces_point_estimate(self):
        begin=v.Boundary(100,300,102,7)
        end=v.Boundary(200,406,210,7)
        # 106 ns of CPU exceeds the before-to-before point estimate of 100 ns.
        self.assertEqual(v.metrics(begin,end,1),{"wall":(98,110),"thread_cpu":(105,107),"outside_cpu":(0,5)})
        with self.assertRaisesRegex(ValueError,"exceeds outer wall"):
            v.metrics(begin,end._replace(cpu=412),1)
        with self.assertRaisesRegex(ValueError,"crossed"):
            v.metrics(begin,end._replace(tid=8),1)

    def test_disjoint_remainder_and_overlap(self):
        self.assertEqual(v.remainder((95,103),[(50,55),(20,21)]),(19,33))
        with self.assertRaisesRegex(ValueError,"exceeds parent"):
            v.remainder((95,103),[(50,55),(60,61)])
        a=v.Boundary(10,4,12,1)
        b=v.Boundary(18,9,21,1)
        self.assertEqual(v.intersect_wire(a,b,(8,13),(16,19)),(3,9))
        # agree contains extract_expand; its inclusive duration cannot be counted a second time.
        self.assertEqual(v.remainder((98,103),[(70,75)]),(23,33))
        self.assertNotIn("agree",v.TARGETS)

    def test_strict_attribution_thresholds(self):
        block={"wire_D_minus_A_ms":{"off":(98,101),"on":(99,101)},"max_abs_interaction_ms":3,
               "paired_disjoint_stage_ms":{"keygen":(97,100),"agree_own":(0,2),"outside_constructor":(-2,1)}}
        blocks={"block1":block,"block2":deepcopy(block)}
        self.assertEqual(v.infer(blocks,v.TARGETS)["stage"],"keygen")
        blocks["block2"]["paired_disjoint_stage_ms"]["outside_constructor"]=(-24.5,0)
        self.assertEqual(v.infer(blocks,v.TARGETS)["decision"],"inconclusive")
        blocks["block2"]=deepcopy(block)
        blocks["block2"]["max_abs_interaction_ms"]=10
        self.assertEqual(v.infer(blocks,v.TARGETS)["decision"],"inconclusive")

    def test_pilot_rejects_missing_timing_without_synthesizing_main(self):
        registration={"preflight":True,"pilot":None}
        data={"slots_verified":15,"registered_slots":16,"slots_delivered":16,"failures":[{"reason":"invalid read"}],
              "blocks":{},"calibration":{"block1":{"tolerance_ns":6}},"registration_sha256":"a"*64,"archive_sha256":"b"*64}
        with TemporaryDirectory() as work, patch.object(v,"verified_run",return_value=(registration,data)), \
                patch.object(v,"source_report",return_value={}):
            root=Path(work)
            pilot=root/"pilot"
            pilot.mkdir()
            report=v.pilot_result(pilot)
            self.assertFalse(report["eligible"])
            (pilot/"result.json").write_text(json.dumps(report))
            result=v.verify_archive(root)
            self.assertEqual((result["main"],result["decision"]),("not_run","inconclusive"))
            self.assertNotIn("archive_sha256",result)
            (root/"raw.tar.gz").touch()
            with self.assertRaisesRegex(ValueError,"main registered"):
                v.verify_archive(root)

    def test_published_registration_and_modes(self):
        folder=v.WSS/"evidence/hpke-setup/pilot"
        if not (folder/"raw.tar.gz").exists():
            self.skipTest("awaiting registered pilot")
        registration=v.read(folder/"registration.json")
        wrong=deepcopy(registration)
        wrong["schedule"]["block1"].pop()
        with self.assertRaisesRegex(ValueError,"preregistered slots"):
            v.verify_inputs(wrong)
        wrong=deepcopy(registration)
        wrong["builds"]["candidate"]["executables"]["easytier-core"]="0"*64
        with self.assertRaisesRegex(ValueError,"ELF lineage"):
            v.verify_inputs(wrong)


if __name__=="__main__":
    unittest.main()
