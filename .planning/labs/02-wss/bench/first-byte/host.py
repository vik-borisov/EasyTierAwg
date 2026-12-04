#!/usr/bin/env python3
"""Register two fresh guest blocks for the native WSS first-useful-byte timeline."""
from collections import defaultdict
import importlib.util
from itertools import permutations
import json
import math
from pathlib import Path
import random
import shutil
import statistics
import subprocess
import sys

HERE = Path(__file__).resolve().parent
OLD = HERE.parent / "diagnose"
spec = importlib.util.spec_from_file_location("first_byte_vm", OLD / "host.py")
vm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vm)
cost, check, WSS = vm.cost, vm.check, vm.WSS
BASE = WSS / "evidence/buffered-cost"
CANON = WSS / "evidence/first-byte"
SOURCES = {**vm.GUEST, "run_lab.py": HERE / "guest.py", "diagnose_guest.py": OLD / "guest.py",
           "control_guest.py": HERE.parent / "socket-profile/control/guest.py",
           "socket_guest.py": HERE.parent / "socket-profile/guest.py",
           "socket_trace.py": HERE.parent / "socket-profile/socket_trace.py",
           "original_dns.py": cost.GSD013 / "dns_fixture.py", "dns_fixture.py": HERE / "dns_fixture.py",
           "original_transfer.py": vm.GUEST["transfer.py"], "transfer.py": HERE / "transfer.py"}
HOST = {**vm.HOST, "host.py": HERE / "host.py", "diagnose_host.py": OLD / "host.py"}
SEEDS = {"block1": 2026120411, "block2": 2026120412}
MODES = {m: {"client_ech": m != "A", "server_ech": m != "A",
             "build": "main" if m == "A" else "candidate", "server_write_buffer": "16384" if m == "D" else None}
         for m in "ACD"}
RULES = {"min_effect_ms": 10, "margin_multiplier": 2, "required_positive_groups": 6, "groups_per_block": 8,
         "precision_rule": "max(wall clock alignment error, p95 summed detailed observer bookkeeping, "
                           "max absolute median instrumented-minus-minimal first-byte time per A/D and poll). "
                           "Compare max(10 ms, 2 * precision_ms) in each block. Also report CLI cost/durations.",
         "attribution": "Require reproducible paired interaction (D-A)legacy-(D-A)fast above the margin in both "
                        "blocks and positive interaction in at least 6/8 groups of each. Attribute only an interval "
                        "that separates from competitors beyond measurement uncertainty."}


def schedule(block, preflight):
    rng = random.Random(SEEDS[block])
    slots = []
    def add(kind, group, order):
        desc = ",".join(m+"-"+policy+("-minimal" if not observed else "") for m,policy,observed in order)
        for position, (mode, policy, observed) in enumerate(order, 1):
            slot_id = f"{block}-{kind}-{group:02d}-{position}-{mode}-{policy}"
            slots.append(dict(id=slot_id, block=block, kind=kind, workload="short", group=group, order=desc,
                              mode=mode, position=position, readiness=policy, instrumented=observed))
    if preflight:
        # Reverse the detailed/minimal order on the second repeat for each mode and polling policy.
        for group in (1, 2):
            cells = [(m,p) for m in "AD" for p in ("legacy", "fast")]
            rng.shuffle(cells)
            add("preflight", group, [(m,p,i) for j,(m,p) in enumerate(cells)
                                    for i in ((True,False) if (group+j)%2 else (False,True))])
        add("preflight", 3, [("C","legacy",True)])
        return slots
    triples = list(permutations("ACD")) * 4
    rng.shuffle(triples)
    for group, order in enumerate(triples, 1):
        add("triplet", group, [(m,"legacy",True) for m in order])
    # Each condition occurs twice in every position and every group contains all four conditions.
    cells = [("A","legacy",True),("D","fast",True),("D","legacy",True),("A","fast",True)]
    orders = [cells[i:]+cells[:i] for i in range(4)] + [list(reversed(cells[i:]+cells[:i])) for i in range(4)]
    rng.shuffle(orders)
    for group, order in enumerate(orders, 1):
        add("control", group, order)
    return slots


def percentile(data, q):
    values = sorted(data)
    return values[math.ceil(q*len(values))-1]


def prior():
    verifier = HERE.parent / "buffered-cost/verify.py"
    result = json.loads(subprocess.check_output([sys.executable, "-B", str(verifier), str(BASE)], text=True))
    check.require(result == cost.read(BASE/"result.json") and result["decision"] == "FAIL" and
                  result["gates_passed"] == 8, "prior COST result differs")
    values = {}
    with check.evidence_directory(BASE/"accepted") as raw:
        for series, loads in cost.COUNTS.items():
            values[series] = {}
            for name in loads:
                root = raw/series/"evidence"/f"{series}-{name}"
                rows = [json.loads(s) for s in (root/"trials.jsonl").read_text().splitlines()]
                by_mode = defaultdict(list)
                pairs = []
                for left,right in zip(rows[::2],rows[1::2]):
                    f = {r["build"]:(r["a_to_b"]["first_byte_ns"]-r["start_ns"])/1e6 for r in (left,right)}
                    for m,t in f.items():
                        by_mode[m].append(t)
                    pairs.append({"trial":left["trial"], "candidate_minus_main_ms":f["candidate"]-f["main"]})
                values[series][name] = {"modes":{m:{"n":len(t),"median_ms":statistics.median(t),
                         "p95_ms":percentile(t,.95)} for m,t in by_mode.items()}, "pairs":pairs}
    return {"archive_sha256":result["archive_sha256"],"result_sha256":cost.digest(BASE/"result.json"),"workloads":values}


def precision(path):
    reg = cost.read(path/"registration.json")
    cells, observer, align = defaultdict(dict), [], []
    with check.evidence_directory(path) as raw:
        check.verify_files(raw,check.read(raw/"manifest.json")["sha256"])
        for slot in reg["schedule"]["block1"]:
            folder=raw/"block1/evidence/slots"/slot["id"]
            row,t=cost.read(folder/"row.json"),cost.read(folder/"timeline.json")
            check.require(row["ok"] and row["stage"]=="complete", "preflight delivery failed")
            samples=t["clock_samples"]
            lows=[c["real_ns"]-c["mono_after_ns"] for c in samples]
            highs=[c["real_ns"]-c["mono_before_ns"] for c in samples]
            align.append((max(highs)-min(lows))/1e6+1.0) # native event log precision is milliseconds
            if slot["instrumented"]:
                observer.append(t["observer_work_ns"]/1e6)
            if slot["mode"]!="C":
                key=(slot["mode"],slot["readiness"],slot["group"])
                cells[key][slot["instrumented"]]=(row["a_to_b"]["first_byte_ns"]-row["start_ns"])/1e6
    differences=defaultdict(list)
    for (m,p,_),pair in cells.items():
        differences[m+"-"+p].append(pair[True]-pair[False])
    medians={k:statistics.median(v) for k,v in differences.items()}
    estimate=max(max(align),percentile(observer,.95),max(map(abs,medians.values())))
    return {"preflight_archive_sha256":cost.digest(path/"raw.tar.gz"), "wall_alignment_ms":max(align),
            "observer_p95_ms":percentile(observer,.95),"paired_instrument_medians_ms":medians,
            "precision_ms":estimate, "effective_margin_ms":max(10,2*estimate)}


def inputs(args):
    prev=cost.read(WSS/"evidence/cost-diagnosis/registration.json")
    previous=cost.read(BASE/"registration.json")
    builds=previous["builds"]
    check.require(cost.digest(args.base)==previous["base_sha256"], "base guest differs")
    for role,directory in (("main",args.main),("candidate",args.candidate)):
        for app,digest in builds[role]["executables"].items():
            check.require(cost.digest(directory/app)==digest, f"{role}/{app} differs")
    materials={b:{Path(n).name:cost.digest(args.output/"private"/b/n) for n in vm.PUBLIC} for b in SEEDS}
    check.require(materials==prev["materials"], "prior public identity changed")
    mode=bool(args.preflight)
    return {"schema":1,"preflight":mode,"modes":MODES,"poll_interval_ms":{"legacy":100,"fast":5},
            "analysis_rules":RULES, "precision":None if mode else precision(CANON/"preflight-01"),
            "source_limits":{"peer_conn_added":"subscriber logging time; authoritative kernel/core insertion is not timestamped",
                             "upgrade_flush":"bounded between TLS/accepted source observations and WSS peer visibility",
                             "cli_bounds":"successful empty CLI start to first positive CLI completion on the exact role/tuple; failed RPC is not a negative snapshot"},
            "prior_sha256":cost.digest(vm.CANON/"prior-cost.json"),"base_sha256":previous["base_sha256"],"builds":builds,
            "materials":materials,"seeds":SEEDS,"sizes":{"short":262144},"vcpus":4,"ram_mib":4096,
            "external_nic":False,"mtu":1280,"tun":"dpitun","inner_name":"dpi-edge.test","outer_name":"public.dpi.test",
            "minimum_scratch_bytes":cost.SCRATCH_MIN_BYTES,"strict":True,"peer_pin":True,
            "guest_scripts_sha256":{n:cost.digest(p) for n,p in SOURCES.items()},
            "host_scripts_sha256":{n:cost.digest(p) for n,p in HOST.items()},
            "schedule":{b:schedule(b,mode) for b in (("block1",) if mode else SEEDS)}}


def register(args):
    check.require(not (vm.CANON/"registration.json").exists(), "registration already exists")
    args.output.mkdir(mode=0o700,parents=True,exist_ok=True)
    vm.CANON.mkdir(parents=True,exist_ok=True)
    cost.write(vm.CANON/"prior-cost.json",prior())
    shutil.copytree(args.reuse_private,args.output/"private")
    cost.write(vm.CANON/"registration.json",inputs(args))
    shutil.copyfile(vm.CANON/"registration.json",args.output/"registration.json")
    print(cost.digest(vm.CANON/"registration.json"),flush=True)


vm.GUEST,vm.HOST,vm.BLOCKS,vm.CANON=SOURCES,HOST,SEEDS,CANON
vm.inputs,vm.register=inputs,register
if __name__=="__main__":
    vm.main()
