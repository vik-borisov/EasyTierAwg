#!/usr/bin/env python3
"""Reproduce the 02-11 clean-link native HPKE measurements from guest evidence."""
import argparse
from collections import Counter, defaultdict
from functools import lru_cache
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
from statistics import median
from typing import NamedTuple

HERE = Path(__file__).resolve().parent
WSS = HERE.parents[1]
REFERENCE = WSS / "evidence/tls-constructor"
spec = spec_from_file_location("published_tls_constructor", HERE.parent / "tls-constructor/verify.py")
prior = module_from_spec(spec)
spec.loader.exec_module(prior)
old, fb = prior.old, prior.fb
read, digest, require, usable = prior.read, prior.digest, prior.require, prior.usable
MS = 1_000_000
ZERO = (0, 0)
REF = {
    "result.json": "72e6b33ce9858dae2179d09e698d2269e95a854cbc4563a75b14ebf378bab033",
    "raw.tar.gz": "864927db1d53cdbb2a85deabc07b89e10875f9fd16f6f01a0eabb6a424a59a41",
    "registration.json": "923e6fa1b1fe967071786351461f75ed5e620fa4464fedd5bd8f2038a12205b6",
}
PARENT_BUILD = "84d08cf83c9155eea2744bebf7c341f069f3b35ed1cf81ee25bd375f73ca7b59"
PARENT_CORE = "a5cb56cf29cccc1c276d5faa9378ccb5c663046d84f5b878939b3d5000c963ab"
BUILD_SHA = "8f6e4d90236c915a35663c0ceb73f27ff3632ca8d1ada542b023d8e27039f137"
CORE_SHA = "5701f60a8924a629723bd4d57b67b1d1f24db74d049c3a64754986ee2062ba48"
HELPER_SHA = "c73bd18ea21bb95ae39da2ce0c6d9738d57c2ee65e1f28a00b754c1c3f2eadbc"
TREE = {
    "constructor":"root", "hello_input":"constructor", "initial_key_share":"constructor", "ech_state":"constructor",
    "hpke_setup":"ech_state", "hpke_info":"hpke_setup", "hpke_public_clone":"hpke_setup", "setup_sealer":"hpke_setup",
    "sealer_new":"setup_sealer", "encap":"sealer_new", "keygen":"encap", "public_key":"encap", "kem_context":"encap",
    "agree":"encap", "extract_expand":"agree", "encap_result":"encap", "key_schedule":"sealer_new",
    "emit_client_hello":"constructor", "ech_hello":"emit_client_hello", "hpke_seal":"ech_hello",
}
TARGETS = {"hpke_info","hpke_public_clone","keygen","public_key","kem_context","agree_own","extract_expand",
           "encap_result","key_schedule","hpke_setup_own","setup_sealer_own","sealer_new_own","encap_own"}
OPERATIONS = {
    "hpke_info":"EchConfig::hpke_info argument construction",
    "hpke_public_clone":"construction of HpkePublicKey from a clone of the recipient's public bytes",
    "keygen":"agreement::PrivateKey::generate(self.agreement_algorithm)",
    "public_key":"the fresh private key's compute_public_key()",
    "kem_context":"creation of the recipient public-key view and kem_context",
    "agree_own":"agreement::agree excluding the nested extract_and_expand callback",
    "extract_expand":"DhKem::extract_and_expand inside the agreement callback",
    "encap_result":"construction of the encapsulation return values",
    "key_schedule":"HpkeAwsLcRs::key_schedule",
}
ENDPOINT_FIELDS = {"mono_before_ns","cpu_ns","mono_after_ns","tid_before","tid_after","error_mask",
                   "mono_before_errno","cpu_errno","mono_after_errno"}
PREFIX = "wss_hpke_setup_probe"


@lru_cache(maxsize=1)
def source_report():
    measured = prior.verify_archive(REFERENCE)
    require(json.loads(json.dumps(measured)) == read(REFERENCE / "result.json")
            and all(digest(REFERENCE / name) == sha for name, sha in REF.items())
            and measured["decision"] == "inconclusive" and measured["slots_delivered"] == 64
            and measured["slots_verified"] == 61, "historical 02-09 evidence changed")
    block = measured["descriptive_only"]["block1"]
    rejected = [d for d in block["cpu_bound_failures"] if d["stage"] == "hpke_setup"]
    require(sorted(d["overrun_ns"] for d in rejected) == [833, 874, 874]
            and {d["tolerance_ns"] for d in rejected} == {708}, "historical CPU overruns changed")
    return REF.copy()


class Boundary(NamedTuple):
    before: int
    cpu: int
    after: int
    tid: int


def clocks(start, end):
    usable(start.tid == end.tid and start.tid > 0, "span crossed native TIDs")
    usable(0 < start.before <= start.after <= end.before <= end.after and 0 < start.cpu <= end.cpu,
           "missing, reversed or overlapping clock boundaries")
    return (end.before-start.after, end.after-start.before), end.cpu-start.cpu


def metrics(start, end, delta):
    wall, elapsed = clocks(start, end)
    usable(elapsed <= wall[1]+delta, f"CPU exceeds outer wall bound by {elapsed-wall[1]} ns with tolerance {delta} ns")
    cpu = max(0, elapsed-delta), elapsed+delta
    return {"wall": wall, "thread_cpu": cpu, "outside_cpu": outside_cpu(wall,cpu)}


def outside_cpu(wall, cpu):
    return max(0, wall[0]-cpu[1]), max(0, wall[1]-cpu[0])


def remainder(parent, children):
    """Conservative disjoint duration after removing the direct children."""
    low = parent[0]-sum(c[1] for c in children)
    high = parent[1]-sum(c[0] for c in children)
    usable(high >= 0, "sum of contained lower bounds exceeds parent upper bound")
    return max(low,0), high


def intersect_wire(start, end, ack, hello):
    """Only time strictly between the last TCP ACK and the first ClientHello byte contributes."""
    return (max(0,min(end.before,hello[0])-max(start.after,ack[1])),
            max(0,min(end.after,hello[1])-max(start.before,ack[0])))


def diff(left, right):
    return left[0]-right[1], left[1]-right[0]


def interval_median(intervals):
    pairs = list(intervals)
    return median(v[0] for v in pairs),median(v[1] for v in pairs)


def to_ms(interval):
    return [n/MS for n in interval]


def endpoint(raw):
    require(set(raw)==ENDPOINT_FIELDS and all(type(n) is int for n in raw.values()), "invalid native snapshot schema")
    usable(not any(raw[k] for k in ("error_mask","mono_before_errno","cpu_errno","mono_after_errno")),
           "native clock read reported an error")
    usable(raw["tid_before"]==raw["tid_after"] and raw["tid_before"]>0, "native TID changed within clock bracket")
    usable(0 < raw["mono_before_ns"] <= raw["mono_after_ns"] and raw["cpu_ns"]>0, "reversed or missing native clock bracket")
    return Boundary(raw["mono_before_ns"],raw["cpu_ns"],raw["mono_after_ns"],raw["tid_before"])


def calibration(path, expected_elf, pilot_delta=0):
    wrapper=read(path/"clock-calibration.json")
    require(wrapper["schema"]==2 and wrapper["helper"]=="clock-calibration" and wrapper["helper_sha256"]==expected_elf
            and set(wrapper["phases"])=={"before","after"}, "wrong calibration wrapper or registered helper")
    phases,windows,pids,resolutions = {},{},set(),[]
    overruns=[0]
    for phase in ("before","after"):
        meta=wrapper["phases"][phase]
        pid=meta["pid"]
        out=path/meta["output"]
        err=path/meta["stderr"]
        require(meta["output"]==f"native-clock-{phase}.json" and meta["stderr"]==f"native-clock-{phase}.stderr"
                and digest(out)==meta["output_sha256"] and digest(err)==meta["stderr_sha256"],"calibration output hashes changed")
        usable(meta["returncode"]==0 and meta["timeout"] is False, f"{phase} clock calibration did not complete")
        usable(pid and meta["exe_sha256"] and meta["exe_path"],"live calibration executable was not recorded")
        require(type(pid) is int and pid>0 and pid not in pids and meta["exe_sha256"]==expected_elf
                and Path(meta["exe_path"]).name=="clock-calibration", "calibration process or executable changed")
        pids.add(pid)
        raw=read(out)
        require(raw["schema"]==1 and raw["pid"]==pid,"native calibration PID mismatch")
        require(raw["counts"]=={"fast":128,"compute":8,"sleep":8},"unregistered counts in native calibration")
        res=raw["clock_resolution"]
        usable(res["mono_errno"]==res["cpu_errno"]==0 and min(res["mono_ns"],res["cpu_ns"])>0,"native clock resolution unavailable")
        resolutions.append(2*(res["mono_ns"]+res["cpu_ns"]))
        counts=Counter()
        intervals=[]
        previous_end=meta["start_ns"]
        last_cpu=0
        for obs in raw["intervals"]:
            kind=obs["kind"]
            require(kind in ("fast","compute","sleep") and obs["index"]==counts[kind]
                    and obs["requested_ns"]==(0 if kind=="fast" else 100_000_000), "wrong calibration control or index")
            bounds=[]
            for tag in ("start","end"):
                sample=obs[tag]
                require(sample.get("pid")==pid,"calibration endpoint process changed")
                bound=endpoint({k:v for k,v in sample.items() if k!="pid"})
                usable(bound.tid==pid,"native calibrator thread differs from its single-thread process")
                bounds.append(bound)
            a,b=bounds
            usable(previous_end<=a.before and last_cpu<=a.cpu, "calibration controls overlap or clocks move backwards")
            previous_end,last_cpu=b.after,b.cpu
            wall,cpu=clocks(a,b)
            usable(wall[1]>=obs["requested_ns"],"native control ended before its requested measurement interval")
            if kind=="compute":
                overruns.append(cpu-wall[1])
            intervals.append((kind,a,b))
            counts[kind]+=1
        require(counts=={"fast":128,"compute":8,"sleep":8},"incomplete calibration controls")
        usable(previous_end<=meta["end_ns"],"native helper samples outside process time")
        phases[phase]=intervals
        windows[phase]=[meta["start_ns"],meta["end_ns"]]
    usable(windows["before"][1]<windows["after"][0], "calibration phases overlap")
    local=max(*resolutions,*overruns)
    delta=max(local,pilot_delta)
    usable(delta<MS,"calibration tolerance reaches one millisecond")
    controls={}
    for phase,observations in phases.items():
        bounds=defaultdict(list)
        widths=[]
        for kind,a,b in observations:
            stats=metrics(a,b,delta)
            widths.extend([a.after-a.before,b.after-b.before])
            if kind!="fast":
                wall,cpu=stats["wall"],stats["thread_cpu"]
                usable(wall[0]>0,"indeterminate calibration CPU fraction")
                bounds[kind].append((cpu[0]/wall[1],cpu[1]/wall[0]))
        busy=interval_median(bounds["compute"])
        idle=interval_median(bounds["sleep"])
        usable(busy[0]>=.90 and idle[1]<=.10, f"{phase} compute/sleep calibration outside registered ranges")
        controls[phase]={"compute_fraction":busy,"sleep_fraction":idle,"boundary_width_ns":[min(widths),max(widths)]}
    return {"tolerance_ns":local,"applied_tolerance_ns":delta,"windows_ns":windows,"controls":controls,
            "pids":sorted(pids),"helper_sha256":expected_elf}


def public_suites(path):
    config=(path/"public/ech-config.bin").read_bytes()
    kem=int.from_bytes(config[5:7],"big")
    offset=9+int.from_bytes(config[7:9],"big")
    length=int.from_bytes(config[offset:offset+2],"big")
    require(length>0 and length%4==0 and offset+2+length<=len(config),"invalid public ECH cipher suite list")
    return {(kem,int.from_bytes(config[i:i+2],"big"),int.from_bytes(config[i+2:i+4],"big"))
            for i in range(offset+2,offset+2+length,4)}


def extract_spans(sample,procs,advertised,delta):
    outer=old.spans(sample,procs)
    client,server=procs["client"],procs["server"]
    enabled=sample["probe"]
    require(client["constructor_probe_env"]==("on" if enabled else None) and server["constructor_probe_env"] is None
            and server["constructor_probe_markers"]==[], "wrong marker setting on client or server")
    if not enabled:
        require(not client["constructor_probe_markers"],"disabled measurement emitted timestamps")
        return {},None
    expected=tuple(TREE) if sample["mode"]=="D" else prior.STRICT
    remote,local=sample["socket"]
    spans,suites={},set()
    fixed={PREFIX,"role","local_addr","peer_addr","ech","pid","stage","parent","seq","depth","clock","cpu_clock",
           "clock_valid","suite_present","kem_id","kdf_id","aead_id"}
    expected_fields=fixed|{p+"_"+k for k in ENDPOINT_FIELDS for p in ("start","end")}
    for line in client["constructor_probe_markers"]:
        tokens=old.budget.cost.ANSI.sub("",line).strip().split()
        data=dict(t.split("=",1) for t in tokens)
        require(len(data)==len(tokens) and set(data)==expected_fields and data[PREFIX]=="stage" and data["role"]=="client",
                "malformed native HPKE marker")
        if (data["local_addr"],data["peer_addr"])!=(local,remote):
            continue
        require(int(data["pid"])==client["pid"] and data["ech"]==str(int(sample["mode"]=="D"))
                and data["clock"]=="CLOCK_MONOTONIC" and data["cpu_clock"]=="CLOCK_THREAD_CPUTIME_ID",
                "wrong native process, clock or TLS mode")
        name=data["stage"]
        require(name in expected and name not in spans and data["parent"]==TREE[name]
                and int(data["seq"])==expected.index(name),"wrong, duplicate or out-of-order stage")
        depth=0
        parent=TREE[name]
        while parent!="root":
            depth+=1
            parent=TREE[parent]
        require(int(data["depth"])==depth,"wrong stage depth")
        usable(data["clock_valid"]=="true",f"{name}: native clock invalid")
        a,b=[endpoint({k:int(data[tag+"_"+k]) for k in ENDPOINT_FIELDS}) for tag in ("start","end")]
        usable(a.tid in client["task_tids"],"stage TID not present in the delivering process")
        metrics(a,b,delta)
        suite=tuple(int(data[k]) for k in ("kem_id","kdf_id","aead_id"))
        if sample["mode"]=="D":
            require(data["suite_present"]=="true" and suite in advertised,"selected suite does not match public ECH configuration")
            suites.add(suite)
        else:
            require(data["suite_present"]=="false" and suite==(0,0,0),"strict A reported an ECH suite")
        spans[name]=(a,b)
    usable(set(spans)==set(expected),"missing or reordered stages on the delivering socket")
    require(tuple(spans)==expected,"missing or reordered stages on the delivering socket")
    require(len(suites)==(1 if sample["mode"]=="D" else 0),"inconsistent selected ECH suite")
    root=spans["constructor"]
    require(outer["connect_constructor"][0]<=root[0].before and root[1].after<=outer["connect_constructor"][1],
            "traced constructor outside the independently timed API call")
    previous_child={}
    for name in expected[1:]:
        parent=TREE[name]
        a,b=spans[name]
        p,q=spans[parent]
        require(a.tid==p.tid and p.after<=a.before and b.after<=q.before and p.cpu<=a.cpu<=b.cpu<=q.cpu,
                "cross-thread or noncontained child")
        if parent in previous_child:
            prev=previous_child[parent]
            require(prev.after<=a.before and prev.cpu<=a.cpu,"overlapping sibling spans")
        previous_child[parent]=b
    return spans,next(iter(suites),None)


def slot_result(slot,connected,advertised,delta,windows):
    sample,processes=connected
    ack,hello=sample["wire_ns"]["first_ack"],sample["wire_ns"]["clienthello_start"]
    require(windows["before"][1]<=ack[1] and hello[0]<=windows["after"][0], "slot outside calibrated block")
    wire=(max(0,hello[0]-ack[1]),hello[1]-ack[0])
    require(wire[1]>0 and all(abs(v-a)<.00001 for v,a in zip(to_ms(wire),sample["stages"][old.WIRE])),
            "inconsistent packet interval")
    spans,suite=extract_spans(sample,processes,advertised,delta)
    row={**slot,"socket":sample["socket"],"tls":sample["tls"],"pid":processes["client"]["pid"],"suite":suite,
         "ack_ns":ack,"clienthello_ns":hello,"wire_ns":wire,"dns_order":sample["dns_order"],"clocks_ns":{},
         "inclusive_wire_ns":{},"disjoint_wire_ns":{}}
    if not spans:
        return row
    durations=row["clocks_ns"]
    inclusive=row["inclusive_wire_ns"]
    disjoint=row["disjoint_wire_ns"]
    for name,(a,b) in spans.items():
        durations[name]=metrics(a,b,delta)
        inclusive[name]=intersect_wire(a,b,ack,hello)
    for name in spans:
        children=[k for k in spans if TREE[k]==name]
        # Keep names consistent across A/D, including when a node has ECH-only children in D.
        has_children=name in TREE.values()
        key=name+"_own" if has_children else name
        disjoint[key]=remainder(inclusive[name],[inclusive[k] for k in children])
        if has_children:
            wall,cpu=[remainder(durations[name][clock],[durations[k][clock] for k in children])
                      for clock in ("wall","thread_cpu")]
            usable(cpu[0]<=wall[1],f"{key}: exclusive CPU lower bound exceeds exclusive wall upper bound")
            durations[key]={"wall":wall,"thread_cpu":cpu,"outside_cpu":outside_cpu(wall,cpu)}
    disjoint["outside_constructor"]=remainder(wire,[inclusive["constructor"]])
    require(sum(v[0] for v in disjoint.values())<=wire[1] and sum(v[1] for v in disjoint.values())>=wire[0],
            "disjoint operation partition does not cover packet interval")
    widths=[v.after-v.before for pair in spans.values() for v in pair]
    row.update(tid=spans["constructor"][0].tid,endpoint_width_ns=[min(widths),max(widths)],
               structurally_absent=sorted(set(TREE)-set(spans)))
    return row


def analyse_block(rows, count):
    groups = defaultdict(dict)
    for row in rows:
        key = (row["mode"], row["probe"])
        require(key not in groups[row["group"]], "duplicate group cell")
        groups[row["group"]][key] = row
    require(len(groups)==count and all(set(cells)=={(m,p) for m in "AD" for p in (False,True)} for cells in groups.values()),
            "incomplete comparison quartet")
    comparisons = {}
    for enabled in (False,True):
        bounds = [diff(g["D",enabled]["wire_ns"],g["A",enabled]["wire_ns"]) for g in groups.values()]
        comparisons["on" if enabled else "off"] = to_ms(interval_median(bounds))
    stage_wire, stage_clocks = {}, {}
    for name in next(iter(groups.values()))["D",True]["inclusive_wire_ns"]:
        bounds = [diff(g["D",True]["inclusive_wire_ns"][name],g["A",True]["inclusive_wire_ns"].get(name,ZERO))
                  for g in groups.values()]
        stage_wire[name] = to_ms(interval_median(bounds))
    for name, kinds in next(iter(groups.values()))["D",True]["clocks_ns"].items():
        stage_clocks[name] = {}
        for kind in kinds:
            bounds = [diff(g["D",True]["clocks_ns"][name][kind],
                           g["A",True]["clocks_ns"].get(name,{}).get(kind,ZERO)) for g in groups.values()]
            stage_clocks[name][kind] = to_ms(interval_median(bounds))
    partition = {}
    for name in next(iter(groups.values()))["D",True]["disjoint_wire_ns"]:
        bounds = [diff(g["D",True]["disjoint_wire_ns"][name],g["A",True]["disjoint_wire_ns"].get(name,ZERO))
                  for g in groups.values()]
        partition[name] = to_ms(interval_median(bounds))
    interaction = diff(comparisons["on"],comparisons["off"])
    return {"quartets":count,"wire_D_minus_A_ms":comparisons,"interaction_ms":interaction,
            "max_abs_interaction_ms":max(map(abs,interaction)),"paired_inclusive_stage_ms":stage_wire,
            "paired_stage_clocks_ms":stage_clocks,"paired_disjoint_stage_ms":partition}


def infer(blocks, allowed):
    passing = []
    assessments = {}
    for name, block in blocks.items():
        wire = block["wire_D_minus_A_ms"]
        hi, lo = max(v[1] for v in wire.values()), min(v[0] for v in wire.values())
        stable = block["max_abs_interaction_ms"] < 10 and wire["off"][0] > 50 and lo > 0
        pieces = block["paired_disjoint_stage_ms"]
        eligible, scores = set(),{}
        for stage in sorted(allowed & set(pieces)):
            if not stable:
                continue
            biggest = max(sorted(set(pieces)-{stage}),key=lambda k:max(map(abs,pieces[k])))
            share = pieces[stage][0]/hi
            competitor = max(map(abs,pieces[biggest]))/lo
            scores[stage] = {"min_share":share,"largest_competitor":biggest,"max_competitor_share":competitor}
            if pieces[stage][0] >= 50 and share >= .75 and competitor < .25:
                eligible.add(stage)
        assessments[name] = {"wire_reproduced":wire["off"][0]>50,"trace_within_limit":block["max_abs_interaction_ms"]<10,
                             "qualifying_stages":sorted(eligible),"scores":scores}
        passing.append(eligible)
    intersection = set.intersection(*passing)
    stage = next(iter(intersection)) if len(intersection)==1 else None
    return {"decision":"identified" if stage else "inconclusive","stage":stage,"assessments":assessments}


def verify_inputs(reg):
    driver=fb.load("registered_hpke_driver",HERE/"host.py")
    previous=read(REFERENCE/"registration.json")
    require(reg["schema"]==1 and type(reg["preflight"]) is bool and reg["prior_constructor_sha256"]==source_report(),
            "wrong schema or original 02-09 evidence")
    for k in ("base_sha256","vcpus","ram_mib","external_nic","mtu","tun","inner_name","outer_name","minimum_scratch_bytes",
              "strict","peer_pin","sizes","poll_interval_ms","materials","modes","probe"):
        require(reg[k]==previous[k],f"changed clean-link input: {k}")
    instrument=HERE/"instrument"
    build=read(instrument/"build.json")
    parent=previous["builds"]["candidate"]
    require(digest(prior.HERE/"instrument/build.json")==PARENT_BUILD and reg["build_receipt_sha256"]==digest(instrument/"build.json")==BUILD_SHA
            and reg["builds"]=={"main":build,"candidate":build}
            and build["parent_core_sha256"]==PARENT_CORE and build["parent_manifest_sha256"]==PARENT_BUILD
            and all(build[k]==parent[k] for k in ("source","target","profile","boringssl","features","cargo_lock_sha256"))
            and build["locked"] is True and build["offline"] is True and build["executables"]["easytier-cli"]==old.budget.CLI
            and build["executables"]["easytier-core"]==CORE_SHA,
            "changed diagnostic ELF lineage, features, lock or SDK")
    helper=build["clock_calibration"]["sha256"]
    sources=("build.py","make-builder.py","prepare.py","rustls.patch","client.patch","native-clock.rs","clock-calibration.rs")
    require(build["instrument_sources_sha256"]=={k:digest(instrument/k) for k in sources}
            and build["builder_sha256"]==digest(instrument/"build.py")
            and build["clock_calibration"]["source_sha256"]==digest(instrument/"clock-calibration.rs")
            and build["clock_calibration"]["native_clock_sha256"]==digest(instrument/"native-clock.rs")
            and build["clock_calibration"]["counts"]=={"fast":128,"compute":8,"sleep":8}
            and build["clock_calibration"]["arguments"]==[] and build["clock_calibration"]["requested_ns"]==100_000_000
            and {n:v["parent"] for n,v in build["tls_constructor_probe"]["stages"].items()}==TREE
            and build["tls_constructor_probe"]["ech_off_stages"]==list(prior.STRICT)
            and build["rustls_override"]["original_crate_sha256"]==parent["rustls_override"]["original_crate_sha256"],
            "instrumentation, stage source or shared native calibrator differs from receipt")
    files={"Cargo.lock.parent":build["cargo_lock_parent_sha256"],"Cargo.lock.instrument":build["cargo_lock_sha256"],
           "Cargo.lock.diff":build["cargo_lock_diff_sha256"],"build-command.json":build["build_command_sha256"],
           "clock-calibration-command.json":build["clock_calibration"]["command_sha256"],"cargo-tree.txt":build["cargo_tree_sha256"]}
    require(all(digest(instrument/name)==expected for name,expected in files.items())
            and files["Cargo.lock.parent"]==files["Cargo.lock.instrument"]==parent["cargo_lock_sha256"]
            and not (instrument/"Cargo.lock.diff").read_bytes(), "changed build or calibration command, or unexpected lockfile change")
    argv=read(instrument/"build-command.json")["argv"]
    helper_argv=read(instrument/"clock-calibration-command.json")["argv"]
    graph=(instrument/"cargo-tree.txt").read_text()
    require(all(package in graph for package in ("tokio-rustls v0.26.5","rustls v0.23.46","aws-lc-rs v1.18.1",
                                                 "aws-lc-sys v0.45.0")), "actual core graph lacks the pinned TLS/HPKE dependencies")
    require(argv[:2]==["cargo","build"] and all(flag in argv for flag in ("--release","--locked","--offline"))
            and "--no-default-features" not in argv and ["default",*argv[argv.index("--features")+1].split(",")]==build["features"]
            and argv[argv.index("--bin")+1]=="easytier-core" and argv[argv.index("--target")+1]==build["target"]
            and helper_argv[0]=="rustc" and helper_argv[helper_argv.index("--target")+1]==build["target"]
            and any("target-feature=+crt-static"==flag for flag in helper_argv),"changed core or helper compilation")
    require(helper==HELPER_SHA and reg["guest_scripts_sha256"]=={**{k:digest(p) for k,p in driver.SOURCES.items()},
                                                             "clock-calibration":helper}
            and reg["host_scripts_sha256"]=={k:digest(p) for k,p in driver.HOST.items()},"changed guest/helper/host sources")
    probe=reg["hpke_probe"]
    require(probe["stage_parents"]==TREE and probe["marker"]==PREFIX+"=stage" and probe["helper"]=="clock-calibration"
            and probe["environment"]=="EASYTIER_LAB_WSS_TLS_CONSTRUCTOR_PROBE" and probe["enabled"]=="on"
            and probe["disabled"] is None and probe["helper_sha256"]==helper and probe["clock"]=="CLOCK_MONOTONIC"
            and probe["cpu_clock"]=="CLOCK_THREAD_CPUTIME_ID", "changed HPKE clock or stage contract")
    clock={"fast_pairs_per_phase":128,"compute_per_phase":8,"sleep_per_phase":8,"control_interval_ns":100_000_000,
           "resolution_multiplier":2,"max_tolerance_ns_exclusive":MS,"compute_min_median_cpu_share_lower":.90,
           "sleep_max_median_cpu_share_upper":.10,"phases":["before","after"]}
    rules={"pilot_groups":4,"groups_per_block":8,"min_untraced_paired_gap_ms_exclusive":50,
           "max_absolute_trace_interaction_ms_exclusive":10,"min_stage_excess_ms":50,"min_explained_share":.75,
           "max_disjoint_competitor_share_exclusive":.25}
    require(reg["clock_rules"]==driver.CLOCK_RULES and reg["analysis_rules"]==driver.RULES
            and all(reg["clock_rules"][k]==v for k,v in clock.items()) and all(reg["analysis_rules"][k]==v for k,v in rules.items()),
            "changed registered clock or attribution criteria")
    pilot=reg["preflight"]
    require(reg["seeds"]==({"block1":2026120420} if pilot else {"block1":2026120418,"block2":2026120419})
            and set(reg["schedule"])==set(reg["seeds"]),"wrong preregistered VM blocks")
    multiplicity=1 if pilot else 2
    for block,slots in reg["schedule"].items():
        require(slots==driver.schedule(block,pilot) and len({s["id"] for s in slots})==16*multiplicity,
                "changed preregistered slots")
        positions=Counter((s["mode"],s["probe"],s["position"]) for s in slots)
        neighbors=Counter(((a["mode"],a["probe"]),(b["mode"],b["probe"])) for a,b in zip(slots,slots[1:]) if a["group"]==b["group"])
        require(len(positions)==16 and set(positions.values())=={multiplicity}
                and len(neighbors)==12 and set(neighbors.values())=={multiplicity}
                and all(left!=right for left,right in neighbors),"unbalanced group positions or adjacent conditions")


def verified_run(root, floor):
    reg=read(root/"registration.json")
    verify_inputs(reg)
    reg_hash=digest(root/"registration.json")
    pilot=reg["preflight"]
    raw_rows,reports,boot_ids,qualities,accepted,failures={},{},{},{},{},[]
    tls_suites,ech_suites=set(),set()
    delivered_wire={}
    with old.budget.evidence_directory(root) as raw:
        manifest=read(raw/"manifest.json")
        old.budget.verify_files(raw,manifest["sha256"])
        require(manifest["registration_sha256"]==reg_hash==digest(raw/"registration.json"),"archived registration changed")
        for block,slots in reg["schedule"].items():
            path=raw/block/"evidence"
            boot_ids[block]=fb.diag.verify_meta(path,reg,block,reg_hash)
            fb.diag.verify_storage(path,reg)
            fb.diag.verify_public(path,reg["materials"][block])
            suites=public_suites(path)
            require({s["id"] for s in slots}=={p.name for p in (path/"slots").iterdir()},"missing or extra archived slot")
            try:
                quality=calibration(path,reg["hpke_probe"]["helper_sha256"],floor)
            except prior.UnusableObservation as exc:
                quality={"tolerance_ns":None,"diagnostic":str(exc)}
                failures.append({"block":block,"stage":"calibration","reason":str(exc)})
            qualities[block]=quality
            accepted[block]=[]
            raw_rows[block]=rows=[]
            orders={}
            raw_pairs=defaultdict(dict)
            for slot in slots:
                folder=path/"slots"/slot["id"]
                raw_row=read(folder/"row.json")
                require(all(raw_row.get(k)==v for k,v in slot.items()) and type(raw_row["ok"]) is bool,
                        "attempt differs from its registered slot")
                if not raw_row["ok"]:
                    reason=raw_row.get("error")
                    if not reason and raw_row.get("stage")=="overlay-admission" and raw_row.get("tunnels")==[]:
                        reason="overlay admission did not complete"
                    require(reason and raw_row.get("stage")!="complete","missing reason for unsuccessful attempt")
                    failures.append({"slot":slot["id"],"stage":raw_row.get("stage"),"reason":reason})
                    continue
                connected=old.connection(folder,slot,reg)
                accepted[block].append(slot["id"])
                sample=connected[0]
                tls_suites.add(sample["tls"]["cipher_suite"])
                raw_pairs[slot["group"]][slot["mode"],slot["probe"]]=sample["stages"][old.WIRE]
                require(orders.setdefault(slot["group"],sample["dns_order"])==sample["dns_order"],
                        "DNS order changed within a quartet")
                if quality["tolerance_ns"] is None:
                    continue
                try:
                    record=slot_result(slot,connected,suites,quality["applied_tolerance_ns"],quality["windows_ns"])
                except prior.UnusableObservation as exc:
                    failures.append({"slot":slot["id"],"stage":"measurement","reason":str(exc)})
                    continue
                if record["suite"] is not None:
                    ech_suites.add(record["suite"])
                rows.append(record)
            delivered_wire[block]={}
            for enabled in (False,True):
                pairs=[diff(cells["D",enabled],cells["A",enabled]) for cells in raw_pairs.values()
                       if ("A",enabled) in cells and ("D",enabled) in cells]
                delivered_wire[block]["on" if enabled else "off"]={
                    "pairs":len(pairs),"median_D_minus_A_ms":interval_median(pairs) if pairs else None}
            complete=Counter(r["group"] for r in rows)
            valid_groups=sorted(k for k,n in complete.items() if n==4)
            if valid_groups:
                reports[block]=analyse_block([r for r in rows if r["group"] in valid_groups],len(valid_groups))
                reports[block]["groups_used"]=valid_groups
                reports[block]["all_registered"]=len(rows)==len(slots)
    older=[read(REFERENCE/"result.json"),read(REFERENCE/"pilot/result.json")]
    old_boots={v for result in older for v in result["boot_ids"].values()}
    require(len(set(boot_ids.values()))==len(boot_ids) and old_boots.isdisjoint(boot_ids.values()),
            "diagnostic block reused a historical VM")
    require(len(ech_suites)<=1 and len(tls_suites)<=1,"negotiated TLS/HPKE suites varied across slots")
    return reg,{"registered_slots":sum(len(s) for s in reg["schedule"].values()),"slots_verified":sum(map(len,raw_rows.values())),
                "slots_delivered":sum(map(len,accepted.values())),"verified_deliveries":accepted,"failures":failures,
                "calibration":qualities,"blocks":reports,"boot_ids":boot_ids,"observations":raw_rows,"reference":source_report(),
                "independent_delivery_wire":delivered_wire,
                "registration_sha256":reg_hash,"archive_sha256":digest(root/"raw.tar.gz"),"build_receipt_sha256":reg["build_receipt_sha256"],
                "core_sha256":reg["builds"]["candidate"]["executables"]["easytier-core"],
                "helper_sha256":reg["hpke_probe"]["helper_sha256"],"hpke_suites":sorted(ech_suites)}


def pilot_result(root):
    reg,data=verified_run(root,0)
    require(reg["preflight"] and reg["pilot"] is None,"expected separate pilot")
    reasons=[x["reason"] for x in data["failures"]]
    if data["slots_verified"]!=16:
        reasons.append("not all 16 pilot timings are usable")
    elif data["blocks"]["block1"]["max_abs_interaction_ms"]>=10:
        reasons.append("pilot trace interaction reaches ten milliseconds")
    return {**data,"decision":"inconclusive" if reasons else "eligible","eligible":not reasons,"stage":None,
            "tolerance_ns":data["calibration"]["block1"]["tolerance_ns"],"reasons":reasons}


def verify_archive(root):
    root=Path(root)
    if (root/"registration.json").exists() and read(root/"registration.json").get("preflight") is True:
        return pilot_result(root)
    folder=root/"pilot"
    pilot=pilot_result(folder)
    require(json.loads(json.dumps(pilot))==read(folder/"result.json"),"pilot result does not reproduce")
    receipt={"registration_sha256":pilot["registration_sha256"],"archive_sha256":pilot["archive_sha256"],
             "result_sha256":digest(folder/"result.json"),"tolerance_ns":pilot["tolerance_ns"]}
    if not pilot["eligible"]:
        require(not (root/"raw.tar.gz").exists() and not (root/"registration.json").exists(),"main registered after failed pilot")
        return {"decision":"inconclusive","stage":None,"main":"not_run","pilot":receipt,"reference":source_report(),
                "registered_slots":0,"slots_verified":0,"slots_delivered":0,"reasons":pilot["reasons"],"fix_target":None}
    reg,data=verified_run(root,pilot["tolerance_ns"])
    require(reg["preflight"] is False and receipt==reg["pilot"] and set(pilot["boot_ids"].values()).isdisjoint(data["boot_ids"].values()),
            "main registration is not tied to the verified pilot or reused a VM")
    if data["slots_verified"]!=64:
        return {**data,"decision":"inconclusive","stage":None,"main":"incomplete","pilot":receipt,"fix_target":None,
                "reason":"At least one registered observation was unavailable. Partial quartet summaries are descriptive only."}
    finding=infer(data["blocks"],TARGETS)
    stage=finding["stage"]
    operation=OPERATIONS.get(stage, f"{stage.removesuffix('_own')} outside its measured child operations" if stage else None)
    return {**data,**finding,"main":"completed","pilot":receipt,"fix_target":None,"measured_operation":operation,
            "interpretation":"These intervals measure specific calls or their explicitly disjoint remainder. Their timings do not separate provider initialization, randomness acquisition, or other internal work."}


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive",type=Path)
    parser.add_argument("--write-result",action="store_true")
    args=parser.parse_args()
    result=verify_archive(args.archive)
    dest=args.archive/"result.json"
    if args.write_result:
        old.budget.cost.write(dest,result)
    elif dest.exists():
        require(json.loads(json.dumps(result))==read(dest),"published result differs from the verified guest evidence")
    print(json.dumps(result,sort_keys=True,indent=2))
