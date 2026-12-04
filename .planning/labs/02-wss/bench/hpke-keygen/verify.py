#!/usr/bin/env python3
"""Verify the independently registered isolated first-key and nested RAND_bytes measurements."""
import argparse
from collections import Counter, defaultdict
import difflib
from functools import lru_cache
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import re

HERE=Path(__file__).resolve().parent
WSS=HERE.parents[1]
REFERENCE=WSS/"evidence/hpke-setup"
spec=spec_from_file_location("published_hpke_setup",HERE.parent/"hpke-setup/verify.py")
hpke=module_from_spec(spec)
spec.loader.exec_module(hpke)
read,digest,require,usable=hpke.read,hpke.digest,hpke.require,hpke.usable
budget=hpke.old.budget
InvalidSample=hpke.prior.UnusableObservation
REF={"registration.json":"9302271369bfd26e467f917e2f1dcb2a1c2ac63f77e14eedaa9758c161ebcc51",
     "raw.tar.gz":"0ffe48a643d8f0e7be40b38d8c3c1d974bfd7cd4ca5ffb5d24ee47d65d3b6b2f",
     "result.json":"0f6cc7b61f9305b0d3d49ad92c174cad1d62c20933e0d18e13c8a6a1806bf93f"}
KINDS=("wall","thread_cpu","outside_cpu")
BUILD_SHA="488f6f5a9ac02302f99013158016507597ae362209cfe66043726ac32f133f96"
UTILITY_SHA="aeee72fbf6ef6611ef09dd30b5d7df3ab638e9697cb0371ea798ed90226ff86a"


@lru_cache(maxsize=1)
def source_report():
    result=hpke.verify_archive(REFERENCE)
    require(json.loads(json.dumps(result))==read(REFERENCE/"result.json")
            and all(digest(REFERENCE/k)==v for k,v in REF.items())
            and result["decision"]=="identified" and result["stage"]=="keygen" and result["slots_verified"]==64
            and result["hpke_suites"]==[(32,1,1)],"original WSS/HPKE archive, suite or measured stage changed")
    return REF.copy()


def native(raw,pid,tid):
    require(raw.get("pid")==pid,"snapshot PID differs from the exec identity")
    point=hpke.endpoint({k:v for k,v in raw.items() if k!="pid"})
    usable(point.tid==tid,"different TID inside fresh process")
    return point


def ordered(a,b):
    return a.tid==b.tid and a.after<=b.before and a.cpu<=b.cpu


def residual(parent,child):
    wall=hpke.remainder(parent["wall"],[child["wall"]])
    cpu=hpke.remainder(parent["thread_cpu"],[child["thread_cpu"]])
    usable(cpu[0]<=wall[1],"residual CPU lower bound exceeds wall upper bound")
    for kind,bounds in (("wall",wall),("thread_cpu",cpu)):
        require(bounds[0]+child[kind][0]<=parent[kind][1] and bounds[1]+child[kind][1]>=parent[kind][0],
                "nested RNG and residual do not cover the raw key call")
    return {"wall":wall,"thread_cpu":cpu,"outside_cpu":hpke.outside_cpu(wall,cpu)}


def first_minus_later(calls):
    require(len(calls)==8,"wrong number of key calls")
    stages=calls[0]
    require(all(set(row)==set(stages) for row in calls),"inconsistent measured operations across calls")
    return {stage:{kind:hpke.diff(calls[0][stage][kind],hpke.interval_median(row[stage][kind] for row in calls[1:]))
                   for kind in KINDS} for stage in stages}


def median_stats(values):
    samples=list(values)
    return {kind:hpke.to_ms(hpke.interval_median(v[kind] for v in samples)) for kind in KINDS}


def differences(left,right):
    return {k:hpke.diff(left[k],right[k]) for k in KINDS}


def analyse_block(rows):
    groups=defaultdict(dict)
    for row in rows:
        key=(row["mode"],row["probe"])
        require(key not in groups[row["group"]],"duplicate process in one group")
        groups[row["group"]][key]=row
    valid=[g for g in groups.values() if set(g)=={(s,p) for s in "KR" for p in (False,True)}]
    if not valid:
        return {"quartets":0,"valid_processes":len(rows)}
    by_condition={}
    for mode in "KR":
        for enabled in (False,True):
            selection=[g[mode,enabled] for g in valid]
            stages=("keygen","rand_bytes","residual") if enabled else ("keygen",)
            by_condition[mode+("_on" if enabled else "_off")]={
                "excess_ms":{s:median_stats(r["excess_ns"][s] for r in selection) for s in stages},
                "calls_2_to_8_within_process_medians_ms":{
                    s:median_stats({kind:hpke.interval_median(call[s][kind] for call in r["calls_ns"][1:]) for kind in KINDS}
                                   for r in selection) for s in stages},
                "key_calls_ms":[{s:median_stats(r["calls_ns"][i][s] for r in selection) for s in stages} for i in range(8)],
                "control_action_ms":median_stats(r["control_ns"] for r in selection),
                "total_to_first_ms":median_stats(r["total_ns"] for r in selection)}
    interaction=median_stats(differences(g["K",True]["excess_ns"]["keygen"],g["K",False]["excess_ns"]["keygen"]) for g in valid)
    transfers={}
    for enabled in (False,True):
        population=[(g["K",enabled],g["R",enabled]) for g in valid]
        transfers["on" if enabled else "off"]={
            "key_K_minus_R_ms":median_stats(differences(k["calls_ns"][0]["keygen"],r["calls_ns"][0]["keygen"]) for k,r in population),
            "action_R_minus_K_ms":median_stats(differences(r["control_ns"],k["control_ns"]) for k,r in population),
            "total_R_minus_K_ms":median_stats(differences(r["total_ns"],k["total_ns"]) for k,r in population)}
    return {"quartets":len(valid),"valid_processes":len(rows),"conditions":by_condition,
            "K_trace_interaction_ms":interaction,"R_control":transfers}


def magnitude(interval):
    return max(map(abs,interval))


def assess(report):
    modes=report["conditions"]
    off=modes["K_off"]["excess_ms"]["keygen"]["wall"]
    measured=modes["K_on"]["excess_ms"]
    on=measured["keygen"]["wall"]
    rng=measured["rand_bytes"]["wall"]
    residual_ms=measured["residual"]["wall"]
    observer=magnitude(report["K_trace_interaction_ms"]["wall"])
    low,high=min(off[0],on[0]),max(off[1],on[1])
    cold=off[0]>50 and observer<10
    share=rng[0]/high if high>0 else None
    remainder_share=magnitude(residual_ms)/low if low>0 else None
    direct=cold and rng[0]>=50 and share is not None and share>=.75 and remainder_share is not None and remainder_share<.25
    transfer={p:(v["key_K_minus_R_ms"]["wall"][0]>=50 and v["action_R_minus_K_ms"]["wall"][0]>=50
                 and magnitude(v["total_R_minus_K_ms"]["wall"])<10) for p,v in report["R_control"].items()}
    return {"first_call_reproduced":cold,"direct_rng_qualifies":direct,"transfer_by_probe":transfer,
            "transfer_qualifies":all(transfer.values()),"K_off_excess_ms":off,"K_on_excess_ms":on,
            "K_trace_abs_upper_ms":observer,"direct_rng_excess_ms":rng,"residual_excess_ms":residual_ms,
            "min_rng_share":share,"max_residual_share":remainder_share}


def precedes(a,b):
    return a==b or ordered(a,b)


def verify_measurements(slot,raw,pid,delta):
    require(set(raw)=={"schema","slot_id","mode","probe","pid","tid","start_gate","startup_boundary","t0","t1","control","keygen","complete","error"}
            and raw["schema"]==1 and raw["slot_id"]==slot["id"] and raw["mode"]==slot["mode"] and raw["pid"]==pid
            and raw["start_gate"]=="stdin" and raw["startup_boundary"]=="post_exec_main_no_crypto_before_t0;pre_main_unobserved"
            and raw["probe"]==("on" if slot["probe"] else "off"),
            "wrong slot, process, mode or start gate in helper output")
    usable(raw["complete"] is True and raw["error"] is None, f"diagnostic reported an incomplete run: {raw['error']}")
    tid=raw["tid"]
    usable(tid==pid, "measured TID is not the isolated helper's main thread")
    def point(sample):
        return native(sample,pid,tid)
    def pair(record):
        a,b=point(record["start"]),point(record["end"])
        return a,b,hpke.metrics(a,b,delta)
    total_start,total_end=point(raw["t0"]),point(raw["t1"])
    total=hpke.metrics(total_start,total_end,delta)
    ctrl=raw["control"]
    require(set(ctrl)=={"kind","len","success","start","end"} and
            (ctrl["kind"],ctrl["len"])==(("noop",0) if slot["mode"]=="K" else ("rand_fill",32)), "wrong control action or byte count")
    usable(ctrl["success"] is True,"control action failed")
    a,b,control=pair(ctrl)
    require(precedes(total_start,a) and precedes(b,total_end),"control action outside the full time-to-first-key interval")
    calls=raw["keygen"]
    usable(len(calls)==8,"missing key generation attempts")
    previous=b
    stats=[]
    for i,call in enumerate(calls,1):
        require(set(call)=={"index","success","start","end","rng"} and call["index"]==i,
                "unexpected call number, payload, or duplicate call")
        usable(call["success"] is True,f"key {i} generation failed")
        c,d,whole=pair(call)
        require(precedes(previous,c), "overlapping or reordered successive key or control calls")
        if i==1:
            require(d==total_end,"total does not end at the first key's return")
        if i==2:
            require(precedes(total_end,c),"full time-to-first-key includes another key")
        previous=d
        one={"keygen":whole}
        child=call["rng"]
        if slot["probe"]:
            usable(child is not None, f"call {i} has no nested RAND_bytes interval")
            require(set(child)=={"calls","len","result","start","end"} and child["calls"]==1 and child["len"]==32
                    and type(child["result"]) is int and child["result"]==1,"wrong nested RAND_bytes count, length or return status")
            e,f,rng=pair(child)
            require(ordered(c,e) and ordered(f,d),"nested RAND_bytes lies outside its key call")
            one.update(rand_bytes=rng,residual=residual(whole,rng))
        else:
            require(child is None,"disabled inner probe reported RNG data")
        stats.append(one)
    return {**slot,"pid":pid,"tid":tid,"control_ns":control,"total_ns":total,"calls_ns":stats,
            "excess_ns":first_minus_later(stats),"start_ns":total_start.before,"last_end_ns":previous.after}


def verify_build(instrument,build):
    parent=read(hpke.HERE/"instrument/build.json")
    sources=("build.py","prepare.py","main.rs","native-clock.rs","rng.patch","profile-audit.py")
    artifacts=("Cargo.lock.parent","Cargo.lock.instrument","Cargo.lock.diff","graph-delta.json","cargo-tree.txt",
               "features.json","provider-source.json","build-command.json","provider-build-output.txt","profile-audit.json",
               "parent-provider-build-output.txt")
    require(build["schema"]==1 and build["locked"] is True and build["offline"] is True and build["target"]==parent["target"]
            and build["parent_manifest_sha256"]==hpke.BUILD_SHA and build["clock_calibration"]==parent["clock_calibration"]
            and build["rustc"]==parent["rustc"] and build["cargo"]==parent["cargo"]
            and build["native_clock_sha256"]==parent["clock_calibration"]["native_clock_sha256"]==digest(instrument/"native-clock.rs")
            and build["instrument_sources_sha256"]=={k:digest(instrument/k) for k in sources}
            and build["public_artifacts_sha256"]=={k:digest(instrument/k) for k in artifacts}
            and build["cargo_toml_sha256"]==digest(instrument/"Cargo.toml"),
            "changed helper sources, lockfiles, build commands, provider provenance or clock source")
    require(build["profile"]=={"panic":"abort","lto":True,"codegen_units":1,"opt_level":3,"strip":True}
            and build["interface"]["calls"]==8 and build["interface"]["rng_len"]==32
            and build["interface"]["same_elf_switch"] is True,"changed release profile or measurement interface")
    static=read(instrument/"verification.json")
    require(static["manifest_sha256"]==digest(instrument/"build.json")==BUILD_SHA and
            static["binary_sha256"]==build["executables"]["hpke-keygen"]==UTILITY_SHA
            and static["elf_machine"]==183 and static["elf_class"]==64 and static["release_build_completed"] is True
            and static["pt_interp_count"]==0 and static["dt_needed_count"]==0 and static["static_linked"] is True
            and static["native_rng_hooks_linked"] is True and static["source_unchanged_after_compile"] is True
            and static["native_clock_sha256"]==build["native_clock_sha256"] and static["calibrator_sha256"]==hpke.HELPER_SHA,
            "wrong exact static ARM64 utility, linked RNG hooks, or post-build verification")
    require(digest(instrument/"Cargo.lock.parent")==parent["cargo_lock_sha256"],"wrong parent dependency lock")
    expected_diff="".join(difflib.unified_diff((instrument/"Cargo.lock.parent").read_text().splitlines(True),
                    (instrument/"Cargo.lock.instrument").read_text().splitlines(True),fromfile="02-11",tofile="helper"))
    require((instrument/"Cargo.lock.diff").read_text()==expected_diff,"published dependency diff is not the actual lockfile difference")
    def packages(name):
        found={}
        for item in (instrument/name).read_text().split("[[package]]")[1:]:
            fields=dict(re.findall(r'^(name|version|source|checksum) = "([^"]+)"$',item,flags=re.MULTILINE))
            key=fields.pop("name"),fields.pop("version")
            require(key not in found,"duplicate package in archived lockfile")
            found[key]=fields
        return found
    original=packages("Cargo.lock.parent")
    selected=packages("Cargo.lock.instrument")
    crate=("aws-lc-sys","0.45.0")
    require(("aws-lc-rs","1.18.1") in selected and ("hpke-keygen-lab","0.1.0") in selected and crate in selected and selected[crate]=={}
            and set(selected)-{("hpke-keygen-lab","0.1.0")}<=set(original)
            and all(original[k]==info for k,info in selected.items() if k not in (crate,("hpke-keygen-lab","0.1.0"))),
            "helper's provider version, sources or selected dependencies differ")
    delta=read(instrument/"graph-delta.json")
    require(delta["new_root"]==["hpke-keygen-lab","0.1.0"] and delta["only_source_override"]==list(crate)
            and delta["all_selected_versions_unchanged"] is True
            and {tuple(p) for p in delta["selected_parent_packages"]}==set(selected)-{("hpke-keygen-lab","0.1.0")},
            "unaccounted helper dependency change")
    provider=read(instrument/"provider-source.json")
    name="aws-lc/crypto/fipsmodule/curve25519/curve25519.c"
    require(provider["original_crate_sha256"]==original[crate]["checksum"] and provider["only_modified_file"]==name
            and provider["original_file_sha256"]==provider["original_files"][name]!=provider["patched_file_sha256"]
            and provider["rng_policy_changed"] is False,"changed archived AWS-LC C source or unverified RAND wrapper")
    features=read(instrument/"features.json")
    require(set(features)=={"aws-lc-sys","aws-lc-rs"} and features["aws-lc-sys"]["features"]==["prebuilt-nasm"]
            and features["aws-lc-rs"]["features"]==["aws-lc-sys","prebuilt-nasm"],
            "changed provider features")
    audit=read(instrument/"profile-audit.json")
    parent_units=audit["effective_rust_units"]["parent"]
    helper_units=audit["effective_rust_units"]["helper"]
    require(set(parent_units)=={"aws-lc-rs@1.18.1","aws-lc-sys@0.45.0"} and parent_units==helper_units
            and all(unit["platform"]==build["target"] and unit["profile"] and unit["mode"]=="build"
                    for unit in parent_units.values()),"actual Cargo provider compilation units differ")
    native_profile=audit["native"]
    require(native_profile["parent_values"]==native_profile["helper_values"]
            and native_profile["helper_output_sha256"]==digest(instrument/"provider-build-output.txt")
            and native_profile["parent_output_sha256"]==digest(instrument/"parent-provider-build-output.txt"),
            "actual native provider compilation settings or build outputs differ")
    tree=(instrument/"cargo-tree.txt").read_text()
    require("aws-lc-sys v0.45.0" in tree and "aws-lc-rs v1.18.1" in tree and "hpke-keygen-lab v0.1.0" in tree,
            "provider missing from actual helper dependency graph")
    command=read(instrument/"build-command.json")
    argv=command["argv"]
    require(argv[:2]==["cargo","build"] and all(flag in argv for flag in ("--locked","--offline","--release"))
            and argv[argv.index("--target")+1]==build["target"] and Path(command["environment"]["CARGO_HOME"]).name=="cargo-home"
            and {argv[i+1] for i,a in enumerate(argv) if a=="--config"}==set(build["cargo_configs_sha256"]),
            "diagnostic build command differs from locked offline registration")


def verify_inputs(reg):
    driver=hpke.fb.load("keygen_registered_inputs",HERE/"host.py")
    previous=read(REFERENCE/"registration.json")
    require(reg["schema"]==1 and type(reg["preflight"]) is bool and reg["prior_hpke_setup_sha256"]==source_report()
            and all(reg[k]==previous[k] for k in ("vcpus","ram_mib","base_sha256","clock_rules"))
            and reg["external_nic"] is False and reg["accelerator"]=="hvf","wrong source experiment, clock rules or VM configuration")
    require(reg["host_scripts_sha256"]=={k:digest(f) for k,f in driver.HOST.items()}
            and reg["guest_scripts_sha256"]=={k:digest(f) for k,f in driver.SOURCES.items()},"registered host or guest scripts changed")
    require(reg["start_gate"]=={"type":"stdin","byte":"G","release":"after parent /proc exec, cmdline, TIDs, start-time proof"},
            "changed premeasurement gate")
    expected={"pilot_groups":4,"groups_per_block":8,"calls_per_process":8,"control_bytes":32,
              "min_untraced_excess_ms_exclusive":50,"max_trace_interaction_ms_exclusive":10,
              "min_rng_excess_ms":50,"min_rng_share":.75,"max_residual_share_exclusive":.25,
              "min_control_shift_ms":50,"max_total_time_change_ms_exclusive":10}
    require(reg["analysis_rules"]==driver.RULES and all(reg["analysis_rules"].get(k)==n for k,n in expected.items()),
            "altered registered statistical criteria")
    instrument=HERE/"instrument"
    build=read(instrument/"build.json")
    require(reg["build"]==build and reg["build_receipt_sha256"]==digest(instrument/"build.json")
            and reg["executables"]=={"hpke-keygen":build["executables"]["hpke-keygen"],"clock-calibration":hpke.HELPER_SHA},
            "changed binary or build receipt")
    verify_build(instrument,build)
    pilot=reg["preflight"]
    seeds={"block1":2026120423} if pilot else {"block1":2026120421,"block2":2026120422}
    require(reg["seeds"]==seeds and set(reg["schedule"])==set(seeds),"changed VM blocks")
    multiplicity=1 if pilot else 2
    for block,slots in reg["schedule"].items():
        require(slots==driver.schedule(block,pilot) and len({s["id"] for s in slots})==16*multiplicity,
                "changed registered process order")
        positions=Counter((s["mode"],s["probe"],s["position"]) for s in slots)
        neighbors=Counter(((a["mode"],a["probe"]),(b["mode"],b["probe"])) for a,b in zip(slots,slots[1:]) if a["group"]==b["group"])
        require(len(positions)==16 and set(positions.values())=={multiplicity} and len(neighbors)==12
                and set(neighbors.values())=={multiplicity} and all(a!=b for a,b in neighbors),
                "unbalanced Latin positions or within-quartet adjacency")


def verify_process(folder,slot,meta,delta,windows):
    proc=read(folder/"process.json")
    require(all(proc.get(k)==v for k,v in slot.items()) and proc["boot_id"]==meta["boot_id"]
            and proc["launch_id"]==meta["boot_id"]+"/"+slot["id"],"process does not match registered attempt")
    require({p.name for p in folder.iterdir()}=={"process.json","stdout.json","stderr.log"}
            and proc["output"]=="stdout.json" and proc["stderr"]=="stderr.log" and digest(folder/"stdout.json")==proc["output_sha256"]
            and digest(folder/"stderr.log")==proc["stderr_sha256"],"process stream or file inventory changed")
    argv=proc["requested_argv"]
    require(len(argv)==8 and Path(argv[0]).is_absolute() and Path(argv[0]).name=="hpke-keygen" and
            argv[1:]==["--mode",slot["mode"],"--probe","on" if slot["probe"] else "off","--slot-id",slot["id"],"--wait-stdin"],
            "wrong registered process arguments")
    rc=proc["returncode"]
    require((rc is None or type(rc) is int) and proc["exit_code"]==(rc if rc is not None and rc>=0 else None)
            and proc["signal"]==(-rc if rc is not None and rc<0 else None) and type(proc["timeout"]) is bool,
            "process exit status or signal inconsistent")
    content=(folder/"stdout.json").read_bytes()
    try:
        raw=json.loads(content)
    except (ValueError,UnicodeDecodeError):
        raw=None
    complete=isinstance(raw,dict) and raw.get("complete") is True
    ok=not proc["errors"] and not proc["timeout"] and rc==0 and complete
    require(proc["native_complete"] is complete and proc["status"]==("complete" if ok else "unusable"),
            "guest process status disagrees with return status and stdout")
    if not ok:
        raise InvalidSample(f"unusable native process; rc={rc}, signal={proc['signal']}, timeout={proc['timeout']}, "
                            f"complete={complete}, errors={proc['errors']}, native_error={raw.get('error') if isinstance(raw,dict) else None}")
    pid=proc["pid"]
    require(type(pid) is int and pid>0 and pid!=meta["parent_pid"] and proc["task_tids"]==[pid]
            and proc["exe_sha256"]==meta["executables"]["hpke-keygen"] and proc["exe_path"]==argv[0]
            and proc["cmdline"]==argv and type(proc["proc_start_ticks"]) is int and proc["proc_start_ticks"]>0,
            "live native ELF, PID/TID, argv, or kernel process identity differs")
    require(0<proc["start_ns"]<=proc["proof_end_ns"]<=proc["gate_release_ns"]<=proc["end_ns"],"invalid exec proof or gate times")
    if delta is None:
        raise InvalidSample("block lacks usable independent clock calibration")
    require(windows["before"][1]<=proc["start_ns"] and proc["end_ns"]<=windows["after"][0],"exec outside its calibrated VM window")
    measured=verify_measurements(slot,raw,pid,delta)
    require(proc["gate_release_ns"]<=measured["start_ns"]<=measured["last_end_ns"]<=proc["end_ns"],
            "native measurement escaped the observed exec or began before start gate")
    return {**measured,"boot_id":meta["boot_id"],"launch_id":proc["launch_id"],"proc_start_ticks":proc["proc_start_ticks"]}


def verified_run(root,floor):
    reg=read(root/"registration.json")
    reg_hash=digest(root/"registration.json")
    verify_inputs(reg)
    boots,calibrations,reports,observations={},{},{},{}
    failed=[]
    with budget.evidence_directory(root) as raw:
        manifest=read(raw/"manifest.json")
        budget.verify_files(raw,manifest["sha256"])
        require(manifest["registration_sha256"]==reg_hash==digest(raw/"registration.json"),"archived registration changed")
        for block,slots in reg["schedule"].items():
            path=raw/block/"evidence"
            meta=read(path/"meta.json")
            boot=meta["boot_id"]
            require(meta["block"]==block and meta["registration_sha256"]==reg_hash and meta["machine"]=="aarch64"
                    and meta["initial_interfaces"]==["lo"] and meta["vcpus"]==reg["vcpus"] and meta["clk_tck"]>0
                    and meta["parent_pid"]>0 and meta["executables"]==reg["executables"]
                    and meta["guest_scripts_sha256"]==reg["guest_scripts_sha256"]
                    and re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}",boot),"changed VM identity, interfaces, ELF or guest scripts")
            boots[block]=boot
            require({p.name for p in (path/"slots").iterdir()}=={s["id"] for s in slots},"missing or additional raw process")
            try:
                quality=hpke.calibration(path,reg["executables"]["clock-calibration"],floor)
            except InvalidSample as exc:
                quality={"tolerance_ns":None,"diagnostic":str(exc)}
                failed.append({"block":block,"stage":"calibration","reason":str(exc)})
            calibrations[block]=quality
            seen=set()
            prev_end=0
            observations[block]=rows=[]
            for slot in slots:
                folder=path/"slots"/slot["id"]
                proc=read(folder/"process.json")
                require(prev_end<=proc["start_ns"]<=proc["end_ns"],"overlapping or rearranged registered process")
                prev_end=proc["end_ns"]
                if proc["pid"] and proc["proc_start_ticks"]:
                    identity=proc["pid"],proc["proc_start_ticks"]
                    require(identity not in seen,"kernel identity reused across fresh-process slots")
                    seen.add(identity)
                try:
                    rows.append(verify_process(folder,slot,meta,quality.get("applied_tolerance_ns"),quality.get("windows_ns")))
                except InvalidSample as exc:
                    failed.append({"block":block,"slot":slot["id"],"stage":"process or clocks","reason":str(exc)})
            reports[block]=analyse_block(rows)
    old_boots={b for file in ("result.json","pilot/result.json") for b in read(REFERENCE/file)["boot_ids"].values()}
    require(len(set(boots.values()))==len(boots) and old_boots.isdisjoint(boots.values()),"VM reused within or across experiments")
    count=sum(map(len,observations.values()))
    registered=sum(map(len,reg["schedule"].values()))
    return reg,{"registration_sha256":reg_hash,"archive_sha256":digest(root/"raw.tar.gz"),"build_receipt_sha256":reg["build_receipt_sha256"],
                "executables":reg["executables"],"source_02_11":source_report(),"registered_slots":registered,"registered_calls":8*registered,
                "slots_verified":count,"calls_verified":8*count,"boot_ids":boots,"calibration":calibrations,
                "observations":observations,"blocks":reports,"failures":failed}


def pilot_result(root):
    reg,data=verified_run(root,0)
    require(reg["preflight"] is True and reg["pilot"] is None,"expected a separately registered pilot")
    reasons=[x["reason"] for x in data["failures"]]
    if data["slots_verified"]!=16 or data["calls_verified"]!=128:
        reasons.append("the pilot requires sixteen complete eight-call processes")
    elif magnitude(data["blocks"]["block1"]["K_trace_interaction_ms"]["wall"])>=10:
        reasons.append("paired observer effect on cold-key excess reached ten milliseconds")
    return {**data,"decision":"inconclusive" if reasons else "eligible","eligible":not reasons,"stage":None,
            "tolerance_ns":data["calibration"]["block1"]["tolerance_ns"],"reasons":reasons}


def verify_archive(root):
    root=Path(root)
    if (root/"registration.json").exists() and read(root/"registration.json").get("preflight") is True:
        return pilot_result(root)
    pilot=pilot_result(root/"pilot")
    pilot_file=root/"pilot/result.json"
    require(json.loads(json.dumps(pilot))==read(pilot_file),"published pilot differs from observations")
    receipt={"registration_sha256":pilot["registration_sha256"],"archive_sha256":pilot["archive_sha256"],
             "result_sha256":digest(pilot_file),"tolerance_ns":pilot["tolerance_ns"]}
    if not pilot["eligible"]:
        require(not (root/"registration.json").exists() and not (root/"raw.tar.gz").exists(),"main registered after failed pilot")
        return {"decision":"inconclusive","stage":None,"main":"not_run","pilot":receipt,"reasons":pilot["reasons"],
                "source_02_11":source_report(),"registered_slots":0,"registered_calls":0,"slots_verified":0,"calls_verified":0,
                "first_call":"not_measured","direct_rng":"not_measured","prior_rng_control":"not_measured"}
    reg,data=verified_run(root,pilot["tolerance_ns"])
    require(reg["pilot"]==receipt and reg["preflight"] is False
            and set(pilot["boot_ids"].values()).isdisjoint(data["boot_ids"].values()),
            "main registration is not linked to the eligible independent pilot")
    if data["slots_verified"]!=64 or data["calls_verified"]!=512:
        return {**data,"decision":"inconclusive","stage":None,"main":"incomplete","pilot":receipt,
                "first_call":"inconclusive","direct_rng":"inconclusive","prior_rng_control":"inconclusive",
                "reasons":["not all 64 registered eight-call processes passed verification"]}
    scores={name:assess(block) for name,block in data["blocks"].items()}
    cold=all(s["first_call_reproduced"] for s in scores.values())
    direct=cold and all(s["direct_rng_qualifies"] for s in scores.values())
    moved=all(s["transfer_qualifies"] for s in scores.values())
    reasons={}
    for name,s in scores.items():
        limitations=[]
        if s["K_off_excess_ms"][0]<=50:
            limitations.append("untraced first-call excess lower bound did not exceed 50 ms")
        if s["K_trace_abs_upper_ms"]>=10:
            limitations.append("paired observer effect reached 10 ms")
        if s["direct_rng_excess_ms"][0]<50 or s["min_rng_share"] is None or s["min_rng_share"]<.75:
            limitations.append("nested RAND_bytes excess did not reach both the absolute minimum and the share minimum")
        if s["max_residual_share"] is None or s["max_residual_share"]>=.25:
            limitations.append("residual fraction did not fall below the registered upper limit")
        reasons[name]=limitations
    return {**data,"pilot":receipt,"main":"completed","decision":"identified" if direct else "inconclusive",
            "stage":"RAND_bytes in X25519_keypair" if direct else None,"assessments":scores,
            "direct_rng_limitations":reasons,
            "first_call":"reproduced" if cold else "not_reproduced","direct_rng":"identified" if direct else "inconclusive",
            "prior_rng_control":"transfer_observed" if moved else "transfer_not_demonstrated",
            "interpretation":"Cold refers to the first application-requested key generation after exec on one measured thread. "
                             "The nested interval brackets this RAND_bytes call with the laboratory hooks. The control action covers aws_lc_rs::rand::fill in R. "
                             "The full comparison includes that action from the same t0. Internal RNG work remains unresolved.",
            "time_budget_WSS":"not_measured"}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive",type=Path)
    parser.add_argument("--write-result",action="store_true")
    args=parser.parse_args()
    result=verify_archive(args.archive)
    path=args.archive/"result.json"
    if args.write_result:
        budget.cost.write(path,result)
    elif path.exists():
        require(read(path)==json.loads(json.dumps(result)),"published result differs from the verified archived observations")
    print(json.dumps(result,sort_keys=True,indent=2))


if __name__=="__main__":
    main()
