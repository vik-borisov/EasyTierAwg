#!/usr/bin/env python3
"""Recalculate the native TLS-constructor intervals from isolated WSS guest evidence."""
import argparse
from collections import Counter
import difflib
from functools import lru_cache
from importlib.util import module_from_spec, spec_from_file_location
import json
import math
from pathlib import Path
import re
from statistics import median

HERE = Path(__file__).resolve().parent
WSS = HERE.parents[1]
OLD = HERE.parent / "first-byte/client-probe"
REFERENCE = WSS / "evidence/first-byte/client-probe"
REFERENCE_HASHES = {
    "registration_sha256": "e505e4be06fb87d220ec75fdcdf7c198ef365d0a59b657102066debef8e11ec2",
    "archive_sha256": "3e90aca9dc0e9aeda9b6586ea934c09d09d0640a1b7f8ff68164c73cf58a7f7e",
    "result_sha256": "c3e90457f902953fcf17c1f70355bad48872cf7fc5c7729677c6afd58557bd77",
    "build_sha256": "cdf010bb290233a37aa04dd770875c2377519ab67cc51ea69825f724aeea0522",
}
spec = spec_from_file_location("verified_client_constructor", OLD / "verify.py")
old = module_from_spec(spec)
spec.loader.exec_module(old)
fb = old.fb
read, require, digest = old.read, old.require, old.digest
MS = 1_000_000
LIMIT_NS = 1_000_000
PARENTS = {"constructor": "root", "hello_input": "constructor", "initial_key_share": "constructor",
           "ech_state": "constructor", "hpke_setup": "ech_state", "emit_client_hello": "constructor",
           "ech_hello": "emit_client_hello", "hpke_seal": "ech_hello"}
STRICT = ("constructor", "hello_input", "initial_key_share", "emit_client_hello")
OPERATION = {
    "hello_input": "ClientHelloInput::new",
    "initial_key_share": "tls13::initial_key_share",
    "ech_state": "ech_config.state, including creation of the sender context",
    "hpke_setup": "config.suite.setup_sealer, including config.hpke_info and the public-key clone",
    "emit_client_hello": "emit_client_hello_for_retry, including construction of the ECH payload when enabled",
    "ech_hello": "ech_state.ech_hello, including sealing and preparation of its inputs",
    "hpke_seal": "self.sender.seal, including outer_hello.get_encoding",
}
RECORD = re.compile(r"wss_tls_constructor_probe=stage role=client local_addr=(\S+) peer_addr=(\S+) ech=([01]) "
                    r"stage=([a-z_]+) parent=([a-z_]+) seq=(\d+) depth=(\d+) clock=CLOCK_MONOTONIC "
                    r"cpu_clock=CLOCK_THREAD_CPUTIME_ID start_ns=(\d+) end_ns=(\d+) cpu_start_ns=(\d+) cpu_end_ns=(\d+) "
                    r"thread_start=(\d+) thread_end=(\d+) clock_valid=(true|false)")


class UnusableObservation(ValueError):
    """The guest recorded an attempted measurement which lacks usable timing."""


def usable(condition, reason):
    if not condition:
        raise UnusableObservation(reason)


@lru_cache(maxsize=1)
def source_report():
    actual = old.verify_archive(REFERENCE)
    require(json.loads(json.dumps(actual)) == read(REFERENCE / "result.json") and actual["slots_verified"] == 32
            and actual["decision"] == "identified" and actual["stage"] == "connect_constructor", "source result changed")
    receipt={"registration_sha256": actual["registration_sha256"], "archive_sha256": actual["archive_sha256"],
             "result_sha256": digest(REFERENCE / "result.json"), "build_sha256": digest(OLD / "build.json")}
    require(receipt==REFERENCE_HASHES,"historical 32-slot registration, archive, result or build changed")
    return receipt


def clock_quality(raw):
    require(raw["schema"] == 1 and raw["clock"] == "CLOCK_MONOTONIC" and raw["cpu_clock"] == "CLOCK_THREAD_CPUTIME_ID"
            and set(raw["phases"]) == {"before","after"}, "invalid calibration schema")
    wall_res, cpu_res, ticks = (raw[k] for k in ("clock_resolution_ns","cpu_resolution_ns","clk_tck"))
    require(all(type(n) is int and n > 0 for n in (wall_res, cpu_res, ticks)), "missing clock resolution or CLK_TCK")
    durations, windows, all_tids = [], {}, set()
    for phase in ("before","after"):
        samples = raw["phases"][phase]
        require(len(samples) == 128, "incomplete clock calibration")
        previous, previous_cpu = 0, 0
        for sample in samples:
            a, b = sample["start_ns"], sample["end_ns"]
            require(0 < a <= b and previous <= a, "reordered calibration timestamps")
            require(0 < sample["cpu_start_ns"] <= sample["cpu_end_ns"] and previous_cpu <= sample["cpu_start_ns"],
                    "invalid thread clock calibration")
            usable(0 < sample["thread_start"] == sample["thread_end"],"calibration crossed threads")
            all_tids.add(sample["thread_start"])
            durations.append(b-a)
            previous, previous_cpu = b, sample["cpu_end_ns"]
        windows[phase] = [samples[0]["start_ns"], samples[-1]["end_ns"]]
    require(windows["before"][1] < windows["after"][0], "calibration phases overlap")
    usable(len(all_tids)==1,"calibration crossed threads")
    p99 = sorted(durations)[math.ceil(.99*len(durations))-1]
    tolerance = max(10*max(wall_res,cpu_res),p99)
    usable(tolerance < LIMIT_NS, "clock tolerance reaches one millisecond")
    usable(all(s["cpu_end_ns"]-s["cpu_start_ns"] <= s["end_ns"]-s["start_ns"]+tolerance
               for snaps in raw["phases"].values() for s in snaps), "thread calibration exceeds elapsed wall time")
    return {"tolerance_ns":tolerance,"p99_read_overhead_ns":p99,"resolution_ns":{"wall":wall_res,"thread_cpu":cpu_res},
            "clk_tck":ticks,"proc_tick_ns":1e9/ticks,"calibration_windows_ns":windows}


def check_cpu_bounds(stage, wall, cpu, tolerance, diagnostics):
    overrun=cpu-wall
    if overrun<=tolerance:
        return
    usable(diagnostics is not None, f"{stage}: thread CPU exceeds monotonic duration by {overrun} ns; tolerance {tolerance} ns")
    diagnostics.append({"stage":stage,"wall_ns":wall,"cpu_ns":cpu,"overrun_ns":overrun,
                        "tolerance_ns":tolerance,"above_tolerance_ns":overrun-tolerance})


def constructor_spans(trace, sample, processes, tolerance, diagnostics=None):
    used = sample["probe"]
    client, server = processes["client"], processes["server"]
    require(client["constructor_probe_env"] == ("on" if used else None) and server["constructor_probe_env"] is None
            and not server["constructor_probe_markers"], "wrong constructor trace environment")
    markers = client["constructor_probe_markers"]
    if not used:
        require(not markers, "disabled trace emitted constructor stages")
        return {}
    server_addr,client_addr = sample["socket"]
    spans = {}
    expected_names = tuple(PARENTS) if sample["mode"] == "D" else STRICT
    expected_ech = str(int(sample["mode"] == "D"))
    for mark in markers:
        fields = RECORD.fullmatch(old.budget.cost.ANSI.sub("",mark).strip())
        require(fields, "malformed native constructor mark")
        local, peer, ech, stage, parent, seq, depth, *rest = fields.groups()
        if (local,peer) != (client_addr,server_addr):
            continue
        usable(rest[-1] == "true", f"{stage}: native clocks unavailable or thread changed")
        start, end, cpu_start, cpu_end, tid_start, tid_end = map(int,rest[:-1])
        require(stage in expected_names and ech == expected_ech and parent == PARENTS[stage] and stage not in spans,
                "wrong mode or duplicate/misparented constructor span")
        require(0 < start <= end and 0 < cpu_start <= cpu_end and 0 < tid_start == tid_end, "reversed native interval or TID")
        usable(tid_start in client["task_tids"], "native thread not present in the measured client process")
        check_cpu_bounds(stage,end-start,cpu_end-cpu_start,tolerance,diagnostics)
        spans[stage] = {"start":start,"end":end,"cpu_start":cpu_start,"cpu_end":cpu_end,"tid":tid_start,
                        "seq":int(seq),"depth":int(depth)}
    require(set(spans)==set(expected_names), "missing constructor span on delivered socket")
    root = spans["constructor"]
    require(root["seq"]==root["depth"]==0 and set(s["tid"] for s in spans.values())=={root["tid"]},
            "no single constructor thread")
    require(tuple(sorted(spans,key=lambda k:spans[k]["seq"])) == expected_names
            and sorted(v["seq"] for v in spans.values()) == list(range(len(spans))), "misordered constructor entry sequence")
    previous_child = {}
    for name in expected_names[1:]:
        child = spans[name]
        parent_name = PARENTS[name]
        parent = spans[parent_name]
        require(child["depth"] == parent["depth"]+1, "wrong constructor depth")
        for begin,end in (("start","end"),("cpu_start","cpu_end")):
            require(parent[begin] <= child[begin] <= child[end] <= parent[end], "child outside parent interval")
            if parent_name in previous_child:
                require(spans[previous_child[parent_name]][end] <= child[begin], "overlapping siblings")
        previous_child[parent_name] = name
    outer_start,outer_end,_ = trace["connect_constructor"]
    require(outer_start <= root["start"] <= root["end"] <= outer_end, "internal constructor outside registered API call")
    return spans


def clipped(pieces, ack, hello, tol):
    """Bounds in ms, using disjoint pieces and the packet-to-monotonic calibration intervals."""
    lo = sum(max(0,min(end,hello[0])-max(start,ack[1])-2*tol) for start,end in pieces)
    hi = sum(max(0,min(end+tol,hello[1])-max(start-tol,ack[0])) for start,end in pieces)
    return [lo/MS,hi/MS]


def timing_observation(slot, connected, tolerance, diagnostics=None):
    sample, procs = connected
    outer = old.spans(sample,procs)
    spans = constructor_spans(outer,sample,procs,tolerance,diagnostics)
    ack,hello = sample["wire_ns"]["first_ack"],sample["wire_ns"]["clienthello_start"]
    result = {**slot,"socket":sample["socket"],"tls":sample["tls"],"wire_ms":sample["stages"][old.WIRE],
              "first_byte_ms":sample["first_byte_ms"],"dns_order":sample["dns_order"],"ack_ns":ack,"clienthello_ns":hello,
              "pid":procs["client"]["pid"],"spans_ns":spans,"wire_stage_ms":{},"stage_clocks_ms":{}}
    if not spans:
        return result
    tid=spans["constructor"]["tid"]
    result["thread_id"]=tid
    result["structurally_absent"]=sorted(set(PARENTS)-set(spans))
    clock_values, wire_values = result["stage_clocks_ms"], result["wire_stage_ms"]
    for name in PARENTS:
        node = spans.get(name)
        if node is None:
            wire_values[name] = wire_values[name+"_own"] = [0,0]
            continue
        children = [spans[k] for k,p in PARENTS.items() if p==name and k in spans]
        pieces=[]
        cursor=node["start"]
        for child in children:
            pieces.append((cursor,child["start"]))
            cursor=child["end"]
        pieces.append((cursor,node["end"]))
        wire_values[name] = clipped([(node["start"],node["end"])],ack,hello,tolerance)
        wire_values[name+"_own"] = clipped(pieces,ack,hello,tolerance)
        wall = node["end"]-node["start"]
        cpu = node["cpu_end"]-node["cpu_start"]
        own_wall=sum(end-start for start,end in pieces)
        own_cpu=cpu-sum(c["cpu_end"]-c["cpu_start"] for c in children)
        for key,w,c,cal in ((name,wall,cpu,tolerance),(name+"_own",own_wall,own_cpu,tolerance*len(pieces))):
            require(c>=0, f"{key}: nonmonotone exclusive thread CPU")
            if key!=name:
                check_cpu_bounds(key,w,c,cal,diagnostics)
            # Two endpoint reads contribute uncertainty to wall minus CPU; removing nested intervals adds endpoints.
            uncertainty=2*cal
            clock_values[key]={"wall":w/MS,"thread_cpu":c/MS,"off_cpu_lower":max(0,w-c-uncertainty)/MS,
                               "off_cpu_upper":max(0,w-c+uncertainty)/MS,"uncertainty":uncertainty/MS}
    # Unlike a child's inclusive range, the following buckets partition the entire observed packet interval.
    outside = fb.difference(result["wire_ms"],wire_values["constructor"])
    wire_values["outside_constructor"] = [max(0,n) for n in outside]
    leaf_total=[sum(wire_values[n+"_own"][i] for n in PARENTS)+wire_values["outside_constructor"][i] for i in (0,1)]
    require(leaf_total[0]<=result["wire_ms"][1] and leaf_total[1]>=result["wire_ms"][0], "wire accounting does not close")
    return result


def median_bounds(values):
    return [median(v[i] for v in values) for i in (0,1)]


def quartet_report(rows, count):
    groups={}
    for row in rows:
        group=groups.setdefault(row["group"],{})
        cell=(row["mode"],row["probe"])
        require(cell not in group,"duplicate observation inside quartet")
        group[cell]=row
    require(len(groups)==count and all(set(g)=={(m,p) for m in "AD" for p in (False,True)} for g in groups.values()),
            "incomplete quartet")
    def paired_bounds(name,enabled):
        pairs=[]
        for g in groups.values():
            left,right = g["D",enabled],g["A",enabled]
            if name is None:
                pairs.append(fb.difference(left["wire_ms"],right["wire_ms"]))
            else:
                pairs.append(fb.difference(left["wire_stage_ms"][name],right["wire_stage_ms"][name]))
        return median_bounds(pairs)
    wire={state:paired_bounds(None,enabled) for state,enabled in (("on",True),("off",False))}
    stage={k:paired_bounds(k,True) for k in next(iter(groups.values()))["D",True]["wire_stage_ms"]}
    # The immediate parent outside a child is also evaluated as one competitor, not as several smaller descendants.
    for name,parent in PARENTS.items():
        if parent=="root":
            continue
        differences=[]
        for g in groups.values():
            outside=[]
            for mode in ("D","A"):
                range_map=g[mode,True]["wire_stage_ms"]
                outside.append([max(0,v) for v in fb.difference(range_map[parent],range_map[name])])
            differences.append(fb.difference(outside[0],outside[1]))
        stage[parent+"_outside_"+name]=median_bounds(differences)
    durations={}
    for mode in "AD":
        seen=[g[mode,True]["stage_clocks_ms"] for g in groups.values()]
        durations[mode]={name:{k:median(s[name][k] for s in seen) for k in seen[0][name]} for name in seen[0]}
    paired_clocks={}
    absent={"wall":0,"thread_cpu":0,"off_cpu_lower":0,"off_cpu_upper":0,"uncertainty":0}
    for name in durations["D"]:
        values={"wall":[],"thread_cpu":[],"outside_thread_cpu":[]}
        for group in groups.values():
            a=group["A",True]["stage_clocks_ms"].get(name,absent)
            d=group["D",True]["stage_clocks_ms"][name]
            for kind in ("wall","thread_cpu"):
                lohi=lambda record:(max(0,record[kind]-record["uncertainty"]),record[kind]+record["uncertainty"])
                values[kind].append(fb.difference(lohi(d),lohi(a)))
            values["outside_thread_cpu"].append(fb.difference((d["off_cpu_lower"],d["off_cpu_upper"]),(a["off_cpu_lower"],a["off_cpu_upper"])))
        paired_clocks[name]={k:median_bounds(v) for k,v in values.items()}
    return {"quartets":len(groups),"wire_gap_ms":wire,"wire_trace_interaction_ms":fb.difference(wire["on"],wire["off"]),
            "stage_D_minus_A_ms":stage,"median_stage_clocks_ms":durations,"paired_clock_D_minus_A_ms":paired_clocks}


def qualify(blocks):
    accepted={}
    summary={}
    for block,data in blocks.items():
        off,on = data["wire_gap_ms"]["off"],data["wire_gap_ms"]["on"]
        repro = off[0]>50
        stable = max(abs(n) for n in data["wire_trace_interaction_ms"])<10
        gap_lo,gap_hi=min(on[0],off[0]),max(on[1],off[1])
        delta=data["stage_D_minus_A_ms"]
        accepted[block]=set()
        scores={}
        if repro and stable:
            for name in PARENTS:
                if name=="constructor":
                    continue # This was already independently established by the input archive.
                competitors={"outside_constructor"}
                child=name
                while PARENTS[child]!="root":
                    parent=PARENTS[child]
                    competitors.add(parent+"_own")
                    competitors.update(k for k,p in PARENTS.items() if p==parent and k!=child)
                    child=parent
                competitors.add(PARENTS[name]+"_outside_"+name)
                share=delta[name][0]/gap_hi
                largest=max(sorted(competitors),key=lambda k:max(abs(n) for n in delta[k]))
                competitor=max(map(abs,delta[largest]))/gap_lo
                scores[name]={"min_explained_share":share,"max_competitor_share":competitor,
                              "largest_competitor":largest,"competitor_D_minus_A_ms":delta[largest]}
                if delta[name][0]>=50 and share>=.75 and competitor<.25:
                    accepted[block].add(name)
        summary[block]={"gap_reproduced":repro,"trace_change_within_limit":stable,"scores":scores,
                        "eligible_stages":sorted(accepted[block])}
    common=set.intersection(*accepted.values())
    # Drop ancestors when a qualifying descendant was independently identified in both blocks.
    parents=set()
    for name in common:
        while PARENTS[name]!="root":
            name=PARENTS[name]
            parents.add(name)
    narrow=sorted(common-parents)
    stage=narrow[0] if len(narrow)==1 else None
    return {"decision":"identified" if stage else "inconclusive","stage":stage,"assessments":summary}


def verify_inputs(reg, prior):
    driver = fb.load("registered_tls_constructor_inputs",HERE/"host.py")
    previous=read(REFERENCE/"registration.json")
    for k in ("base_sha256","vcpus","ram_mib","external_nic","mtu","tun","inner_name","outer_name",
              "minimum_scratch_bytes","strict","peer_pin","sizes","poll_interval_ms","materials","probe","modes"):
        require(reg[k]==previous[k],f"changed clean-path input: {k}")
    expected_source={"registration.json":prior["registration_sha256"],"raw.tar.gz":prior["archive_sha256"],
                     "result.json":prior["result_sha256"]}
    require(reg["prior_client_probe_sha256"]==expected_source and reg["schema"]==1 and type(reg["preflight"]) is bool,
            "changed original diagnosis")
    build=read(HERE/"instrument/build.json")
    pinned=previous["builds"]["candidate"]
    require(reg["build_receipt_sha256"]==digest(HERE/"instrument/build.json") and reg["builds"]=={"main":build,"candidate":build}
            and all(build[k]==pinned[k] for k in ("source","target","profile","features","boringssl","patches_sha256"))
            and build["executables"]["easytier-cli"]==old.budget.CLI
            and re.fullmatch(r"[a-f0-9]{64}",build["executables"]["easytier-core"]) and build["executables"]["easytier-core"]!=old.PROBE_CORE
            and build["parent_core_sha256"]==old.PROBE_CORE and build["parent_manifest_sha256"]==prior["build_sha256"]
            and build["locked"] is True and build["offline"] is True and build["cargo_lock_parent_sha256"]==pinned["cargo_lock_sha256"]
            and build["cargo_lock_sha256"]!=pinned["cargo_lock_sha256"]
            and build["instrument_sources_sha256"]=={k:digest(HERE/"instrument"/k) for k in ("build.py","prepare.py","rustls.patch","client.patch")}
            and build["rustls_override"]["name"]=="rustls" and build["rustls_override"]["version"]=="0.23.46"
            and build["rustls_override"]["original_package_checksum"]==build["rustls_override"]["original_crate_sha256"]
            and {n:v["parent"] for n,v in build["tls_constructor_probe"]["stages"].items()}==PARENTS,
            "changed diagnostic ELF lineage, lock, instrumentation or TLS implementation")
    instrument=HERE/"instrument"
    parent_lock=(instrument/"Cargo.lock.parent").read_text()
    derived_lock=(instrument/"Cargo.lock.instrument").read_text()
    sha="48e13bd8c0e9365c43cfa5c9e8f9ad49d3c8444926c9aac819e0e4dc503c8fdf"
    header='[[package]]\nname = "rustls"\nversion = "0.23.46"\n'
    registry=header+'source = "registry+https://github.com/rust-lang/crates.io-index"\n'+f'checksum = "{sha}"\n'
    expected_diff="".join(difflib.unified_diff(parent_lock.splitlines(True),derived_lock.splitlines(True),fromfile="parent",tofile="instrument"))
    require(parent_lock.count(registry)==1 and parent_lock.replace(registry,header)==derived_lock
            and (instrument/"Cargo.lock.diff").read_text()==expected_diff and build["rustls_override"]["original_package_checksum"]==sha
            and all(build[k]==digest(instrument/p) for k,p in (("cargo_lock_parent_sha256","Cargo.lock.parent"),
                ("cargo_lock_sha256","Cargo.lock.instrument"),("cargo_lock_diff_sha256","Cargo.lock.diff"),("build_command_sha256","build-command.json"))),
            "unexpected lockfile or changed build receipt")
    argv=read(instrument/"build-command.json")["argv"]
    require(argv[:2]==["cargo","build"] and all(flag in argv for flag in ("--release","--locked","--offline"))
            and all(argv.count(option)==1 for option in ("--target","--features","-p","--bin"))
            and argv[argv.index("--target")+1]==build["target"] and argv[argv.index("-p")+1]=="easytier"
            and argv[argv.index("--bin")+1]=="easytier-core" and "--no-default-features" not in argv
            and ["default",*argv[argv.index("--features")+1].split(",")]==build["features"],
            "build is not the registered locked offline target")
    configs=build["cargo_configs_sha256"]
    new_configs=set(configs)-set(pinned["cargo_configs_sha256"])
    require(len(new_configs)==1 and Path(next(iter(new_configs))).name=="rustls-override.toml"
            and all(configs.get(path)==sha for path,sha in pinned["cargo_configs_sha256"].items())
            and {argv[i+1] for i,flag in enumerate(argv) if flag=="--config"}==set(configs),
            "the build's Cargo settings differ from the historical target and the Rustls source override")
    for key, sources in (("host_scripts_sha256",driver.HOST),("guest_scripts_sha256",driver.SOURCES)):
        require(reg[key]=={n:digest(p) for n,p in sources.items()},f"changed registered {key}")
    clock=reg["clock_rules"]
    rules=reg["analysis_rules"]
    meta=reg["constructor_probe"]
    require(meta["environment"]=="EASYTIER_LAB_WSS_TLS_CONSTRUCTOR_PROBE" and meta["enabled"]=="on" and meta["disabled"] is None
            and meta["stage_parents"]==PARENTS and meta["clock"]=="CLOCK_MONOTONIC" and meta["cpu_clock"]=="CLOCK_THREAD_CPUTIME_ID",
            "changed clock or constructor tree")
    require(clock["samples_per_phase"]==128 and clock["phases"]==["before","after"] and clock["resolution_multiplier"]==10
            and clock["bracket_percentile"]==.99 and clock["max_tolerance_ns_exclusive"]==LIMIT_NS
            and clock["max_absolute_trace_interaction_ms_exclusive"]==10,"changed clock acceptance criteria")
    expected={"groups_per_block":8,"min_untraced_paired_gap_ms_exclusive":50,"max_absolute_trace_interaction_ms_exclusive":10,
              "min_stage_excess_ms":50,"min_explained_share":.75,"max_disjoint_competitor_share_exclusive":.25}
    require(all(rules[k]==v for k,v in expected.items()),"changed attribution thresholds")
    pilot=reg["preflight"]
    require(reg["seeds"]==({"block1":2026120417} if pilot else {"block1":2026120415,"block2":2026120416})
            and set(reg["schedule"])==set(reg["seeds"]),"wrong diagnostic blocks")
    for block,slots in reg["schedule"].items():
        require(slots==driver.schedule(block,pilot) and len({s["id"] for s in slots})==(4 if pilot else 32),"changed schedule")
        for i in range(0,len(slots),4):
            quartet=slots[i:i+4]
            require({(s["mode"],s["probe"]) for s in quartet}=={(m,p) for m in "AD" for p in (False,True)}
                    and [s["position"] for s in quartet]==[1,2,3,4] and len({s["group"] for s in quartet})==1,
                    "incomplete registered quartet")
        if not pilot:
            positions=Counter((s["mode"],s["probe"],s["position"]) for s in slots)
            adjacency=Counter(((a["mode"],a["probe"]),(b["mode"],b["probe"])) for a,b in zip(slots,slots[1:]) if a["group"]==b["group"])
            require(len(positions)==16 and set(positions.values())=={2} and len(adjacency)==12 and set(adjacency.values())=={2},
                    "unbalanced order of treatments")


def describe_timing(rows, valid, issues):
    """Keep the original whole-cohort verdict; report wall-only readings separately."""
    counts=Counter(r["group"] for r in rows)
    complete=[r for r in rows if counts[r["group"]]==4]
    valid_counts=Counter(r["group"] for r in valid)
    native=[d for d in issues if d["stage"] in PARENTS]
    report={"wall_only_slots":len(rows),"valid_wall_cpu_slots":len(valid),
            "complete_wall_only_quartets":sorted(k for k,n in counts.items() if n==4),
            "complete_wall_cpu_quartets":sorted(k for k,n in valid_counts.items() if n==4),
            "cpu_bound_failures":issues,"affected_slots":sorted({d["slot"] for d in issues}),
            "max_native_overrun_ns":max((d["overrun_ns"] for d in native),default=None),
            "max_native_above_tolerance_ns":max((d["above_tolerance_ns"] for d in native),default=None),
            "scope":"Wall-only observations describe the attempted cohort. They do not determine the registered verdict."}
    if complete:
        summary=quartet_report(complete,len(complete)//4)
        report["wire_gap_ms"]=summary["wire_gap_ms"]
        report["wire_trace_interaction_ms"]=summary["wire_trace_interaction_ms"]
        report["monotonic_stage_D_minus_A_ms"]=summary["stage_D_minus_A_ms"]
    eligible=[r for r in valid if r["mode"]=="D" and r["probe"]]
    report["valid_D_on_stage_clocks_ms"]={
        "slots":len(eligible),
        "medians":{stage:{k:median(r["stage_clocks_ms"][stage][k] for r in eligible)
                          for k in metrics}
                   for stage,metrics in (eligible[0]["stage_clocks_ms"].items() if eligible else ())}}
    return report


def verified_run(root,prior):
    reg=read(root/"registration.json")
    reg_hash=digest(root/"registration.json")
    verify_inputs(reg,prior)
    pilot=reg["preflight"]
    failures,boots,calibrations,reports,rows_by_block,deliveries=[],{},{},{},{},{}
    descriptions={}
    with old.budget.evidence_directory(root) as raw:
        manifest=read(raw/"manifest.json")
        old.budget.verify_files(raw,manifest["sha256"])
        require(manifest["registration_sha256"]==reg_hash==digest(raw/"registration.json"),"archived registration changed")
        for block,slots in reg["schedule"].items():
            path=raw/block/"evidence"
            boots[block]=fb.diag.verify_meta(path,reg,block,reg_hash)
            fb.diag.verify_public(path,reg["materials"][block])
            fb.diag.verify_storage(path,reg)
            require({s["id"] for s in slots}=={p.name for p in (path/"slots").iterdir()},"missing or added slot in archive")
            rows_by_block[block]=observations=[]
            deliveries[block]=[]
            try:
                quality=clock_quality(read(path/"clock-calibration.json"))
            except UnusableObservation as exc:
                failures.append({"block":block,"stage":"calibration","reason":str(exc)})
                quality={"tolerance_ns":None,"diagnostic":str(exc)}
            tolerance=quality["tolerance_ns"]
            if tolerance is not None:
                tolerance=max(tolerance,0 if pilot else reg["pilot"]["tolerance_ns"])
                quality["applied_tolerance_ns"]=tolerance
            calibrations[block]=quality
            dns_by_group={}
            wall_rows,issues=[],[]
            for slot in slots:
                folder=path/"slots"/slot["id"]
                raw_row=read(folder/"row.json")
                require(all(raw_row.get(k)==v for k,v in slot.items()) and type(raw_row["ok"]) is bool,
                        "attempt is not the preregistered slot")
                if raw_row["ok"] is False:
                    timed_out=(raw_row.get("timing_class")=="unavailable" and
                               raw_row.get("stage")=="overlay-admission" and raw_row.get("tunnels")==[])
                    reason=raw_row.get("error") or ("peer did not become available" if timed_out else None)
                    require(raw_row.get("stage")!="complete" and reason,"failed attempt without reported cause")
                    failures.append({"slot":slot["id"],"stage":raw_row.get("stage"),"reason":reason})
                    continue
                try:
                    connected=old.connection(folder,slot,reg)
                    deliveries[block].append(slot["id"])
                    if tolerance is None:
                        continue
                    one=timing_observation(slot,connected,tolerance)
                except UnusableObservation as exc:
                    failures.append({"slot":slot["id"],"stage":"measurement","reason":str(exc)})
                    if not pilot and tolerance is not None and slot["id"] in deliveries[block]:
                        # Reinspect the same authenticated tuple, accepting no missing stage, bad TID, or invalid wall clock.
                        # Only the registered CPU <= wall + tolerance check is recorded instead of aborting this description.
                        deviations=[]
                        try:
                            partial=timing_observation(slot,connected,tolerance,deviations)
                        except UnusableObservation:
                            continue
                        windows=quality["calibration_windows_ns"]
                        require(windows["before"][1]<=partial["ack_ns"][1] and partial["clienthello_ns"][0]<=windows["after"][0],
                                "descriptive slot outside calibrated VM clock interval")
                        require(dns_by_group.setdefault(slot["group"],partial["dns_order"])==partial["dns_order"],
                                "DNS treatment changed inside quartet")
                        wall_rows.append(partial)
                        issues.extend({"slot":slot["id"],**d} for d in deviations)
                    continue
                except (KeyError,OSError,ValueError) as exc:
                    raise ValueError(f"{slot['id']}: {exc}") from exc
                windows=quality["calibration_windows_ns"]
                require(windows["before"][1] <= one["ack_ns"][1] and one["clienthello_ns"][0] <= windows["after"][0],
                        "slot outside calibrated VM clock interval")
                require(dns_by_group.setdefault(slot["group"],one["dns_order"])==one["dns_order"],"DNS treatment changed inside quartet")
                observations.append(one)
                wall_rows.append(one)
            if len(observations)==len(slots):
                reports[block]=quartet_report(observations,len(slots)//4)
            if not pilot:
                descriptions[block]=describe_timing(wall_rows,observations,issues)
    require(len(set(boots.values()))==len(boots) and set(boots.values()).isdisjoint(read(REFERENCE/"result.json")["boot_ids"].values()),
            "diagnostic VM was reused")
    require(len({r["tls"]["cipher_suite"] for rows in rows_by_block.values() for r in rows})<=1,"TLS cipher changed across treatments")
    total=sum(map(len,reg["schedule"].values()))
    return reg,{"registered_slots":total,"slots_verified":sum(map(len,rows_by_block.values())),"registration_sha256":reg_hash,
                **({"descriptive_only":descriptions} if not pilot else {}),
                "archive_sha256":digest(root/"raw.tar.gz"),"build_receipt_sha256":reg["build_receipt_sha256"],
                "core_sha256":reg["builds"]["candidate"]["executables"]["easytier-core"],"boot_ids":boots,"blocks":reports,
            "calibration":calibrations,"observations":rows_by_block,"failures":failures,"reference":prior,
            "slots_delivered":sum(map(len,deliveries.values())),"verified_deliveries":deliveries}


def pilot_result(root,prior):
    reg,data=verified_run(root,prior)
    require(reg["preflight"] and reg["pilot"] is None,"expected a separately registered pilot")
    reasons=[x["reason"] for x in data["failures"]]
    if data["slots_verified"]==4:
        interval=data["blocks"]["block1"]["wire_trace_interaction_ms"]
        if max(map(abs,interval))>=10:
            reasons.append("pilot trace changes the D-minus-A wire excess by at least 10 ms")
    else:
        reasons.append("not all four pilot transfers have usable timing")
    tolerance=data["calibration"].get("block1",{}).get("tolerance_ns")
    return {**data,"decision":"inconclusive" if reasons else "eligible","eligible":not reasons,"tolerance_ns":tolerance,
            "reasons":reasons,"stage":None}


def verify_archive(root):
    root=Path(root)
    prior=source_report()
    if (root/"registration.json").exists() and read(root/"registration.json").get("preflight") is True:
        return pilot_result(root,prior)
    pilot_folder=root/"pilot"
    pilot=pilot_result(pilot_folder,prior)
    require(json.loads(json.dumps(pilot))==read(pilot_folder/"result.json"),"published pilot differs from observations")
    receipt={"registration_sha256":pilot["registration_sha256"],"archive_sha256":pilot["archive_sha256"],
             "result_sha256":digest(pilot_folder/"result.json"),"tolerance_ns":pilot["tolerance_ns"]}
    if not pilot["eligible"]:
        require(not (root/"registration.json").exists() and not (root/"raw.tar.gz").exists(),"main registered after failed pilot")
        return {"decision":"inconclusive","stage":None,"main":"not_run","slots_verified":0,"slots_delivered":0,"registered_slots":0,
                "pilot":receipt,"reasons":pilot["reasons"],"reference":prior,"fix_target":None}
    reg,data=verified_run(root,prior)
    require(reg["preflight"] is False and receipt==reg["pilot"] and set(pilot["boot_ids"].values()).isdisjoint(data["boot_ids"].values()),
            "main inputs differ from verified pilot")
    if data["slots_verified"]!=64:
        return {**data,"decision":"inconclusive","stage":None,"main":"incomplete","pilot":receipt,"fix_target":None,
                "meaning":"At least one registered observation was unusable. Descriptive time intervals do not qualify a corrective change.",
                "clock_limit":"Each endpoint sampled monotonic time and then thread CPU. The archive has no simultaneous counter snapshot or independent CPU reference to isolate the source of the overrun."}
    inference=qualify(data["blocks"])
    stage=inference["stage"]
    return {**data,**inference,"main":"completed","pilot":receipt,
            "measured_operation":OPERATION[stage] if stage else None,"fix_target":None,
            "fix_target_reason":("The qualifying expression was timed as a whole. A specific implementation change "
                                 "preserving TLS behavior requires evidence that distinguishes its internal work." if stage else
                                 "The same internal operation did not satisfy attribution criteria in both blocks."),
            "meaning":"Elapsed and thread-CPU intervals are on the measured client TID. Non-CPU time has an undetermined cause. "
                      "Uninstrumented intervals inside a parent and outside the constructor are charged independently."}


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive",type=Path)
    parser.add_argument("--write-result",action="store_true")
    args=parser.parse_args()
    result=verify_archive(args.archive)
    path=args.archive/"result.json"
    if args.write_result:
        old.budget.cost.write(path,result)
    elif path.exists():
        require(read(path)==json.loads(json.dumps(result)),"published result differs from independently verified observations")
    print(json.dumps(result,indent=2,sort_keys=True))
