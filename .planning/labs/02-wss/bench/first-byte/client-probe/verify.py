#!/usr/bin/env python3
"""Verify the paired client TLS initialization measurements on a single Linux ELF."""
import argparse
from collections import Counter
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import re
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
spec = spec_from_file_location("verified_first_byte_timelines", HERE.parent / "verify.py")
fb = module_from_spec(spec)
spec.loader.exec_module(fb)
budget = fb.budget
read, require, digest = budget.read, budget.require, budget.file_digest
ORIGINAL = fb.WSS / "evidence/first-byte"
SOURCE_RESULT = "c9e7fdeeaf956e4a3cb86e154c6cde9d6cc8a8575b5bbc5c181c4b3537a5c04d"
SOURCE_RAW = "8682e37ded32ae3d07cf91aef75e7a58a72acc5a34f3008e565609420ed0a786"
PROBE_CORE = "cd7369874c5cfcfabc8e81d0116aee26d3f295af05c24806b5ea715fa30ab19e"
WIRE = "tcp_ack_to_clienthello_start"
CHILDREN = ("ca_load","ech_file_read","ech_config_new","config_build")
TOP = ("config_total","connect_constructor","tls_await")
OPERATIONS = {
    "ca_load": "tls_transport::tls_roots(Some(ca))",
    "ech_file_read": "std::fs::read(config_list)",
    "ech_config_new": "rustls::client::EchConfig::new(bytes.into(), ALL_SUPPORTED_SUITES)",
    "config_build": "rustls::ClientConfig::builder_with_provider(...).with_ech(...).with_root_certificates(...).with_no_client_auth()",
    "config_total": "synchronous selection and construction of the configured WSS client TLS settings",
    "connect_constructor": "tokio_rustls::TlsConnector::connect(server_name, stream), before awaiting the future",
}
MARK = re.compile(r"wss_client_probe=stage role=client local_addr=(\S+) peer_addr=(\S+) ech=([01]) "
                  r"stage=([a-z_]+) clock=CLOCK_MONOTONIC start_ns=(\d+) end_ns=(\d+) elapsed_ns=(\d+) clock_valid=(true|false)")


def original_comparison():
    original = fb.verify_archive(ORIGINAL)
    require(json.loads(json.dumps(original)) == read(ORIGINAL / "result.json")
            and digest(ORIGINAL / "result.json") == SOURCE_RESULT and original["archive_sha256"] == SOURCE_RAW
            and original["slots_verified"] == 208
            and original["descriptive_wire_localization"]["interval"] == WIRE, "original 208 slots differ")
    return {"archive_sha256":SOURCE_RAW,"result_sha256":SOURCE_RESULT,"slots_verified":208}


def connection(folder, slot, reg):
    # The source timeline calls its strict control A. Here A and D both execute the same instrumentable ELF.
    # Only the historical check's build lookup changes; the ELF, ECH, buffer, peer, TUN and clock proofs still run.
    strict = dict(fb.diag.MODES["A"], build="candidate")
    with patch.dict(fb.diag.MODES,{"A":strict}):
        proven = fb.slot_report(folder,slot,reg)
    return proven,read(folder / "processes.json")


def verify_inputs(reg):
    driver = fb.load("probe_registered_driver", HERE / "host.py")
    previous = read(ORIGINAL / "registration.json")
    for k in ("base_sha256","vcpus","ram_mib","external_nic","mtu","tun","inner_name","outer_name",
              "minimum_scratch_bytes","strict","peer_pin","sizes","poll_interval_ms","materials"):
        require(reg[k] == previous[k], f"changed fixture: {k}")
    build = read(HERE / "build.json")
    base = previous["builds"]["candidate"]
    require(reg["prior_first_byte_sha256"] == {"raw.tar.gz":SOURCE_RAW,"result.json":SOURCE_RESULT}
            and reg["builds"] == {"candidate":build,"main":build} and reg["build_receipt_sha256"] == digest(HERE/"build.json"),
            "probe provenance or source observations changed")
    require(all(build[k] == base[k] for k in ("source","target","profile","cargo_lock_sha256","boringssl","features"))
            and build["executables"] == {"easytier-cli":budget.CLI,"easytier-core":PROBE_CORE}
            and build["client_probe"]["parent_core_sha256"] == budget.CORE
            and build["client_probe"]["parent_manifest_sha256"] == digest(budget.BUILD)
            and build["builder_sha256"] == build["probe_builder_sha256"] == digest(HERE/"build.py")
            and build["client_probe"]["ech_off_stages"] == list(TOP)
            and build["client_probe"]["nested_stages"] == {"config_total":list(CHILDREN)}
            and set(build["patches_sha256"].items()) > set(base["patches_sha256"].items())
            and all(digest(fb.WSS/p) == h for p,h in build["patches_sha256"].items()), "probe source lineage changed")
    for field, sources in (("host_scripts_sha256",driver.HOST),("guest_scripts_sha256",driver.SOURCES)):
        require(reg[field] == {n:digest(p) for n,p in sources.items()}, f"changed registered {field}")
    require(reg["modes"] == {m:{"client_ech":m=="D","server_ech":m=="D","build":"candidate",
                               "server_write_buffer":"16384" if m=="D" else None} for m in "AD"}
            and reg["seeds"] == {"block1":2026120413,"block2":2026120414}, "changed mode or block seed")
    rules = reg["analysis_rules"]
    expected = {"groups_per_block":4,"min_untraced_paired_gap_ms_exclusive":50,"max_absolute_trace_interaction_ms_exclusive":10,
                "min_stage_excess_ms":50,"min_explained_share":.75,"max_disjoint_competitor_share_exclusive":.25}
    require(all(rules[k] == v for k,v in expected.items()) and reg["schema"] == 1, "changed analytical thresholds")
    require(set(reg["schedule"]) == set(reg["seeds"]), "missing block")
    for b, slots in reg["schedule"].items():
        require(slots == driver.schedule(b) and len({s["id"] for s in slots}) == 16
                and all(s["readiness"]=="fast" and s["workload"]=="short" and s["instrumented"] for s in slots),
                "changed registered schedule")
        positions = Counter((s["mode"],s["probe"],s["position"]) for s in slots)
        neighbors = Counter(((x["mode"],x["probe"]),(y["mode"],y["probe"])) for x,y in zip(slots,slots[1:])
                            if x["group"]==y["group"])
        require(len(positions)==16 and set(positions.values())=={1} and len(neighbors)==12 and set(neighbors.values())=={1},
                "unbalanced adjacent comparisons")


def spans(sample, processes):
    expected = "on" if sample["probe"] else None
    require(processes["server"]["client_probe_env"] is None and not processes["server"]["client_probe_markers"]
            and processes["client"]["client_probe_env"] == expected, "wrong measurement environment or process")
    markers = processes["client"]["client_probe_markers"]
    if not sample["probe"]:
        require(markers == [], "disabled probe emitted timestamps")
        return {}
    server,client = sample["socket"]
    observed = {}
    for line in markers:
        match = MARK.fullmatch(budget.cost.ANSI.sub("",line).strip())
        require(match, "invalid native client measurement")
        local, peer, ech, stage, begin, end, elapsed, valid = match.groups()
        if (local,peer) != (client,server):
            continue
        begin,end,elapsed = map(int,(begin,end,elapsed))
        require(ech == ("1" if sample["mode"]=="D" else "0") and valid=="true" and stage not in observed
                and 0<begin<=end and 0<=elapsed<=end-begin, "wrong mode, timing, duplicate or invalid clock")
        observed[stage] = (begin,end,elapsed)
    needed = set(TOP) | (set(CHILDREN) if sample["mode"]=="D" else set())
    require(set(observed)==needed, "incomplete measurement for delivery socket")
    for left,right in zip(TOP,TOP[1:]):
        require(observed[left][1]<=observed[right][0], "overlapping top-level measurements")
    last = observed["config_total"][0]
    for name in CHILDREN:
        if name in observed:
            begin,end,_ = observed[name]
            require(last<=begin<=end<=observed["config_total"][1], "reordered nested measurements")
            last=end
    start = sample["wire_ns"]["syn"][0]
    stop = sample["local_admission_bounds_ns"]["client"][1]
    require(start<=observed["config_total"][0] and observed["tls_await"][1]<=stop,
            "native trace is outside the verified connection")
    return observed


def slot_result(folder, slot, reg):
    proven, processes = connection(folder,slot,reg)
    observed = spans(proven,processes)
    ack = proven["wire_ns"]["first_ack"]
    hello = proven["wire_ns"]["clienthello_start"]
    wire = proven["stages"][WIRE]
    overlaps = {}
    for name,(start,end,elapsed) in observed.items():
        # Account for packet-to-monotonic alignment and measure only the prefix preceding the first TLS payload.
        upper = max(0, min(end,hello[1])-max(start,ack[0]))
        lower = max(0, min(end,hello[0])-max(start,ack[1]))
        overhead = end-start-elapsed
        overlaps[name] = (max(0,lower-overhead)/fb.MS,min(upper,elapsed)/fb.MS)
    if observed:
        # Strict A uses client_config(); its internal subspans have no individual timestamps.
        # Use the entire strict config_total as a conservative upper bound for each unmatched A subspan.
        for name in CHILDREN:
            if name not in overlaps:
                overlaps[name] = (0,overlaps["config_total"][1])
        nested_exclusive = [max(0,overlaps["config_total"][0]-sum(overlaps[k][1] for k in CHILDREN)),
                            max(0,overlaps["config_total"][1]-sum(overlaps[k][0] for k in CHILDREN))]
        overlaps["config_other"] = nested_exclusive
        overlaps["outside_measured_calls"] = [max(0,wire[0]-sum(overlaps[k][1] for k in TOP)),
                                              max(0,wire[1]-sum(overlaps[k][0] for k in TOP))]
    return {**slot,"socket":proven["socket"],"tls":proven["tls"],"wire_ms":wire,"wire_ack_ns":ack,"wire_clienthello_ns":hello,
            "first_byte_ms":proven["first_byte_ms"],"dns_order":proven["dns_order"],"pid":processes["client"]["pid"],
            "spans_ns":{n:{"start":s,"end":e,"elapsed":duration} for n,(s,e,duration) in observed.items()},
            "stages_ms":overlaps}


def paired_results(rows):
    groups = {}
    for row in rows:
        group = groups.setdefault(row["group"], {})
        key = row["mode"],row["probe"]
        require(key not in group, "duplicate condition in quartet")
        group[key] = row
    expected = {(m,p) for m in "AD" for p in (False,True)}
    require(len(groups) == 4 and all(set(g) == expected for g in groups.values()), "incomplete quartet")
    wire_differences, raw_stage_differences, trace_cost = {}, {}, {}
    for setting in (False,True):
        diffs = [fb.difference(g["D",setting]["wire_ms"],g["A",setting]["wire_ms"]) for g in groups.values()]
        wire_differences["on" if setting else "off"] = fb.interval_summary(diffs)
    for mode in "AD":
        trace_cost[mode] = fb.interval_summary([fb.difference(g[mode,True]["wire_ms"],g[mode,False]["wire_ms"])
                                                for g in groups.values()])
    for name in (*TOP,*CHILDREN,"config_other","outside_measured_calls"):
        vals = [fb.difference(g["D",True]["stages_ms"][name],g["A",True]["stages_ms"][name]) for g in groups.values()]
        raw_stage_differences[name] = fb.interval_summary(vals)
    conditions = {m+("-on" if traced else "-off"):{"wire_ms":fb.interval_summary([g[m,traced]["wire_ms"] for g in groups.values()]),
                    "first_byte_ms":fb.distribution([g[m,traced]["first_byte_ms"] for g in groups.values()]),
                    "full_marker_ms":{s:fb.distribution([g[m,traced]["spans_ns"][s]["elapsed"]/fb.MS for g in groups.values()])
                                      for s in next(iter(groups.values()))[m,traced]["spans_ns"]}}
                  for m,traced in sorted(expected)}
    return {"wire_D_minus_A_ms":wire_differences,"wire_probe_on_minus_off_ms":trace_cost,
            "stage_D_minus_A_ms":raw_stage_differences,"conditions":conditions}


def attribute(blocks,rules):
    def mid(report):
        return (report["lower"]["p50"],report["upper"]["p50"])
    assessments = {}
    for b,block in blocks.items():
        untreated = mid(block["wire_D_minus_A_ms"]["off"])
        treated = mid(block["wire_D_minus_A_ms"]["on"])
        interaction = fb.difference(treated,untreated)
        reproducible = untreated[0] > rules["min_untraced_paired_gap_ms_exclusive"]
        small_change = max(abs(n) for n in interaction) < rules["max_absolute_trace_interaction_ms_exclusive"]
        excess = {k:mid(v) for k,v in block["stage_D_minus_A_ms"].items()}
        sufficient, shares = [], {}
        if reproducible and small_change:
            for name in (*CHILDREN,"config_total","connect_constructor"):
                max_gap = max(untreated[1],treated[1])
                min_gap = min(untreated[0],treated[0])
                competitors = set(TOP) | {"outside_measured_calls"}
                if name in CHILDREN:
                    competitors.remove("config_total")
                    competitors.update((*CHILDREN,"config_other"))
                competitors.discard(name)
                share = excess[name][0] / max_gap
                competitor_share = max(max(abs(n) for n in excess[k]) / min_gap for k in competitors)
                shares[name] = {"conservative_explained_share":share,
                                "max_absolute_disjoint_competitor_share":competitor_share}
                if (excess[name][0] >= rules["min_stage_excess_ms"] and share >= rules["min_explained_share"]
                    and competitor_share < rules["max_disjoint_competitor_share_exclusive"]):
                    sufficient.append(name)
        assessments[b] = {"untraced_excess_reproduced":reproducible,"trace_interaction_small":small_change,
            "wire_excess_off_ms":untreated,"wire_excess_on_ms":treated,"trace_interaction_ms":interaction,
            "paired_pre_ClientHello_median_excess_ms":excess,"stage_fractions":shares,"candidate_operations":sufficient}
    common = set.intersection(*(set(v["candidate_operations"]) for v in assessments.values()))
    if common.intersection(CHILDREN):
        common.discard("config_total")
    stage = next(iter(common)) if len(common)==1 else None
    return {"decision":"identified" if stage else "inconclusive","stage":stage,
            "measured_operation":OPERATIONS.get(stage),"replicate_assessments":assessments}


def verify_archive(root):
    original = original_comparison()
    reg = read(root / "registration.json")
    reg_hash = digest(root / "registration.json")
    verify_inputs(reg)
    boots, reports, observations = {}, {}, {}
    with budget.evidence_directory(root) as raw:
        manifest = read(raw / "manifest.json")
        budget.verify_files(raw,manifest["sha256"])
        require(manifest["registration_sha256"] == reg_hash == digest(raw/"registration.json"), "archived registration changed")
        for b,slots in reg["schedule"].items():
            path = raw/b/"evidence"
            boots[b] = fb.diag.verify_meta(path,reg,b,reg_hash)
            fb.diag.verify_storage(path,reg)
            fb.diag.verify_public(path,reg["materials"][b])
            require({s["id"] for s in slots} == {p.name for p in (path/"slots").iterdir()}, "missing or extra trial")
            rows, identity = [], {}
            for slot in slots:
                try:
                    value = slot_result(path/"slots"/slot["id"],slot,reg)
                except (KeyError,ValueError,OSError) as exc:
                    raise ValueError(f"{slot['id']}: {exc}") from exc
                rows.append(value)
                dns = identity.setdefault(slot["group"],value["dns_order"])
                require(dns==value["dns_order"],"DNS order changed within quartet")
            reports[b],observations[b] = paired_results(rows),rows
    old_boots = read(ORIGINAL/"result.json")["boot_ids"].values()
    require(len(set(boots.values()))==2 and set(boots.values()).isdisjoint(old_boots), "VM reused")
    require(len({r["tls"]["cipher_suite"] for rows in observations.values() for r in rows})==1, "TLS parameters differ")
    return {**attribute(reports,reg["analysis_rules"]), "verified":True, "slots_verified":sum(map(len,observations.values())),
            "archive_sha256":digest(root/"raw.tar.gz"), "registration_sha256":reg_hash,"reference":original,
            "build_receipt_sha256":reg["build_receipt_sha256"],"core_sha256":reg["builds"]["candidate"]["executables"]["easytier-core"],
            "boot_ids":boots,"blocks":reports,"observations":observations,
            "method":"Elapsed CLOCK_MONOTONIC spans are restricted to their intersection with the verified TCP ACK-to-ClientHello window. "
                     "A missing strict-mode subspan has a lower bound of zero and an upper bound of that strict configuration's complete time. "
                     "Eligibility uses the most conservative median endpoints from both traced and untraced quartets."}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive",type=Path)
    parser.add_argument("--write-result",action="store_true")
    args=parser.parse_args()
    result=verify_archive(args.archive)
    target=args.archive/"result.json"
    if args.write_result:
        budget.cost.write(target,result)
    elif target.exists():
        require(read(target)==json.loads(json.dumps(result)), "published result differs from the original observations")
    print(json.dumps(result,indent=2,sort_keys=True))
