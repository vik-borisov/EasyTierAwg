#!/usr/bin/env python3
"""Preregister and run first-call X25519 measurements on disposable ARM64 VMs with no NIC."""
import argparse
import importlib.util
import json
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import uuid

HERE = Path(__file__).resolve().parent
WSS = HERE.parents[1]
DIAG = HERE.parent / "diagnose/host.py"
spec = importlib.util.spec_from_file_location("keygen_vm_driver", DIAG)
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)
cost, check, vm = driver.cost, driver.check, driver.VM
REFERENCE = WSS / "evidence/hpke-setup"
CANON = WSS / "evidence/hpke-keygen"
SOURCES = {"run_lab.py": HERE/"guest.py", "runner.sh": HERE/"runner.sh"}
HOST = {"host.py": HERE/"host.py", "diagnose_host.py": DIAG, "vm.py": Path(vm.__file__),
        "clean_cost.py": Path(cost.__file__), "historic_vm.py": Path(cost.run_vm.__file__),
        "archive_check.py": Path(check.__file__)}
REFERENCE_DIGESTS = {"registration.json": "9302271369bfd26e467f917e2f1dcb2a1c2ac63f77e14eedaa9758c161ebcc51",
                     "raw.tar.gz": "0ffe48a643d8f0e7be40b38d8c3c1d974bfd7cd4ca5ffb5d24ee47d65d3b6b2f",
                     "result.json": "0f6cc7b61f9305b0d3d49ad92c174cad1d62c20933e0d18e13c8a6a1806bf93f"}
HELPER_SHA = "c73bd18ea21bb95ae39da2ce0c6d9738d57c2ee65e1f28a00b754c1c3f2eadbc"
SEEDS = {"block1": 2026120421, "block2": 2026120422}
PILOT_SEED = 2026120423
RULES = {"pilot_groups": 4, "groups_per_block": 8, "calls_per_process": 8, "control_bytes": 32,
         "min_untraced_excess_ms_exclusive": 50, "max_trace_interaction_ms_exclusive": 10,
         "min_rng_excess_ms": 50, "min_rng_share": 0.75, "max_residual_share_exclusive": 0.25,
         "min_control_shift_ms": 50, "max_total_time_change_ms_exclusive": 10,
         "unit": "one independent exec; call 1 minus the median of calls 2 through 8 on its original TID",
         "interval_difference": "[left_low-right_high, left_high-right_low]",
         "marker_effect": "median paired difference within quartet: K-on cold excess minus K-off cold excess",
         "rng_gate": "both VMs and all 64 processes; K-on RNG excess lower divided by maximum "
                     "K-on/off excess upper, and maximum absolute residual divided by minimum K-on/off excess lower",
         "control": "within each quartet and marker regime compare K and R control, first keygen and "
                    "the full interval from immediately before the action to the first returned key"}


def schedule(block, pilot=False):
    cells = [("K", False), ("R", False), ("K", True), ("R", True)]
    orders = [(0,1,3,2), (1,2,0,3), (2,3,1,0), (3,0,2,1)] * (1 if pilot else 2)
    random.Random(PILOT_SEED if pilot else SEEDS[block]).shuffle(orders)
    slots = []
    for group, order in enumerate(orders, 1):
        desc = ",".join(cells[i][0]+("-on" if cells[i][1] else "-off") for i in order)
        for position, i in enumerate(order, 1):
            mode, probe = cells[i]
            ident = f"{block}-keygen-{group:02d}-{position}-{mode}-{'on' if probe else 'off'}"
            slots.append(dict(id=ident, block=block, group=group, order=desc, position=position,
                              mode=mode, probe=probe, calls=8))
    return slots


def prior_result():
    verifier = HERE.parent/"hpke-setup/verify.py"
    measured = json.loads(subprocess.check_output([sys.executable, "-B", str(verifier), str(REFERENCE)], text=True))
    check.require(measured == cost.read(REFERENCE/"result.json") and measured["decision"] == "identified"
                  and measured["stage"] == "keygen" and measured["hpke_suites"] == [[32,1,1]]
                  and measured["slots_verified"] == measured["slots_delivered"] == 64,
                  "prior 02-11 source result differs")


def pilot_receipt():
    folder = CANON/"pilot"
    result = cost.read(folder/"result.json")
    receipt = {key: cost.digest(folder/name) for key,name in (("registration_sha256","registration.json"),
               ("archive_sha256","raw.tar.gz"),("result_sha256","result.json"))}
    check.require(result["eligible"] is True and result["decision"] == "eligible"
                  and result["slots_verified"] == result["registered_slots"] == 16,
                  "main registration requires the accepted 16-process pilot")
    check.require(all(result[k] == receipt[k] for k in ("registration_sha256","archive_sha256"))
                  and 0 < result["tolerance_ns"] < 1000000, "pilot hashes or clock tolerance differ")
    return {**receipt, "tolerance_ns": result["tolerance_ns"]}


def inputs(args):
    for name, sha in REFERENCE_DIGESTS.items():
        check.require(cost.digest(REFERENCE/name) == sha, f"source archive changed: {name}")
    prior = cost.read(REFERENCE/"registration.json")
    check.require(cost.digest(args.base) == prior["base_sha256"], "base guest differs")
    check.require(cost.digest(args.calibrator) == prior["hpke_probe"]["helper_sha256"] == HELPER_SHA,
                  "calibration executable differs from 02-11")
    receipt = args.instrument/"build.json"
    build = cost.read(receipt)
    check.require(cost.digest(receipt) == cost.digest(HERE/"instrument/build.json"), "published and local build receipts differ")
    check.require(build["parent_manifest_sha256"] == prior["build_receipt_sha256"] and
                  build["clock_calibration"]["sha256"] == HELPER_SHA and build["target"] == "aarch64-unknown-linux-musl"
                  and build["locked"] is True and build["offline"] is True, "provider provenance, target or calibrator changed")
    for name,sha in build["instrument_sources_sha256"].items():
        check.require(cost.digest(HERE/"instrument"/name) == sha, f"measurement source changed: {name}")
    binary = args.instrument/"hpke-keygen"
    exe_sha = cost.digest(binary)
    check.require(build["executables"]["hpke-keygen"] == exe_sha, "actual diagnostic ELF differs")
    pilot = args.preflight
    blocks = {"block1":PILOT_SEED} if pilot else SEEDS
    return {"schema":1,"preflight":pilot,"pilot":None if pilot else pilot_receipt(),"seeds":blocks,
            "base_sha256":prior["base_sha256"],"vcpus":prior["vcpus"],"ram_mib":prior["ram_mib"],
            "external_nic":False,"accelerator":"hvf","prior_hpke_setup_sha256":REFERENCE_DIGESTS,
            "build":build,"build_receipt_sha256":cost.digest(receipt),
            "executables":{"hpke-keygen":exe_sha,"clock-calibration":HELPER_SHA},
            "guest_scripts_sha256":{n:cost.digest(p) for n,p in SOURCES.items()},
            "host_scripts_sha256":{n:cost.digest(p) for n,p in HOST.items()},
            "clock_rules":prior["clock_rules"],"analysis_rules":RULES,
            "start_gate":{"type":"stdin","byte":"G","release":"after parent /proc exec, cmdline, TIDs, start-time proof"},
            "schedule":{b:schedule(b,pilot) for b in blocks}}


def evidence(args):
    return CANON/"pilot" if args.preflight else CANON


def register(args):
    canonical = evidence(args)
    reg = canonical/"registration.json"
    check.require(not reg.exists() and not (args.output/"registration.json").exists(), "registration already exists")
    if args.preflight:
        prior_result()
    value = inputs(args)
    args.output.mkdir(mode=0o700,parents=True,exist_ok=True)
    canonical.mkdir(parents=True,exist_ok=True)
    cost.write(reg,value)
    shutil.copyfile(reg,args.output/"registration.json")
    print(cost.digest(reg),flush=True)


def run(args):
    canonical = evidence(args)
    reg = cost.read(canonical/"registration.json")
    check.require(reg == inputs(args) == cost.read(args.output/"registration.json"), "registration no longer matches runtime")
    qemu = shutil.which("qemu-system-aarch64")
    check.require(qemu, "missing QEMU")
    for block in reg["schedule"]:
        dst = args.output/block
        dst.mkdir(exist_ok=False)
        with tempfile.TemporaryDirectory(prefix="hpke-keygen-") as tmp:
            work = Path(tmp)
            seed = work/"seed"
            seed.mkdir()
            for name,source in {**SOURCES,"hpke-keygen":args.instrument/"hpke-keygen",
                                "clock-calibration":args.calibrator}.items():
                shutil.copyfile(source,seed/name)
            shutil.copyfile(canonical/"registration.json",seed/"registration.json")
            (seed/"block").write_text(block)
            (seed/"user-data").write_text(vm.USER_DATA)
            (seed/"meta-data").write_text(f"instance-id: keygen-{uuid.uuid4()}\n")
            (seed/"network-config").write_text("version: 2\nethernets: {}\n")
            (seed/"emit-evidence.py").write_text(vm.EMIT_EVIDENCE)
            iso = work/"seed.iso"
            subprocess.run(["hdiutil","makehybrid","-quiet","-iso","-joliet","-default-volume-name","CIDATA",
                            "-o",str(iso),str(seed)],check=True)
            serial = dst/"serial.log"
            opts = SimpleNamespace(base=args.base.resolve(),accelerator="hvf",host_timeout=3600)
            rc = vm.run_guest(opts,work,qemu,Path(qemu).parent.parent/"share/qemu",iso,serial)
            statuses = vm.decode_archive(serial,work/"evidence.tar.gz")
            vm.extract_evidence(work/"evidence.tar.gz",dst)
            check.require(rc == 0 and statuses == [(0,0)], f"{block}: guest {rc}, archive {statuses}; evidence retained")
            print(f"Collected {block}",flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    for name in ("register","run","pack"):
        mode.add_argument("--"+name,action="store_true")
    parser.add_argument("--preflight",action="store_true",help="separate four-quartet pilot")
    parser.add_argument("--base",type=Path,required=True)
    parser.add_argument("--instrument",type=Path,required=True)
    parser.add_argument("--calibrator",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args = parser.parse_args()
    if args.pack:
        driver.CANON = evidence(args)
        driver.pack(args)
    elif args.register:
        register(args)
    else:
        run(args)


if __name__ == "__main__":
    main()
