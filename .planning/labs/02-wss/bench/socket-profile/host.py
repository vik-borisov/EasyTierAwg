#!/usr/bin/env python3
"""Register and run the paired clean-path WSS server-socket experiment."""
import json
from pathlib import Path
import random
import shutil
import sys

HERE = Path(__file__).resolve().parent
OLD = HERE.parent / "diagnose"
sys.path.insert(0, str(OLD))
import host as previous

previous.CANON = HERE.parents[1] / "evidence/socket-profile"
previous.GUEST.update({"run_lab.py": HERE / "guest.py", "diagnose_guest.py": OLD / "guest.py",
                       "socket_trace.py": HERE / "socket_trace.py"})
previous.HOST.update({"host.py": HERE / "host.py", "diagnose_host.py": OLD / "host.py"})
previous.BLOCKS = {"block1": 2026120407, "block2": 2026120408}
previous.MODES = {key: previous.MODES[key] for key in ("B", "C")}
cost = previous.cost
check = previous.check
baseline_inputs = previous.inputs


def schedule(block):
    rng = random.Random(previous.BLOCKS[block])
    slots = []
    for kind, copies in (("timing", 3), ("profile", 1)):
        orders = ["BC", "CB"] * copies
        rng.shuffle(orders)
        for group, order in enumerate(orders, 1):
            for position, mode in enumerate(order, 1):
                slots.append(dict(id=f"{block}-{kind}-bulk-{group}-{position}-{mode}", block=block,
                                  kind=kind, workload="bulk", group=group, order=order, mode=mode,
                                  position=position))
    return slots


def inputs(args):
    reg = baseline_inputs(args)
    if args.preflight:
        reg["schedule"] = {"block1": [dict(id=f"block1-profile-short-1-{position}-{mode}", block="block1",
                             kind="profile", workload="short", group=1, order="BC", mode=mode, position=position)
                             for position, mode in enumerate("BC", 1)]}
        reg["sizes"] = {"short": 262144}
    else:
        reg["sizes"] = {"bulk": 268435456}
    reg.update(schema=2, preflight=args.preflight,
               prior_diagnosis_sha256=cost.digest(previous.WSS / "evidence/cost-diagnosis/result.json"),
               profile="paired server sendto/recvfrom entry and signed exit per TID, all FDs recorded; "
                       "established socket FD/inode selected after pairing; no loss and no unmatched events",
               decision_rule="clean paired median C/B <= 0.95 in both blocks; operational explanation requires "
                             "complete profiles and a consistent excess class per delivered GiB in both blocks; "
                             "profiled throughput is never an uninstrumented performance measurement",
               trace={"clock": "mono", "events": ["sys_enter_sendto", "sys_exit_sendto", "sys_enter_recvfrom",
                       "sys_exit_recvfrom"], "record": "<IB3xii", "trace_buffer_kib_per_cpu": 131072})
    return reg


def register(args):
    check.require(not (previous.CANON / "registration.json").exists(), "registration already exists")
    args.output.mkdir(mode=0o700, parents=True, exist_ok=True)
    check.require(args.reuse_private is not None, "pass the earlier verified block credentials")
    shutil.copytree(args.reuse_private, args.output / "private")
    reg = inputs(args)
    old_materials = cost.read(previous.WSS / "evidence/cost-diagnosis/registration.json")["materials"]
    check.require(reg["materials"] == old_materials, "the prior two public key sets differ")
    previous.CANON.mkdir(parents=True, exist_ok=True)
    cost.write(previous.CANON / "registration.json", reg)
    shutil.copyfile(previous.CANON / "registration.json", args.output / "registration.json")
    print(cost.digest(previous.CANON / "registration.json"), flush=True)


if __name__ == "__main__":
    previous.schedule = schedule
    previous.inputs = inputs
    previous.register = register
    previous.main()
