#!/usr/bin/env python3
"""Operator-side gate for collected slots before the independent phase evaluation."""
from collections import Counter
import importlib.util
import json
from pathlib import Path
import re
import sys

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("diag_cost",HERE.parent/"diagnose/verify.py")
diag=importlib.util.module_from_spec(spec)
spec.loader.exec_module(diag)


def main(path, block):
    registration=diag.read(path/"registration.json")
    evidence=path/block/"evidence"
    diag.verify_meta(evidence,registration,block,diag.file_digest(path/"registration.json"))
    diag.verify_storage(evidence,registration)
    diag.verify_public(evidence,registration["materials"][block])
    diag.MODES.update(registration["modes"])
    kinds, totals = Counter(), Counter()
    for slot in registration["schedule"][block]:
        folder=evidence/"slots"/slot["id"]
        row=diag.read(folder/"row.json")
        timeline=diag.read(folder/"timeline.json")
        verified=diag.verify_slot(folder,slot,registration,evidence)
        diag.require(verified["ok"],str(verified))
        crypto=diag.read(folder/"processes.json")
        server,client=row["dial"]["server_socket"]
        setting=registration["modes"][slot["mode"]]["server_write_buffer"]
        diag.require(crypto["server"]["write_buffer_env"]==setting and crypto["client"]["write_buffer_env"] is None,
                     "incorrect buffer environment")
        if slot["mode"]!="A":
            marker=f"wss_server_write_buffer={setting or '0'} role=server local_addr={server} peer_addr={client}"
            diag.require(marker in crypto["server"]["write_buffer_markers"],"no buffer marker on delivering socket")
        start, first=row["start_ns"],row["a_to_b"]["first_byte_ns"]
        detect=timeline["detection_ns"]
        routes=timeline["routes"]
        launch=timeline["sender_launch"]["command_start_ns"]
        send=row["b_to_a"]["first_sendall_begin_ns"]
        diag.require(len(routes)==2 and start < timeline["readiness_start_ns"] <= detect <= routes[0]["t0_ns"] and
                     routes[0]["t1_ns"] <= routes[1]["t0_ns"] <= routes[1]["t1_ns"] <= launch <= send <= first
                     and [r["output"] for r in routes] == row["routes"], "invalid monotonic stage order or TUN routes")
        if slot["instrumented"]:
            polls=timeline["polls"]
            diag.require(polls and polls[-1]["positive"] and all(not p["positive"] for p in polls[:-1]),
                         "missing terminal readiness observations")
            for p in polls:
                cli=p["cli"]
                diag.require(len(cli)==2 and [c["role"] for c in cli]==["client","server"] and
                             p["start_ns"]<=cli[0]["t0_ns"]<=cli[0]["t1_ns"]<=cli[1]["t0_ns"]<=cli[1]["t1_ns"]<=p["end_ns"],
                             "CLI order differs")
            for side, snap in zip(row["tunnels"],polls[-1]["cli"]):
                active=[c["tunnel"] for p in snap["rows"] for c in p["conns"] if c.get("tunnel") and not c["is_closed"]]
                diag.require(active==side, "terminal CLI differs from delivered socket")
            totals["full_poll_passes"]+=len(polls)
        else:
            diag.require(not timeline["polls"],"minimal observer retained query records")
        for role,proof in timeline["source_events"].items():
            diag.require(proof["pid"]==crypto[role]["pid"],"wrong log source PID")
            kinds.update(event["kind"] for event in proof["events"])
        diag.require(all(start<=q["request_parsing_ns"]<=q["response_prepared_ns"] for q in row["dns"]["queries"]),
                     "DNS fixture clock differs from guest monotonic")
        totals[slot["kind"]]+=1
    print(json.dumps({"block":block,"counts":totals,"source_events":kinds},sort_keys=True))


if __name__=="__main__":
    main(Path(sys.argv[1]),sys.argv[2])
