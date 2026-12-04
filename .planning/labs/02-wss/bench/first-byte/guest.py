#!/usr/bin/env python3
"""Measure peer visibility and first-byte timing using the existing nested WSS fixture."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import resource
import subprocess
import time
from unittest.mock import patch

import control_guest

diag = control_guest.fixture
fixture = diag.fixture
original_measure = diag.measure
NOW = time.monotonic_ns
ANSI = re.compile(r"\x1b\[[0-9;]*m")
STAMP = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z| ?[+-]\d\d:\d\d)?")
CAPTURE = ("udp port 53 or (tcp port 4433 and (tcp[tcpflags] & (tcp-syn|tcp-rst) != 0 or "
           "(tcp[tcpflags] = tcp-ack and ip[2:2] = ((ip[0] & 15) << 2) + ((tcp[12] & 240) >> 2)) or "
           "tcp[((tcp[12]&0xf0)>>2)] = 22))")


def calibration():
    before = NOW()
    wall = time.time_ns()
    return {"mono_before_ns": before, "real_ns": wall, "mono_after_ns": NOW()}


def cpu():
    stat = resource.getrusage(resource.RUSAGE_CHILDREN)
    return round(1e9 * (stat.ru_utime + stat.ru_stime))


def selected_rows(stdout):
    rows = json.loads(stdout)
    return [{"peer_id": peer.get("peer_id"), "conns": [
        {"is_closed": c.get("is_closed", False), "tunnel": c.get("tunnel"),
         "conn_id": c.get("conn_id")} for c in (peer.get("peer") or {}).get("conns", [])]} for peer in rows]


def source_events(proc, role, log):
    # Keep only application-generated messages whose fields concern this synthetic WSS session.
    kinds = (("wss_ech=accepted", "ech_accepted"), ("wss_server_write_buffer=", "buffer_selected"),
             ("new peer connection added", "peer_conn_added_subscriber"),
             ("new connection accepted", "connection_accepted_subscriber"))
    events = []
    with log.open(errors="replace") as data:
        for line in data:
            line = ANSI.sub("", line).strip()
            match = next(((prefix, kind) for prefix, kind in kinds if prefix in line), None)
            if not match:
                continue
            stamp = STAMP.search(line)
            prefix, kind = match
            text = line if kind.endswith("_subscriber") else line[line.index(prefix):]
            events.append(dict(kind=kind, wall_stamp=stamp[0] if stamp else None, line=text))
    return {"pid": proc.pid, "role": role, "events": events}


def measure(slot, reg, *args):
    root = diag.OUT / "slots" / slot["id"]
    detailed = slot["instrumented"]
    t = {"schema": 1, "clock": "CLOCK_MONOTONIC", "clock_samples": [calibration()], "polls": [],
         "routes": [], "source_events": {}, "sender_launch": {}, "observer_work_ns": 0}
    live = {}
    wait, command = fixture.lab.wait_for, fixture.lab.command
    process_record = diag.process_record

    def recorded(proc, role, namespace, log, folder, executable):
        t["source_events"][role] = source_events(proc, role, log)
        return process_record(proc, role, namespace, log, folder, executable)

    def observe(predicate, seconds, processes=()):
        if "ready_tunnels" not in predicate.__code__.co_names:
            return wait(predicate, seconds, processes)
        interval = reg["poll_interval_ms"][slot["readiness"]] / 1000
        deadline = time.monotonic() + seconds
        t["readiness_start_ns"] = NOW()
        while True:
            if any(p.poll() is not None for p in processes):
                raise RuntimeError("core exited before readiness")
            sample = {"start_ns": NOW(), "cli": []}
            live["poll"] = sample
            try:
                result = predicate()
            finally:
                del live["poll"]
            sample["end_ns"] = NOW()
            sample["positive"] = bool(result)
            if detailed:
                t["polls"].append(sample)
            if result or time.monotonic() >= deadline:
                t["detection_ns"] = NOW()
                return result
            sample["sleep_begin_ns"] = NOW()
            time.sleep(interval)
            sample["sleep_end_ns"] = NOW()

    def timed(*argv, **kw):
        poll = live.get("poll")
        query = poll is not None and "peer" in argv and "list" in argv
        route = len(argv) > 5 and tuple(argv[3:6]) == ("-4", "route", "get")
        sender = len(argv) >= 3 and Path(argv[1]).name == "transfer.py" and argv[2] == "client"
        if not (query and detailed or route or sender):
            return command(*argv, **kw)
        if query:
            role = ("client", "server")[len(poll["cli"])]
            snap = {"role": role, "namespace": kw["ns"], "cpu_before_ns": cpu(), "t0_ns": NOW()}
            try:
                answer = command(*argv, **kw)
            except subprocess.TimeoutExpired:
                snap.update(t1_ns=NOW(), cpu_after_ns=cpu(), rc=None, timed_out=True, rows=None)
                poll["cli"].append(snap)
                raise
            end = NOW()
            snap.update(t1_ns=end, cpu_after_ns=cpu(), rc=answer.returncode, timed_out=False,
                        rows=selected_rows(answer.stdout) if answer.returncode == 0 else None)
            poll["cli"].append(snap)
            t["observer_work_ns"] += NOW()-end
            return answer
        start = NOW()
        answer = command(*argv, **kw)
        end = NOW()
        if route:
            t["routes"].append({"namespace": argv[2], "target": argv[6], "t0_ns": start, "t1_ns": end,
                                "output": answer.stdout.strip(), "rc": answer.returncode})
        else:
            t["sender_launch"] = {"command_start_ns": start, "command_end_ns": end, "namespace": kw["ns"]}
        return answer

    with ExitStack() as stack:
        for obj, name, value in ((diag, "process_record", recorded), (diag, "CAPTURE", CAPTURE),
                                 (fixture.lab, "wait_for", observe), (fixture.lab, "command", timed)):
            stack.enter_context(patch.object(obj, name, value))
        original_measure(slot, reg, *args)
    t["clock_samples"].append(calibration())
    diag.write(root / "timeline.json", t)


diag.measure = measure

if __name__ == "__main__":
    diag.main()
