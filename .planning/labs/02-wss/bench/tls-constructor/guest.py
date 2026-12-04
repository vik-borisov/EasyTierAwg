#!/usr/bin/env python3
"""Collect native constructor spans on the exact WSS client and calibrate the two guest clocks."""
from contextlib import ExitStack
import os
from pathlib import Path
import sys
import threading
import time
from unittest.mock import patch

import client_probe_guest as previous

original = previous.original
SWITCH = "EASYTIER_LAB_WSS_TLS_CONSTRUCTOR_PROBE"
PREFIX = "wss_tls_constructor_probe=stage "
FIELDS = {"wss_tls_constructor_probe", "role", "local_addr", "peer_addr", "ech", "stage", "parent",
          "seq", "depth", "clock", "cpu_clock", "start_ns", "end_ns", "cpu_start_ns", "cpu_end_ns",
          "thread_start", "thread_end", "clock_valid"}
SAMPLES = 128


def samples():
    rows = []
    wall = time.CLOCK_MONOTONIC
    thread_cpu = time.CLOCK_THREAD_CPUTIME_ID
    for _ in range(SAMPLES):
        thread_start = threading.get_native_id()
        start = time.clock_gettime_ns(wall)
        cpu_start = time.clock_gettime_ns(thread_cpu)
        cpu_end = time.clock_gettime_ns(thread_cpu)
        end = time.clock_gettime_ns(wall)
        thread_end = threading.get_native_id()
        rows.append(dict(thread_start=thread_start, start_ns=start, cpu_start_ns=cpu_start,
                         cpu_end_ns=cpu_end, end_ns=end, thread_end=thread_end))
    return rows


def measure(slot, reg, *args):
    diag = original.diag
    launcher, process_record = original.fixture.wss.launch, diag.process_record

    def scoped(stack, namespace, log, *argv):
        if log.name not in ("peer-0.log", "peer-1.log"):
            return launcher(stack, namespace, log, *argv)
        setting = [SWITCH + "=on"] if log.name == "peer-0.log" and slot["probe"] else ["-u", SWITCH]
        return launcher(stack, namespace, log, "env", *setting, *argv)

    def recorded(proc, role, ns, log, folder, executable):
        value = process_record(proc, role, ns, log, folder, executable)
        root = Path("/proc") / str(proc.pid)
        raw = (root / "environ").read_bytes().split(b"\0")
        flags = [os.fsdecode(item.split(b"=", 1)[1]) for item in raw if item.startswith(os.fsencode(SWITCH + "="))]
        if len(flags) > 1:
            raise ValueError("duplicate constructor probe setting")
        markers = []
        with log.open(errors="replace") as stream:
            for line in stream:
                plain = original.ANSI.sub("", line).strip()
                if PREFIX in plain:
                    marker = plain[plain.index(PREFIX):]
                    names = [entry.partition("=")[0] for entry in marker.split()]
                    if set(names) != FIELDS or len(names) != len(FIELDS):
                        raise ValueError("unexpected constructor marker fields")
                    markers.append(marker)
        return {**value, "constructor_probe_env": flags[0] if flags else None,
                "constructor_probe_markers": markers, "task_tids": sorted(int(p.name) for p in (root / "task").iterdir())}

    with ExitStack() as stack:
        stack.enter_context(patch.object(original.fixture.wss, "launch", scoped))
        stack.enter_context(patch.object(diag, "process_record", recorded))
        previous.measure(slot, reg, *args)


original.diag.measure = measure
if __name__ == "__main__":
    if "--wss-probe" in sys.argv:
        original.diag.main()
    else:
        calibration = dict(schema=1, clock="CLOCK_MONOTONIC", cpu_clock="CLOCK_THREAD_CPUTIME_ID",
                           clock_resolution_ns=round(1e9 * time.clock_getres(time.CLOCK_MONOTONIC)),
                           cpu_resolution_ns=round(1e9 * time.clock_getres(time.CLOCK_THREAD_CPUTIME_ID)),
                           clk_tck=os.sysconf("SC_CLK_TCK"), phases={"before": samples()})
        try:
            original.diag.main()
        finally:
            calibration["phases"]["after"] = samples()
            original.diag.write(original.diag.OUT / "clock-calibration.json", calibration)
