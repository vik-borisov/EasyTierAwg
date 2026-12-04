"""Collect only lengths, descriptors and signed results of the native server socket calls."""
import gzip
import os
from pathlib import Path
import re
import struct
import time

from proc_profile import TRACE

RECORD = struct.Struct("<IB3xii")
EVENTS = ("sys_enter_sendto", "sys_exit_sendto", "sys_enter_recvfrom", "sys_exit_recvfrom")
# The syscall tracer's human rendering prints argument and return words in hex.
HEADER = re.compile(r"-(\d+)\s+(?:\(\s*\d+\)\s+)?\[\d+\][^\n]*?\d+\.\d+:\s*(.*)")
ENTER = re.compile(r"(?:sys_)?(sendto|recvfrom)\((.*)\)$")
EXIT = re.compile(r"(?:sys_)?(sendto|recvfrom)\s*->\s*(?:0x)?([\da-fA-F]+)$")
ARG = re.compile(r"(?:^|,\s*)(fd|len|size)\s*:\s*(?:0x)?([\da-fA-F]+)(?=\s*[,)]|$)")


def tasks(pid):
    return sorted(int(p.name) for p in (Path("/proc") / str(pid) / "task").iterdir())


def stats(instance):
    return {p.parent.name: p.read_text() for p in sorted((instance / "per_cpu").glob("cpu*/stats"))}


def stats_values(text):
    return {k.strip(): int(v.strip()) for k, v in (line.split(":", 1) for line in text.splitlines())
            if v.strip().isdigit()}


def switch(instance, enabled):
    before = time.monotonic_ns()
    (instance / "tracing_on").write_text("1" if enabled else "0")
    return [before, time.monotonic_ns()]


def start(pid, fd, root):
    instance = TRACE / "instances" / f"wss-socket-{pid}"
    instance.mkdir()
    meta = {"pid": pid, "fd": fd, "tids": tasks(pid), "event_filters": {}, "formats": {},
            "schema": 1, "record": "<IB3xii", "trace_clock": "mono"}
    try:
        switch(instance, False)
        (instance / "trace_clock").write_text("mono")
        (instance / "buffer_size_kb").write_text("131072")
        meta["buffer_size_kb"] = (instance / "buffer_size_kb").read_text().strip()
        (instance / "set_event_pid").write_text(" ".join(map(str, meta["tids"])))
        meta["set_event_pid"] = (instance / "set_event_pid").read_text()
        for name in EVENTS:
            path = instance / "events/syscalls" / name
            meta["formats"][name] = (path / "format").read_text()
            meta["event_filters"][name] = (path / "filter").read_text().strip()
            (path / "enable").write_text("1")
        meta["enabled"] = (instance / "set_event").read_text().splitlines()
        meta["clock_raw"] = (instance / "trace_clock").read_text()
        (instance / "trace").write_text("")
        meta["stats_before"] = stats(instance)
        meta["start_bracket_ns"] = switch(instance, True)
        return instance, root, meta
    except Exception:
        instance.rmdir()
        raise


def freeze(trace):
    instance, root, meta = trace
    meta["end_bracket_ns"] = switch(instance, False)
    meta["stats_after"] = stats(instance)
    meta["tids_after"] = tasks(meta["pid"])
    meta["fd_link_after"] = os.readlink(f"/proc/{meta['pid']}/fd/{meta['fd']}")


def parse(text):
    prefix = HEADER.search(text)
    if not prefix:
        raise ValueError(f"unrecognised trace line: {text[:240]}")
    tid, call = int(prefix[1]), prefix[2].strip()
    match = ENTER.fullmatch(call)
    if match:
        args = {k: int(v, 16) for k, v in ARG.findall(match[2])}
        return tid, 1 if match[1] == "sendto" else 3, args["fd"], args.get("len", args.get("size"))
    match = EXIT.fullmatch(call)
    if not match:
        raise ValueError(f"unrecognised syscall rendering: {call[:240]}")
    result = int(match[2], 16)
    if result >= (1 << 63):
        result -= 1 << 64
    return tid, 2 if match[1] == "sendto" else 4, result, 0


def collect(trace, write):
    instance, root, meta = trace
    count = 0
    try:
        cpu = [stats_values(s) for s in meta["stats_after"].values()]
        with (instance / "trace").open() as source, gzip.open(root / "server-events.bin.gz", "xb",
                                                            compresslevel=1) as output:
            for line in source:
                if not line.strip() or line.startswith("#"):
                    continue
                output.write(RECORD.pack(*parse(line)))
                count += 1
        meta["records"] = count
        meta["kernel_entries"] = sum(s["entries"] for s in cpu)
        meta["clean"] = (count == meta["kernel_entries"] and meta["tids"] == meta["tids_after"]
                         and all(s["overrun"] == s["commit overrun"] == s["dropped events"] == 0 for s in cpu))
    except Exception as error:
        meta.update(clean=False, error=f"{type(error).__name__}: {error}")
    finally:
        write(root / "server-syscalls.json", meta)
        instance.rmdir()
