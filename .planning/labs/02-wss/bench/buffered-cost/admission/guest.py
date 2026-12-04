#!/usr/bin/env python3
"""Decorate the accepted native admission fixture with the exact server write-buffer setting."""

import json
import os
from pathlib import Path
import runpy

import wss_guest as native


SWITCH = "EASYTIER_LAB_WSS_SERVER_WRITE_BUFFER"
PREFIX = "wss_server_write_buffer="
p = native.pilot
launch = p.wss.launch
process_record = native.process_record


def buffered_launch(stack, namespace, log, *args):
    if log.name not in ("peer-0.log", "peer-1.log"):
        return launch(stack, namespace, log, *args)
    candidate = any(Path(str(argument)).name == "candidate-core" for argument in args)
    option = [SWITCH + "=16384"] if candidate and log.name == "peer-1.log" else ["-u", SWITCH]
    return launch(stack, namespace, log, "env", *option, *args)


def recorded(process, role, namespace, log, folder, executable, staged_hash):
    proof = process_record(process, role, namespace, log, folder, executable, staged_hash)
    proc = Path("/proc") / str(process.pid)
    entries = (proc / "environ").read_bytes().split(b"\0")
    values = [os.fsdecode(entry.split(b"=", 1)[1]) for entry in entries
              if entry.startswith(os.fsencode(SWITCH + "="))]
    if len(values) > 1:
        raise ValueError("duplicate write-buffer variable")
    markers = []
    for line in log.read_text(errors="replace").splitlines():
        line = native.ANSI.sub("", line)
        if PREFIX in line:
            markers.append(line[line.index(PREFIX):].strip())
    return {**proof, "actual_core_sha256": p.digest(proc / "exe"),
            "write_buffer_env": values[0] if values else None, "write_buffer_markers": markers}


interfaces = sorted(path.name for path in Path("/sys/class/net").iterdir())
routes = {family: p.CMD("ip", family, "route", "show", "default").stdout.strip()
          for family in ("-4", "-6")}
if interfaces != ["lo"] or any(routes.values()):
    raise ValueError("the admission guest must have no NIC or default route")
p.write_json(p.OUT / "guest-environment.json",
             {"initial_interfaces": interfaces, "default_routes": routes,
              "arch": os.uname().machine,
              "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip()})
p.wss.launch = buffered_launch
native.process_record = recorded
runpy.run_path(str(Path(__file__).with_name("native_interop_guest.py")), run_name="__main__")
