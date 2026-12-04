#!/usr/bin/env python3
"""Change only the registered post-ECH write-buffer option on the native WSS server."""
from contextlib import ExitStack
import os
from pathlib import Path
from unittest.mock import patch

import socket_guest

fixture = socket_guest.previous
SWITCH = "EASYTIER_LAB_WSS_SERVER_WRITE_BUFFER"
PREFIX = "wss_server_write_buffer="
socket_measure = fixture.measure


def measure(slot, reg, *args):
    setting = reg["modes"][slot["mode"]]["server_write_buffer"]
    launch = fixture.fixture.wss.launch
    process_record = fixture.process_record

    def scoped(stack, namespace, log, *argv):
        if log.name not in ("peer-0.log", "peer-1.log"):
            return launch(stack, namespace, log, *argv)
        option = [SWITCH + "=" + setting] if log.name == "peer-1.log" and setting else ["-u", SWITCH]
        return launch(stack, namespace, log, "env", *option, *argv)

    def recorded(proc, role, ns, log, folder, executable):
        value = process_record(proc, role, ns, log, folder, executable)
        entries = (Path("/proc") / str(proc.pid) / "environ").read_bytes().split(b"\0")
        flags = [os.fsdecode(item.split(b"=", 1)[1]) for item in entries if item.startswith(os.fsencode(SWITCH + "="))]
        if len(flags) > 1:
            raise ValueError("duplicate write-buffer parameter")
        markers = []
        with log.open(errors="replace") as stream:
            for line in stream:
                if PREFIX in line:
                    markers.append(line[line.index(PREFIX):].strip())
        return {**value, "write_buffer_env": flags[0] if flags else None, "write_buffer_markers": markers}

    with ExitStack() as stack:
        stack.enter_context(patch.object(fixture.fixture.wss, "launch", scoped))
        stack.enter_context(patch.object(fixture, "process_record", recorded))
        return socket_measure(slot, reg, *args)


fixture.measure = measure

if __name__ == "__main__":
    fixture.main()
