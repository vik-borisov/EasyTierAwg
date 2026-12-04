#!/usr/bin/env python3
"""Enable the registered monotonic client API markers on the existing WSS timing fixture."""
from contextlib import ExitStack
import os
from pathlib import Path
from unittest.mock import patch

import original_first_byte_guest as original

SWITCH = "EASYTIER_LAB_WSS_CLIENT_SETUP_PROBE"
PREFIX = "wss_client_probe=stage "
FIELDS = {"wss_client_probe", "role", "local_addr", "peer_addr", "ech", "stage", "clock",
          "start_ns", "end_ns", "elapsed_ns", "clock_valid"}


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
        raw = (Path("/proc") / str(proc.pid) / "environ").read_bytes().split(b"\0")
        flags = [os.fsdecode(item.split(b"=", 1)[1]) for item in raw if item.startswith(os.fsencode(SWITCH + "="))]
        if len(flags) > 1:
            raise ValueError("duplicate client probe parameter")
        markers = []
        with log.open(errors="replace") as stream:
            for line in stream:
                plain = original.ANSI.sub("", line).strip()
                if PREFIX in plain:
                    marker = plain[plain.index(PREFIX):]
                    names = [pair.split("=", 1)[0] for pair in marker.split()]
                    if set(names) != FIELDS or len(names) != len(FIELDS):
                        raise ValueError("unexpected client marker fields")
                    markers.append(marker)
        return {**value, "client_probe_env": flags[0] if flags else None, "client_probe_markers": markers}

    with ExitStack() as stack:
        stack.enter_context(patch.object(original.fixture.wss, "launch", scoped))
        stack.enter_context(patch.object(diag, "process_record", recorded))
        original.measure(slot, reg, *args)


original.diag.measure = measure
if __name__ == "__main__":
    original.diag.main()
