#!/usr/bin/env python3
"""Retain the previous clean transfer fixture and add a passive server-only exit trace."""
from contextlib import ExitStack
import sys
from unittest.mock import patch

import diagnose_guest as previous
import proc_profile
import socket_trace


def measure(slot, *args):
    if slot["kind"] != "profile":
        return original_measure(slot, *args)
    root = previous.OUT / "slots" / slot["id"]
    server, deferred = {}, []
    select, prepare, finish = proc_profile.selected_socket, proc_profile.prepare_trace, proc_profile.finish_trace

    def selected(proc, namespace, local, remote):
        sock = select(proc, namespace, local, remote)
        if local.rsplit(":", 1)[1] == str(previous.fixture.PORT):
            server.update(sock)
        return sock

    def start(pid, fd):
        counter = prepare(pid, fd)
        detail = socket_trace.start(pid, fd, root) if pid == server.get("pid") else None
        return counter, detail

    def stop(trace):
        counter, detail = trace
        if detail:
            socket_trace.freeze(detail)
            deferred.append(detail)
        return finish(counter)

    with ExitStack() as stack:
        stack.enter_context(patch.object(proc_profile, "selected_socket", selected))
        stack.enter_context(patch.object(proc_profile, "prepare_trace", start))
        stack.enter_context(patch.object(proc_profile, "finish_trace", stop))
        original_measure(slot, *args)
    for detail in deferred:
        socket_trace.collect(detail, previous.write)


original_measure = previous.measure
previous.measure = measure

if __name__ == "__main__":
    previous.main()
