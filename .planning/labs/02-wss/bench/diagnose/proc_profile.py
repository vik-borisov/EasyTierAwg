"""Passive per-process CPU/I/O and per-established-scoped-socket operation counters."""
import os
import ipaddress
from pathlib import Path
import re
import subprocess
import time

SYSCALLS = ("read", "write", "readv", "writev", "sendto", "sendmsg", "recvfrom", "recvmsg")
TRACE = Path("/sys/kernel/tracing")


def snapshot(pid):
    root = Path("/proc") / str(pid)
    stat = (root / "stat").read_text().strip()
    parsed = stat[stat.rindex(")") + 2:].split()
    io = (root / "io").read_text()
    values = {k: int(v) for k, v in (line.split(":") for line in io.splitlines())}
    return {"pid": pid, "mono_ns": time.monotonic_ns(), "stat_raw": stat, "io_raw": io,
            "utime": int(parsed[11]), "stime": int(parsed[12]), "starttime": int(parsed[19]),
            "syscr": values["syscr"], "syscw": values["syscw"]}


def selected_socket(proc, namespace, local, remote):
    result = subprocess.run(["ip", "netns", "exec", namespace, "ss", "-Hntp", "state", "established"],
                            check=True, text=True, capture_output=True)
    root = Path("/proc") / str(proc.pid)
    def endpoint(field):
        address, port = field.split(":")
        raw = bytes.fromhex(address)
        ip = ipaddress.ip_address(b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4)))
        return f"{getattr(ip, 'ipv4_mapped', None) or ip}:{int(port, 16)}"
    for table in ("tcp", "tcp6"):
        for line in (root / "net" / table).read_text().splitlines()[1:]:
            fields = line.split()
            if fields[3] != "01" or (endpoint(fields[1]), endpoint(fields[2])) != (local, remote):
                continue
            inode = f"socket:[{fields[9]}]"
            for entry in (root / "fd").iterdir():
                try:
                    link = os.readlink(entry)
                except FileNotFoundError:
                    continue
                if link == inode:
                    fd = int(entry.name)
                    ss = [s for s in result.stdout.splitlines() if f"pid={proc.pid},fd={fd})" in s]
                    return {"pid": proc.pid, "fd": fd, "fd_link": inode, "local": local, "remote": remote,
                            "proc_table": table, "proc_tcp_raw": line, "ss_raw": "\n".join(ss)}
    raise ValueError(f"{proc.pid}: established socket {local} -> {remote} not found in /proc tables and FDs")


def prepare_trace(pid, fd):
    target = TRACE / "instances" / f"wss-diagnosis-{pid}"
    result = {"available": False, "pid": pid, "fd": fd,
              "tids": sorted(int(p.name) for p in (Path("/proc") / str(pid) / "task").iterdir())}
    enabled = []
    try:
        if not (TRACE / "instances").exists():
            subprocess.run(["mount", "-t", "tracefs", "tracefs", str(TRACE)], check=True,
                           text=True, capture_output=True)
        target.mkdir()
        # A trace instance is scoped to one core and the FD proven by ss.
        # The histogram stores only syscall-entry counts, with no payload data.
        tasks = " || ".join(f"common_pid == {tid}" for tid in result["tids"])
        for name in SYSCALLS:
            event = target / "events/syscalls" / ("sys_enter_" + name)
            trigger = f"hist:keys=common_pid,fd if fd == {fd} && ({tasks})"
            (event / "trigger").write_text(trigger)
            enabled.append((name, trigger))
        result["available"] = True
    except (OSError, ValueError, subprocess.SubprocessError) as err:
        result["error"] = str(err)
    return target, enabled, result


def finish_trace(trace):
    target, enabled, result = trace
    result["histograms"] = {}
    try:
        if result["available"]:
            for name, _ in enabled:
                report = (target / "events/syscalls" / ("sys_enter_" + name) / "hist").read_text()
                lines = re.findall(r"^\s*Hits:\s*(\d+)\s*$", report, re.M)
                if len(lines) != 1:
                    raise ValueError(f"unreadable kernel histogram for {name}")
                result["histograms"][name] = {"hits": int(lines[0]), "raw": report}
            result["tids_after"] = sorted(int(p.name) for p in (Path("/proc") / str(result["pid"]) / "task").iterdir())
    except (OSError, ValueError) as err:
        result.update(available=False, error=str(err))
    finally:
        for name, trigger in reversed(enabled):
            event = target / "events/syscalls" / ("sys_enter_" + name)
            try:
                (event / "trigger").write_text("!" + trigger)
            except OSError:
                pass
        if target.exists():
            try:
                target.rmdir()
            except OSError as err:
                result["cleanup_error"] = str(err)
    return result
