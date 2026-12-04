#!/usr/bin/env python3
"""Execute a new gated native key generator for every preregistered slot on this guest."""
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import time

SEED = Path("/run/lab-seed")
OUT = Path.cwd() / "evidence"


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write(path, value):
    with path.open("x") as stream:
        print(json.dumps(value, indent=2, sort_keys=True), file=stream)


def execute(argv, out, err, gated):
    before = time.monotonic_ns()
    pid = exe = elf_hash = cmdline = start_ticks = tids = rc = gate_ns = proof_end = None
    errors = []
    timed_out = False
    with out.open("xb") as stdout, err.open("xb") as stderr:
        try:
            with subprocess.Popen(argv, stdin=subprocess.PIPE if gated else subprocess.DEVNULL,
                                  stdout=stdout, stderr=stderr) as child:
                pid = child.pid
                proc = Path("/proc") / str(pid)
                try:
                    exe = os.readlink(proc / "exe")
                    elf_hash = digest(proc / "exe")
                    cmdline = [os.fsdecode(p) for p in (proc / "cmdline").read_bytes().split(b"\0") if p]
                    tids = sorted(int(p.name) for p in (proc / "task").iterdir())
                    start_ticks = int((proc / "stat").read_text().rsplit(")", 1)[1].split()[19])
                except (OSError, ValueError, IndexError) as exc:
                    errors.append("proc: " + str(exc))
                proof_end = time.monotonic_ns()
                if gated:
                    try:
                        gate_ns = time.monotonic_ns()
                        child.stdin.write(b"G")
                        child.stdin.close()
                    except (OSError, ValueError) as exc:
                        errors.append("stdin: " + str(exc))
                try:
                    rc = child.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    child.kill()
                    rc = child.wait()
        except OSError as exc:
            errors.append("exec: " + str(exc))
    after = time.monotonic_ns()
    return {"pid": pid, "exe_path": exe, "exe_sha256": elf_hash, "requested_argv": argv, "cmdline": cmdline,
            "task_tids": tids, "proc_start_ticks": start_ticks, "start_ns": before, "proof_end_ns": proof_end,
            "gate_release_ns": gate_ns, "end_ns": after, "returncode": rc, "exit_code": rc if rc is not None and rc>=0 else None,
            "signal": -rc if rc is not None and rc<0 else None, "timeout": timed_out, "errors": errors,
            "output": out.name, "output_sha256": digest(out), "stderr": err.name, "stderr_sha256": digest(err)}


def calibrate(helper, phase):
    return execute([str(helper)], OUT/f"native-clock-{phase}.json", OUT/f"native-clock-{phase}.stderr", False)


def trial(program, slot, boot_id):
    folder = OUT / "slots" / slot["id"]
    folder.mkdir()
    argv = [str(program), "--mode", slot["mode"], "--probe", "on" if slot["probe"] else "off",
            "--slot-id", slot["id"], "--wait-stdin"]
    record = execute(argv, folder/"stdout.json", folder/"stderr.log", True)
    complete = False
    try:
        data = json.loads((folder/"stdout.json").read_bytes())
        complete = isinstance(data, dict) and data.get("complete") is True
    except (ValueError, UnicodeDecodeError):
        pass
    ok = not record["errors"] and not record["timeout"] and record["returncode"] == 0 and complete
    write(folder/"process.json", {**slot, **record, "boot_id": boot_id, "launch_id": boot_id+"/"+slot["id"],
          "status": "complete" if ok else "unusable", "native_complete": complete})
    print(slot["id"], "complete" if ok else "unusable", record["returncode"], flush=True)


def main():
    reg = json.loads((SEED/"registration.json").read_bytes())
    block = (SEED/"block").read_text()
    scripts = {name: digest(SEED/name) for name in reg["guest_scripts_sha256"]}
    if scripts != reg["guest_scripts_sha256"]:
        raise ValueError("actual guest scripts differ from preregistration")
    executables = {}
    for name, expected in reg["executables"].items():
        path = Path.cwd()/name
        shutil.copyfile(SEED/name, path)
        path.chmod(0o700)
        executables[name] = digest(path)
        if executables[name] != expected:
            raise ValueError(f"{name}: actual ELF differs from preregistration")
    boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    links = sorted(p.name for p in Path("/sys/class/net").iterdir())
    if links != ["lo"] or platform.machine() != "aarch64":
        raise ValueError("the isolated ARM64 guest is required")
    write(OUT/"meta.json", {"block": block, "boot_id": boot_id, "machine": platform.machine(),
          "kernel_release": platform.release(), "vcpus": os.cpu_count(), "clk_tck": os.sysconf("SC_CLK_TCK"),
          "initial_interfaces": links, "registration_sha256": digest(SEED/"registration.json"),
          "guest_scripts_sha256": scripts, "executables": executables, "parent_pid": os.getpid()})
    (OUT/"slots").mkdir()
    helper,program = Path.cwd()/"clock-calibration",Path.cwd()/"hpke-keygen"
    wrapper = {"schema": 2, "helper": helper.name, "helper_sha256": executables[helper.name],
               "phases": {"before": calibrate(helper, "before")}}
    try:
        for slot in reg["schedule"][block]:
            trial(program, slot, boot_id)
    finally:
        wrapper["phases"]["after"] = calibrate(helper, "after")
        write(OUT/"clock-calibration.json", wrapper)


if __name__ == "__main__":
    main()
