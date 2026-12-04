#!/usr/bin/env python3
"""Use the native HPKE markers and run their clock reader separately before and after each VM block."""
from pathlib import Path
import os
import shutil
import subprocess
import sys
import time

import constructor_guest as previous

diag = previous.original.diag
SNAPSHOT = ("mono_before_ns", "cpu_ns", "mono_after_ns", "tid_before", "tid_after", "error_mask",
            "mono_before_errno", "cpu_errno", "mono_after_errno")
previous.PREFIX = "wss_hpke_setup_probe=stage "
previous.FIELDS = {"wss_hpke_setup_probe", "role", "local_addr", "peer_addr", "ech", "pid", "stage",
                   "parent", "seq", "depth", "clock", "cpu_clock", "clock_valid", "suite_present",
                   "kem_id", "kdf_id", "aead_id"} | {f"{edge}_{field}" for edge in ("start", "end") for field in SNAPSHOT}


def calibrate(helper, phase):
    output = diag.OUT / f"native-clock-{phase}.json"
    stderr = diag.OUT / f"native-clock-{phase}.stderr"
    start = time.monotonic_ns()
    pid = exe_path = exe_sha256 = status = None
    timeout = False
    with output.open("xb") as out, stderr.open("xb") as err:
        try:
            with subprocess.Popen([str(helper)], stdin=subprocess.DEVNULL, stdout=out, stderr=err) as proc:
                pid = proc.pid
                process_exe = Path("/proc") / str(pid) / "exe"
                try:
                    exe_path = os.readlink(process_exe)
                    exe_sha256 = diag.digest(process_exe)
                except OSError as exc:
                    err.write(f"cannot record running calibration ELF: {exc}\n".encode())
                try:
                    status = proc.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    timeout = True
                    proc.kill()
                    status = proc.wait()
        except OSError as exc:
            err.write(f"cannot start calibration ELF: {exc}\n".encode())
    end = time.monotonic_ns()
    return {"pid": pid, "exe_path": exe_path, "exe_sha256": exe_sha256, "start_ns": start,
            "end_ns": end, "returncode": status, "timeout": timeout, "output": output.name,
            "output_sha256": diag.digest(output), "stderr": stderr.name, "stderr_sha256": diag.digest(stderr)}


def main():
    if "--wss-probe" in sys.argv:
        return diag.main()
    helper = Path.cwd() / "clock-calibration"
    shutil.copyfile(diag.SEED / helper.name, helper)
    helper.chmod(0o700)
    measurement = {"schema": 2, "helper": helper.name, "helper_sha256": diag.digest(helper),
                   "phases": {"before": calibrate(helper, "before")}}
    try:
        diag.main()
    finally:
        measurement["phases"]["after"] = calibrate(helper, "after")
        diag.write(diag.OUT / "clock-calibration.json", measurement)


if __name__ == "__main__":
    main()
