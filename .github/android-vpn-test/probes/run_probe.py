"""Run one network probe on an explicitly selected emulator and print its result."""
import argparse
import ipaddress
import json
import re
import secrets
import subprocess
import sys
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("variant", choices=("alpha", "beta"))
    parser.add_argument("ip", type=ipaddress.ip_address)
    parser.add_argument("host")
    parser.add_argument("port", type=int)
    parser.add_argument("--marker", required=True)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--adb", default="adb")
    args = parser.parse_args()
    if not re.fullmatch(r"emulator-\d+", args.serial):
        parser.error("select an emulator serial")
    if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", args.host) or not 1 <= args.port <= 65535:
        parser.error("invalid host or port")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", args.marker):
        parser.error("invalid fixture marker")
    package = "org.easytier.tools.uidprobe." + args.variant
    case = secrets.token_hex(12)
    adb = [args.adb, "-s", args.serial]
    subprocess.run(adb + [
        "shell", "am", "start", "-W", "-n", package + "/org.easytier.tools.probe.ProbeActivity",
        "--es", "id", case, "--es", "ip", str(args.ip), "--es", "host", args.host,
        "--ei", "port", str(args.port), "--es", "marker", args.marker,
    ], check=True, timeout=30, stdout=sys.stderr)
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        command = adb + ["exec-out", "run-as", package, "cat", f"files/{case}.json"]
        response = subprocess.run(command, capture_output=True, timeout=10)
        if response.returncode == 0 and response.stdout.lstrip().startswith(b"{"):
            result = json.loads(response.stdout)
            if result["id"] != case or result["package"] != package:
                raise RuntimeError("Unexpected probe result")
            print(json.dumps(result))
            return
        time.sleep(0.5)
    raise RuntimeError(f"No diagnostic result from {package}")


if __name__ == "__main__":
    main()
