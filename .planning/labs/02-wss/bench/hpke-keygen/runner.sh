#!/bin/bash
set -euo pipefail
test "$(ls /sys/class/net)" = lo
test -z "$(ip -4 route show default)"
test -z "$(ip -6 route show default)"
test "$(uname -m)" = aarch64
ulimit -c 0
exec python3 -B -u /run/lab-seed/run_lab.py
