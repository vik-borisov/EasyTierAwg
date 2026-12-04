#!/bin/bash
set -euo pipefail
test "$(ls /sys/class/net)" = lo
test -z "$(ip -4 route show default)"
test -z "$(ip -6 route show default)"
test -c /dev/net/tun
test "$(uname -m)" = aarch64
for role in main candidate; do
  for app in core cli; do
    install -m 755 "/run/lab-seed/$role-$app" "./$role-$app"
  done
done
python3 -B -u /run/lab-seed/run_lab.py
