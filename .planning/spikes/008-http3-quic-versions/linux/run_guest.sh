#!/bin/sh
set -eu

test "$(ls /sys/class/net)" = lo
test -z "$(ip -4 route show default)"
test -z "$(ip -6 route show default)"
test "$(uname -m)" = aarch64
{
    uname -srm
    python3 --version
    ip -br link | sed 's/[[:blank:]]*$//'
} >evidence/guest-environment.txt
python3 -c 'import sys; assert sys.version_info[:2] == (3, 12)'

mkdir wheels modules
tar -xf /run/lab-seed/wheels.tar -C wheels
for wheel in wheels/*.whl; do
    python3 -m zipfile -e "$wheel" modules
done
export PYTHONPATH="$PWD/modules"
cp /run/lab-seed/compare.py .

main=0
replay=0
python3 -B compare.py --trials 12 --seed 20261202 --output evidence/main.json \
    >evidence/main.stdout.log 2>evidence/main.stderr.log || main=$?
python3 -B compare.py --trials 6 --seed 20261203 --output evidence/replay.json \
    >evidence/replay.stdout.log 2>evidence/replay.stderr.log || replay=$?
printf 'main=%s replay=%s\n' "$main" "$replay"
test "$main" = 0 && test "$replay" = 0
