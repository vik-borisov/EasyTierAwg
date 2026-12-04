#!/bin/bash
set -euo pipefail
trap 'echo "Failed stage at line $LINENO, rc=$?"' ERR
export DEBIAN_FRONTEND=noninteractive
if command -v ethtool; then stock=true; else stock=false; fi
echo "DPI_STOCK_ETHTOOL=$stock"
# The laboratory root filesystem is small. Apt indices and downloaded archives
# are transient inputs, so keep them in guest RAM on this disposable clone.
apt-get clean
find /var/lib/apt/lists -maxdepth 1 -type f -delete
mount -t tmpfs -o size=700M tmpfs /var/lib/apt/lists
mount -t tmpfs -o size=220M tmpfs /var/cache/apt/archives
sed -i 's|http://ports.ubuntu.com|https://ports.ubuntu.com|g' /etc/apt/sources.list.d/ubuntu.sources
apt-get -o Acquire::Retries=2 update --error-on=any
apt-get -y --no-install-recommends install gcc libc6-dev pkg-config libpcap-dev libssl-dev libnetfilter-queue-dev ethtool libndpi-dev=4.2-2.1build1 libndpi4.2t64=4.2-2.1build1
python3 - "$stock" <<'PY'
import json, subprocess, sys
names = ["libndpi-dev","libndpi4.2t64","gcc","libpcap-dev","libssl-dev","libnetfilter-queue-dev","ethtool"]
pkgs = {}
for name in names:
    version = subprocess.check_output(["dpkg-query","-W","-f=${Version}",name],text=True)
    apt = subprocess.check_output(["apt-cache","show",name+"="+version],text=True)
    digest = next((line.split()[1] for line in apt.splitlines() if line.startswith("SHA256:")), None)
    if name.startswith("libndpi") and not digest:
        raise RuntimeError(f"No signed package index record for {name} {version}: {apt}")
    pkgs[name] = dict(version=version,sha256=digest)
print("DPI_STAGE_OK",json.dumps(dict(packages=pkgs,stock_ethtool=sys.argv[1]=="true",package_version=pkgs["libndpi4.2t64"]["version"])))
PY
sync
