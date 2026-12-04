#!/bin/bash
set -euo pipefail
trap 'echo "Failed at provision line $LINENO, rc=$?"' ERR
export DEBIAN_FRONTEND=noninteractive
systemctl stop apt-daily.timer apt-daily-upgrade.timer
printf '%s\n' 'Acquire::Languages "none";' >/etc/apt/apt.conf.d/99dpi-lang
sed -i 's|http://ports.ubuntu.com|https://ports.ubuntu.com|g' /etc/apt/sources.list.d/ubuntu.sources
if ! command -v gpg >/dev/null; then
    apt-get -o Acquire::Retries=2 update --error-on=any
    apt-get -y --no-install-recommends install gpg
fi
gpg --batch --show-keys --with-colons /mnt/provision/ppa.asc | awk -F: '$1=="fpr"{print $10}' | grep -Fx 121504ADE276E141AD704A75AC10378CF205C960
install -m 644 /mnt/provision/ppa.asc /usr/share/keyrings/oisf-lab.asc
printf '%s\n' 'deb [arch=arm64 signed-by=/usr/share/keyrings/oisf-lab.asc] https://ppa.launchpadcontent.net/oisf/suricata-stable/ubuntu noble main' >/etc/apt/sources.list.d/lab-oisf.list
systemctl mask suricata.service
apt-get -o Acquire::Retries=2 update --error-on=any
packages=(suricata=1:8.0.8-0ubuntu0 wireguard-tools iproute2 iptables tcpdump python3 openssl iputils-ping)
kernel=$(uname -r)
if apt-cache show "linux-modules-extra-$kernel" >/dev/null 2>&1; then
    packages+=("linux-modules-extra-$kernel")
fi
apt-get -o Acquire::Retries=2 -y --no-install-recommends install "${packages[@]}"
suricata --build-info | grep -Ei 'NFQ support:[[:space:]]*yes|Features:.*NFQ'
modprobe nfnetlink_queue
modprobe wireguard
ip netns add provision-check
ip -n provision-check link add wg-check type wireguard
ip netns exec provision-check iptables -A FORWARD -j NFQUEUE --queue-num 11
ip netns del provision-check
test -c /dev/net/tun
dpkg-query -W -f='${Version}' suricata | grep -Fx '1:8.0.8-0ubuntu0'
python3 - <<'PY'
import hashlib, json, pathlib, platform, shutil, subprocess
def digest(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
apt = subprocess.check_output(["apt-cache", "show", "suricata=1:8.0.8-0ubuntu0"],text=True)
debsha = next(line.split()[1] for line in apt.splitlines() if line.startswith("SHA256:"))
info = dict(kernel=platform.release(), arch=platform.machine(), engine="8.0.8", package="1:8.0.8-0ubuntu0",
            package_sha256=debsha, engine_sha256=digest(shutil.which("suricata")), config_sha256=digest("/etc/suricata/suricata.yaml"),
            nfqueue=True, wireguard=True, tun=True)
print("DPI_PROVISIONED", json.dumps(info,sort_keys=True))
PY
sync
