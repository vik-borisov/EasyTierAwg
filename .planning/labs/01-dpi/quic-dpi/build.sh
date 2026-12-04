#!/bin/bash
set -euo pipefail
trap 'echo "Failed stage at line $LINENO, rc=$?"' ERR
test "$(dpkg-query -W -f='${Version}' libndpi4.2t64)" = "4.2-2.1build1"
test "$(ls -A /sys/class/net)" = lo
ls -1 /mnt/dpi-stage
gpgv --keyring /usr/share/keyrings/ubuntu-archive-keyring.gpg /mnt/dpi-stage/release.gpg /mnt/dpi-stage/release
python3 /mnt/dpi-stage/source-proof.py
gcc -O2 -Wall -Wextra -Werror -I/usr/include/ndpi /mnt/dpi-stage/adapter.c -o /usr/local/sbin/dpi-quic-nfq -lndpi -lnetfilter_queue -lcrypto -ldl
install -D -m 644 /mnt/dpi-stage/policy.json /usr/local/share/dpi-quic-nfq/policy.json
ip netns add ndpi-probe
ip -n ndpi-probe link set lo up
ip netns exec ndpi-probe iptables -A OUTPUT -p udp --dport 443 -j NFQUEUE --queue-num 1
for mode in off on; do
    ip netns exec ndpi-probe /usr/local/sbin/dpi-quic-nfq --queue 1 --arm "$mode" --output "/tmp/ndpi-$mode.jsonl" &
    pid=$!
    for _ in {1..100}; do
        if ip netns exec ndpi-probe awk '$1 == 1 { found=1 } END { exit !found }' /proc/net/netfilter/nfnetlink_queue; then break; fi
        sleep 0.05
    done
    ip netns exec ndpi-probe python3 - "$mode" <<'PY'
import pathlib,socket,sys
initial=pathlib.Path("/mnt/dpi-stage/h3-initial.bin").read_bytes()
dns=bytes.fromhex("4a6d01000001000000000000")+b"\x05probe\x04test\x00\x00\x01\x00\x01"
mode=sys.argv[1]
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as receiver:
    receiver.bind(("127.0.0.1",443))
    receiver.settimeout(0.5)
    for payload,expect in ((initial,mode=="off"),(dns,True)):
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sender:
            sender.sendto(payload,receiver.getsockname())
            try: delivered = receiver.recv(65535)==payload
            except socket.timeout: delivered = False
            if delivered!=expect: raise RuntimeError(f"{mode}: expected {expect}, observed {delivered}")
PY
    kill -TERM "$pid"
    wait "$pid"
done
ip netns del ndpi-probe
python3 - <<'PY'
import base64,hashlib,json,pathlib,subprocess
def digest(path): return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
binary="/usr/local/sbin/dpi-quic-nfq"
policy="/usr/local/share/dpi-quic-nfq/policy.json"
library=subprocess.check_output([binary,"--library"],text=True).strip()
version=subprocess.check_output([binary,"--version"],text=True).strip()
package=subprocess.check_output(["dpkg-query","-W","-f=${Version}","libndpi4.2t64"],text=True)
result={}
for mode in ("off","on"):
    lines=[json.loads(line) for line in pathlib.Path(f"/tmp/ndpi-{mode}.jsonl").read_text().splitlines()]
    assert len(lines)==2
    for i,rec in enumerate(lines):
        check=rec["confidence"]=="DPI" and "QUIC" in (rec["master_protocol"],rec["app_protocol"])
        assert rec["matched"]==check==(i==0)
        assert rec["verdict"]==("drop" if check and mode=="on" else "accept")
        assert hashlib.sha256(base64.b64decode(rec["packet"],validate=True)).hexdigest()==rec["packet_sha256"]
        assert rec["verdict_mono_ns"]>=rec["mono_ns"]
    result[mode]=[{k:l[k] for k in ("master_protocol","app_protocol","confidence","verdict")} for l in lines]
guest=dict(adapter_sha256=digest(binary),lib_sha256=digest(library),lib_path=library,policy_sha256=digest(policy),
           engine_sha256=digest("/usr/bin/suricata"),config_sha256=digest("/etc/suricata/suricata.yaml"))
details=dict(guest=guest,engine_version=version,package_version=package,rule_id="ndpi-4.2-quic-dpi-v1",
             accepted_confidence=["DPI"],native_probe=result,source_sha256=digest("/mnt/dpi-stage/adapter.c"),
             h3_initial_sha256=digest("/mnt/dpi-stage/h3-initial.bin"))
details["source"] = json.loads(pathlib.Path("/tmp/ndpi-source-proof.json").read_text())
print("DPI_STAGE_OK",json.dumps(details))
PY
sync
