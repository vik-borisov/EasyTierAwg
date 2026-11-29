#!/usr/bin/env bash
set -euo pipefail

die() {
    printf '%s\n' "$*" >&2
    exit 1
}

[[ $# == 1 ]] || die "Usage: sudo bash $0 /absolute/path/easytier-core"
[[ $(uname -s) == Linux ]] || die "This test requires Linux network namespaces."
(( EUID == 0 )) || die "Run this test with sudo."
[[ -x $1 && $1 == /* ]] || die "Supply the absolute path to the easytier-core binary."
[[ -c /dev/net/tun ]] || die "The TUN character device /dev/net/tun is missing."
for command in ip ping wg; do
    command -v "$command" >/dev/null || die "Required command is missing: $command"
done
core=$1

umask 077
work_dir=$(mktemp -d /tmp/easytier-awg.XXXXXXXX)
suffix=${work_dir##*.}
ns_a="easytier-awg-a-$suffix"
ns_b="easytier-awg-b-$suffix"
tun_name=awgtun
overlay_a=10.144.144.1
overlay_b=10.144.144.2
underlay_a=192.0.2.1
underlay_b=192.0.2.2
endpoint="awg://$underlay_b:31123"
namespaces=()
pids=()

cleanup() {
    local status=$? namespace log pid
    trap - EXIT

    if (( status != 0 )); then
        for namespace in "${namespaces[@]}"; do
            printf '\n--- %s ---\n' "$namespace" >&2
            ip -n "$namespace" -brief addr show >&2 || true
            ip -n "$namespace" route show >&2 || true
        done
        for log in "$work_dir"/*.log; do
            [[ -f $log ]] || continue
            printf '\n--- %s ---\n' "${log##*/}" >&2
            tail -n 100 "$log" >&2 || true
        done
    fi

    for pid in "${pids[@]}"; do
        kill -TERM "$pid" 2>/dev/null || true
    done
    for pid in "${pids[@]}"; do
        # Each timeout wrapper also terminates its child if normal shutdown stalls.
        wait "$pid" 2>/dev/null || true
    done
    for namespace in "${namespaces[@]}"; do
        ip netns delete "$namespace" || status=1
    done
    rm -rf -- "$work_dir" || status=1
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

ip netns add "$ns_a"
namespaces+=("$ns_a")
ip netns add "$ns_b"
namespaces+=("$ns_b")
ip -n "$ns_a" link add underlay-a type veth peer name underlay-b netns "$ns_b"
ip -n "$ns_a" addr add "$underlay_a/30" dev underlay-a
ip -n "$ns_b" addr add "$underlay_b/30" dev underlay-b
ip -n "$ns_a" link set underlay-a mtu 1280 up
ip -n "$ns_b" link set underlay-b mtu 1280 up
ip -n "$ns_a" link set lo up
ip -n "$ns_b" link set lo up

wg genkey >"$work_dir/a.key"
wg genkey >"$work_dir/b.key"
wg pubkey <"$work_dir/a.key" >"$work_dir/a.pub"
wg pubkey <"$work_dir/b.key" >"$work_dir/b.pub"

write_profile() {
    local node=$1 peer=$2
    cat >"$work_dir/$node-profile.toml" <<EOF
private_key = "$(<"$work_dir/$node.key")"
peer_public_key = "$(<"$work_dir/$peer.pub")"
h1 = [100, 101]
h2 = [200, 201]
h3 = [300, 301]
h4 = [400, 401]
s1 = 20
s2 = 24
s3 = 16
s4 = 32
jc = 2
jmin = 73
jmax = 90
random_trailers = true
EOF
}
write_profile a b
write_profile b a

write_config() {
    local node=$1 address=$2 listeners=$3
    cat >"$work_dir/$node.toml" <<EOF
instance_name = "awg-netns-$node"
ipv4 = "$address/24"
listeners = $listeners
amneziawg_profile = "$work_dir/$node-profile.toml"
stun_servers = []
stun_servers_v6 = []
tcp_stun_servers = []

[network_identity]
network_name = "awg-netns"
network_secret = "awg-netns-test"

[flags]
dev_name = "$tun_name"
no_tun = false
mtu = 1080
enable_ipv6 = false
disable_upnp = true
disable_udp_hole_punching = true
disable_tcp_hole_punching = true
disable_sym_hole_punching = true
EOF
}
write_config b "$overlay_b" "[\"$endpoint\"]"
write_config a "$overlay_a" '[]'
cat >>"$work_dir/a.toml" <<EOF

[[peer]]
uri = "$endpoint"
EOF

start_node() {
    local namespace=$1 node=$2
    timeout --kill-after=3s 90s ip netns exec "$namespace" "$core" \
        --config-file "$work_dir/$node.toml" \
        --state-dir "$work_dir/state-$node" --rpc-portal 127.0.0.1:0 \
        >"$work_dir/$node.log" 2>&1 &
    pids+=("$!")
}
start_node "$ns_b" b
start_node "$ns_a" a

uses_tun_route() {
    local address route
    address=$(ip -n "$1" -o -4 addr show dev "$tun_name" 2>/dev/null) || return 1
    [[ $address == *" inet $2/"* ]] || return 1
    route=$(ip -n "$1" -4 route get "$3" 2>/dev/null) || return 1
    [[ $route == *" dev $tun_name "* ]]
}

deadline=$(( SECONDS + 30 ))
ready=0
while (( SECONDS < deadline )); do
    kill -0 "${pids[@]}" 2>/dev/null || die "An EasyTier node exited before AWG was ready."
    if uses_tun_route "$ns_a" "$overlay_a" "$overlay_b" &&
        uses_tun_route "$ns_b" "$overlay_b" "$overlay_a" &&
        ip netns exec "$ns_a" ping -n -q -I "$tun_name" -c 1 -W 1 "$overlay_b" >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 0.25
done
(( ready )) || die "AWG TUN connectivity did not become ready within 30 seconds."

# Send independent IPv4 probes in both directions over the real TUN interfaces.
ip netns exec "$ns_a" ping -n -I "$tun_name" -M do -s 900 -c 3 -W 1 -w 8 "$overlay_b"
ip netns exec "$ns_b" ping -n -I "$tun_name" -M do -s 900 -c 3 -W 1 -w 8 "$overlay_a"
printf '\nAWG TUN packets arrived in both Linux network namespaces.\n'
