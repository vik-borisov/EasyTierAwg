#!/usr/bin/env bash
set -euo pipefail

die() {
    printf '%s\n' "$*" >&2
    exit 1
}

[[ $# == 2 ]] || die "Usage: sudo bash $0 /absolute/path/easytier-core /absolute/path/easytier-cli"
[[ $(uname -s) == Linux && $EUID == 0 ]] || die "Run this test with sudo on Linux."
[[ -x $1 && $1 == /* && -x $2 && $2 == /* ]] || die "Supply absolute paths to both EasyTier binaries."
[[ -c /dev/net/tun ]] || die "The TUN character device /dev/net/tun is missing."
for command in ip jq ping timeout; do
    command -v "$command" >/dev/null || die "Required command is missing: $command"
done

core=$1
cli=$2
tun_name=et-parity
configured_mtu=1380
tunnel_port=31123
rpc_portal=127.0.0.1:31888
nodes=(hub left right)

umask 077
work_dir=$(mktemp -d /tmp/easytier-wg-awg-parity.XXXXXXXX)
trap 'rm -rf -- "$work_dir"' EXIT

run_case() (
    local protocol=$1 family=$2
    local case_dir suffix node displayed_protocol=$protocol
    case_dir=$(mktemp -d "$work_dir/$protocol-v$family.XXXXXXXX")
    suffix=${case_dir##*.}

    local -A ns=() pids=()
    local -A overlay4=([hub]=10.144.145.1 [left]=10.144.145.2 [right]=10.144.145.3)
    local -A overlay6=([hub]=fd42:145::1 [left]=fd42:145::2 [right]=fd42:145::3)
    local -A underlay=()
    local prefix_len new_right

    if [[ $family == 4 ]]; then
        underlay=([hub]=192.0.2.1 [left]=192.0.2.2 [right]=192.0.2.3)
        prefix_len=24
        new_right=192.0.2.4
    else
        underlay=([hub]=2001:db8:1::1 [left]=2001:db8:1::2 [right]=2001:db8:1::3)
        prefix_len=64
        new_right=2001:db8:1::4
        # The peer table appends 6 for an IPv6 transport endpoint.
        displayed_protocol="${protocol}6"
    fi

    stop_node() {
        local label=$1 pid=${pids[$1]}
        kill -TERM "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
        unset "pids[$label]"
    }

    cleanup_case() {
        local status=$? label log
        trap - EXIT
        if (( status != 0 )); then
            for label in "${!ns[@]}"; do
                printf '\n--- %s addresses and routes ---\n' "$label" >&2
                ip -n "${ns[$label]}" -brief address show >&2 || true
                ip -n "${ns[$label]}" -4 route show >&2 || true
                ip -n "${ns[$label]}" -6 route show >&2 || true
                rpc "$label" peer list >&2 || true
            done
            for log in "$case_dir"/*.log; do
                [[ -f $log ]] || continue
                printf '\n--- %s ---\n' "${log##*/}" >&2
                tail -n 100 "$log" >&2 || true
            done
        fi

        for label in "${!pids[@]}"; do
            stop_node "$label"
        done
        for label in "${!ns[@]}"; do
            ip netns delete "${ns[$label]}" || status=1
        done
        exit "$status"
    }
    trap cleanup_case EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    link_for() {
        if [[ $1 == hub ]]; then
            printf '%s\n' bridge
        else
            printf '%s\n' underlay
        fi
    }

    add_address() {
        local label=$1 link
        link=$(link_for "$label")
        if [[ $family == 4 ]]; then
            ip -n "${ns[$label]}" -4 address add "${underlay[$label]}/$prefix_len" dev "$link"
        else
            ip -n "${ns[$label]}" -6 address add "${underlay[$label]}/$prefix_len" dev "$link" nodad
        fi
    }

    endpoint() {
        if [[ $family == 4 ]]; then
            printf '%s://%s:%d\n' "$protocol" "${underlay[$1]}" "$tunnel_port"
        else
            printf '%s://[%s]:%d\n' "$protocol" "${underlay[$1]}" "$tunnel_port"
        fi
    }

    start_node() {
        local label=$1 listener
        listener=$(endpoint "$label")
        cat >"$case_dir/$label.toml" <<EOF
instance_name = "$label"
ipv4 = "${overlay4[$label]}/24"
ipv6 = "${overlay6[$label]}/64"
listeners = ["$listener"]
stun_servers = []
stun_servers_v6 = []
tcp_stun_servers = []

[network_identity]
network_name = "easytier-netns-parity"
network_secret = "easytier-netns-parity-shared-secret"

[flags]
dev_name = "$tun_name"
mtu = $configured_mtu
no_tun = false
enable_ipv6 = true
lazy_p2p = false
disable_upnp = true
disable_udp_hole_punching = true
disable_tcp_hole_punching = true
disable_sym_hole_punching = true
EOF
        if [[ $label != hub ]]; then
            printf '\n[[peer]]\nuri = "%s"\n' "$(endpoint hub)" >>"$case_dir/$label.toml"
        fi
        timeout --kill-after=3s 300s ip netns exec "${ns[$label]}" "$core" \
            --config-file "$case_dir/$label.toml" \
            --state-dir "$case_dir/state-$label" --rpc-portal "$rpc_portal" \
            >>"$case_dir/$label.log" 2>&1 &
        pids[$label]=$!
    }

    rpc() {
        local label=$1
        shift
        timeout --kill-after=1s 3s ip netns exec "${ns[$label]}" "$cli" \
            --rpc-portal "$rpc_portal" --output json "$@"
    }

    direct_peers() {
        local source=$1 first=${overlay4[$2]} second=''
        if [[ $# == 3 ]]; then
            second=${overlay4[$3]}
        fi
        rpc "$source" peer list 2>/dev/null | jq -e --arg protocol "$displayed_protocol" \
            --arg first "$first" --arg second "$second" '
            map(select(.cost == "p2p" and (.tunnel_proto | split(",") | index($protocol) != null)))
            | map(.ipv4) as $direct
            | ($direct | index($first) != null)
              and ($second == "" or ($direct | index($second) != null))
        ' >/dev/null
    }

    tun_ready() {
        local label=$1 v4 v6
        ip -n "${ns[$label]}" -o -4 addr show dev "$tun_name" 2>/dev/null | grep -q " inet ${overlay4[$label]}/" || return 1
        ip -n "${ns[$label]}" -o -6 addr show dev "$tun_name" 2>/dev/null | grep -q " inet6 ${overlay6[$label]}/" || return 1
        v4=$(ip -n "${ns[$label]}" -4 route get "${overlay4[$2]}" 2>/dev/null) || return 1
        v6=$(ip -n "${ns[$label]}" -6 route get "${overlay6[$2]}" 2>/dev/null) || return 1
        [[ $v4 == *" dev $tun_name "* && $v6 == *" dev $tun_name "* ]]
    }

    wait_for() {
        local description=$1 deadline=$((SECONDS + 45))
        shift
        until "$@"; do
            kill -0 "${pids[@]}" 2>/dev/null || die "An EasyTier process exited while waiting for $description."
            (( SECONDS < deadline )) || die "Timed out waiting for $description ($protocol on IPv$family)."
            sleep 0.5
        done
    }

    probe() {
        local ip_version=$1 source=$2 target=$3 payload=$4 address
        if [[ $ip_version == 4 ]]; then
            address=${overlay4[$target]}
        else
            address=${overlay6[$target]}
        fi
        ip netns exec "${ns[$source]}" ping "-$ip_version" -n -q -I "$tun_name" \
            -M do -c 1 -W 2 -w 3 -s "$payload" "$address"
    }

    test_link() {
        local source=$1 target=$2 effective_mtu baseline_file="$work_dir/wg-v$family-mtu"
        wait_for "$source IPv4 and IPv6 TUN routes to $target" tun_ready "$source" "$target"
        effective_mtu=$(ip -n "${ns[$source]}" -j link show dev "$tun_name" | jq -er '.[0].mtu')
        (( effective_mtu >= 1280 && effective_mtu <= configured_mtu )) || die "Unexpected TUN MTU $effective_mtu."
        if [[ $protocol == wg && ! -e $baseline_file ]]; then
            printf '%s\n' "$effective_mtu" >"$baseline_file"
        fi
        [[ $effective_mtu == "$(<"$baseline_file")" ]] || die "$protocol changed the baseline WireGuard TUN MTU."
        # The overlay can reserve space for encryption, so fill the effective device MTU.
        wait_for "$source to deliver an IPv4 packet at the effective MTU" probe 4 "$source" "$target" "$((effective_mtu - 28))"
        wait_for "$source to deliver an IPv6 packet at the effective MTU" probe 6 "$source" "$target" "$((effective_mtu - 48))"
    }

    test_lower_mtu() {
        local source=$1 target=$2 ip_version payload baseline_file
        local effective_mtu
        effective_mtu=$(<"$work_dir/wg-v$family-mtu")
        for ip_version in 4 6; do
            wait_for "$source to deliver IPv$ip_version at underlay MTU 1280" probe "$ip_version" "$source" "$target" 900
            if [[ $ip_version == 4 ]]; then
                payload=$((effective_mtu - 28))
            else
                payload=$((effective_mtu - 48))
            fi
            baseline_file="$work_dir/wg-v$family-$source-ipv$ip_version-full-mtu"
            if [[ $protocol == wg ]]; then
                if probe "$ip_version" "$source" "$target" "$payload"; then
                    touch "$baseline_file"
                fi
            elif [[ -e $baseline_file ]]; then
                wait_for "$source to match WireGuard's full-size IPv$ip_version delivery at underlay MTU 1280" \
                    probe "$ip_version" "$source" "$target" "$payload"
            else
                printf 'WireGuard did not deliver a full-size IPv%s packet from %s at underlay MTU 1280.\n' "$ip_version" "$source"
            fi
        done
    }

    printf '\n=== %s three-node mesh over IPv%s UDP ===\n' "$protocol" "$family"
    for node in "${nodes[@]}"; do
        local name="et-parity-$node-$suffix"
        ip netns add "$name"
        ns[$node]=$name
        ip -n "$name" link set lo up
    done
    ip -n "${ns[hub]}" link add bridge type bridge
    ip -n "${ns[hub]}" link set bridge mtu 1500 up
    for node in left right; do
        ip -n "${ns[hub]}" link add "bridge-$node" type veth peer name underlay netns "${ns[$node]}"
        ip -n "${ns[hub]}" link set "bridge-$node" master bridge mtu 1500 up
        ip -n "${ns[$node]}" link set underlay mtu 1500 up
    done
    for node in "${nodes[@]}"; do
        add_address "$node"
        start_node "$node"
    done

    wait_for "two simultaneous tunnels on the hub" direct_peers hub left right
    wait_for "left's discovered direct peer" direct_peers left right
    wait_for "right's discovered direct peer" direct_peers right left
    test_link hub left
    test_link hub right
    test_link left right
    test_link right left

    # The bridge is in the same namespace but remains up with the bootstrap process stopped.
    stop_node hub
    test_link left right
    test_link right left
    start_node hub
    wait_for "both peers to reconnect after the hub restarts" direct_peers hub left right

    # Restart one leaf on a different advertised address. Its own bootstrap still points only to the hub.
    stop_node right
    ip -n "${ns[right]}" "-$family" address del "${underlay[right]}/$prefix_len" dev underlay
    underlay[right]=$new_right
    add_address right
    start_node right
    wait_for "the moved leaf to discover a direct peer" direct_peers right left
    wait_for "the other leaf to reconnect directly" direct_peers left right
    test_link left right
    test_link right left

    for node in left right; do
        ip -n "${ns[$node]}" link set underlay mtu 1280
        ip -n "${ns[hub]}" link set "bridge-$node" mtu 1280
    done
    ip -n "${ns[hub]}" link set bridge mtu 1280
    test_lower_mtu left right
    test_lower_mtu right left

    printf '%s passed multi-peer, discovery, dual-stack TUN, reconnect and MTU checks over IPv%s UDP.\n' "$protocol" "$family"
)

for family in 4 6; do
    run_case wg "$family"
    run_case awg "$family"
done
