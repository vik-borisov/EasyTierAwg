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
tun_name=et-failover
tunnel_port=31124
rpc_portal=127.0.0.1:31889
failover_timeout_ms=75000

umask 077
work_dir=$(mktemp -d /tmp/easytier-failover.XXXXXXXX)
trap 'rm -rf -- "$work_dir"' EXIT

monotonic_ms() {
    local uptime seconds fraction
    read -r uptime _ </proc/uptime
    seconds=${uptime%%.*}
    fraction="${uptime#*.}000"
    printf '%d\n' "$((10#$seconds * 1000 + 10#${fraction:0:3}))"
}

run_case() (
    local mode=$1 case_dir suffix label
    case_dir=$(mktemp -d "$work_dir/$mode.XXXXXXXX")
    suffix=${case_dir##*.}

    local -A ns=() pids=() underlay=()
    local -A overlay4=([a]=10.144.146.1 [b]=10.144.146.2 [c]=10.144.146.3 [d]=10.144.146.4)
    local -A overlay6=([a]=fd42:146::1 [b]=fd42:146::2 [c]=fd42:146::3 [d]=fd42:146::4)

    cleanup_case() {
        local status=$? node log pid
        trap - EXIT
        if (( status != 0 )); then
            for node in "${!ns[@]}"; do
                printf '\n--- %s addresses and routes ---\n' "$node" >&2
                ip -n "${ns[$node]}" -brief address show >&2 || true
                ip -n "${ns[$node]}" -4 route show >&2 || true
                ip -n "${ns[$node]}" -6 route show >&2 || true
                rpc "$node" peer list >&2 || true
                rpc "$node" route list >&2 || true
            done
            for log in "$case_dir"/*.log; do
                [[ -f $log ]] || continue
                printf '\n--- %s ---\n' "${log##*/}" >&2
                tail -n 100 "$log" >&2 || true
            done
        fi

        for pid in "${pids[@]}"; do
            kill -TERM "$pid" 2>/dev/null || true
        done
        for pid in "${pids[@]}"; do
            wait "$pid" 2>/dev/null || true
        done
        for node in "${!ns[@]}"; do
            ip netns delete "${ns[$node]}" || status=1
        done
        exit "$status"
    }
    trap cleanup_case EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    connect_edge() {
        local left=$1 right=$2 left_addr="192.0.2.$3" right_addr="192.0.2.$4"
        local left_link="$left-$right" right_link="$right-$left"
        ip -n "${ns[$left]}" link add "$left_link" type veth peer name "$right_link" netns "${ns[$right]}"
        ip -n "${ns[$left]}" -4 address add "$left_addr/30" dev "$left_link"
        ip -n "${ns[$right]}" -4 address add "$right_addr/30" dev "$right_link"
        ip -n "${ns[$left]}" link set "$left_link" mtu 1500 up
        ip -n "${ns[$right]}" link set "$right_link" mtu 1500 up
        underlay[$left_link]=$left_addr
        underlay[$right_link]=$right_addr
    }

    protocol() {
        if [[ $mode == mixed && ( $1 == b-a || $1 == d-c ) ]]; then
            printf '%s\n' awg
        else
            printf '%s\n' wg
        fi
    }

    endpoint() {
        printf '%s://%s:%d\n' "$(protocol "$1")" "${underlay[$1]}" "$tunnel_port"
    }

    start_node() {
        local node=$1 listeners='[]'
        if [[ $node == b || $node == d ]]; then
            listeners=$(jq -nc --arg a "$(endpoint "$node-a")" --arg c "$(endpoint "$node-c")" '[$a, $c]')
        fi
        cat >"$case_dir/$node.toml" <<EOF
instance_name = "$node"
hostname = "$node"
ipv4 = "${overlay4[$node]}/24"
ipv6 = "${overlay6[$node]}/64"
listeners = $listeners
stun_servers = []
stun_servers_v6 = []
tcp_stun_servers = []

[network_identity]
network_name = "easytier-netns-failover"
network_secret = "easytier-netns-failover-shared-secret"

[flags]
dev_name = "$tun_name"
no_tun = false
enable_ipv6 = true
enable_encryption = true
encryption_algorithm = "aes-gcm"
latency_first = false
# Each leaf has two isolated underlay interfaces. Use the kernel route to pick the source IP.
bind_device = false
disable_p2p = true
disable_upnp = true
disable_udp_hole_punching = true
disable_tcp_hole_punching = true
disable_sym_hole_punching = true
EOF
        if [[ $node == a || $node == c ]]; then
            printf '\n[[peer]]\nuri = "%s"\n' "$(endpoint "b-$node")" "$(endpoint "d-$node")" >>"$case_dir/$node.toml"
        fi
        timeout --kill-after=3s 240s ip netns exec "${ns[$node]}" "$core" \
            --config-file "$case_dir/$node.toml" \
            --state-dir "$case_dir/state-$node" --rpc-portal "$rpc_portal" \
            >"$case_dir/$node.log" 2>&1 &
        pids[$node]=$!
    }

    rpc() {
        local node=$1
        shift
        timeout --kill-after=1s 3s ip netns exec "${ns[$node]}" "$cli" \
            --rpc-portal "$rpc_portal" --output json "$@"
    }

    direct_relays_ready() {
        local node=$1
        rpc "$node" peer list 2>/dev/null | jq -e \
            --arg primary "$(protocol "b-$node")" --arg alternate "$(protocol "d-$node")" '
            def connected($name; $protocol): any(.[];
                .hostname == $name and .cost == "p2p"
                and (.tunnel_proto | split(",") | index($protocol) != null));
            connected("b"; $primary) and connected("d"; $alternate)
        ' >/dev/null
    }

    selected_relay() {
        rpc "$1" --verbose route list 2>/dev/null | jq -er --arg target "$2" '
            [.peer_routes[].route] as $routes
            | ($routes[] | select(.hostname == $target and .cost == 2
                and .ipv4_addr != null and .ipv6_addr != null)).next_hop_peer_id as $next_hop
            | $routes[] | select(.peer_id == $next_hop and .cost == 1)
            | .hostname | select(. == "b" or . == "d")
        '
    }

    probe() {
        local family=$1 source=$2 target=$3 address route
        if [[ $family == 4 ]]; then
            address=${overlay4[$target]}
        else
            address=${overlay6[$target]}
        fi
        route=$(ip -n "${ns[$source]}" "-$family" route get "$address" 2>/dev/null) || return 1
        [[ $route == *" dev $tun_name "* ]] || return 1
        ip netns exec "${ns[$source]}" ping "-$family" -n -q -I "$tun_name" \
            -M do -c 1 -W 1 -w 2 -s 900 "$address"
    }

    wait_for() {
        local description=$1 deadline=$((SECONDS + 60))
        shift
        until "$@"; do
            kill -0 "${pids[@]}" 2>/dev/null || die "An EasyTier process exited while waiting for $description."
            (( SECONDS < deadline )) || die "Timed out waiting for $description ($mode)."
            sleep 0.25
        done
    }

    wait_for_backup() {
        local backup=$1 failure_ms=$2 source target family elapsed checks=0
        local deadline=$((failure_ms + failover_timeout_ms))
        local -A recovered=()
        while (( checks < 4 )); do
            kill -0 "${pids[a]}" "${pids[c]}" "${pids[$backup]}" 2>/dev/null || die "A surviving node exited during failover ($mode)."
            (( $(monotonic_ms) <= deadline )) || die "Backup $backup did not restore every TUN flow within ${failover_timeout_ms}ms ($mode)."
            if [[ $(selected_relay a c) == "$backup" && $(selected_relay c a) == "$backup" ]]; then
                for source in a c; do
                    if [[ $source == a ]]; then target=c; else target=a; fi
                    for family in 4 6; do
                        [[ ! ${recovered[$source-$family]+yes} ]] || continue
                        if probe "$family" "$source" "$target"; then
                            elapsed=$(($(monotonic_ms) - failure_ms))
                            (( elapsed <= failover_timeout_ms )) || die "Failover exceeded ${failover_timeout_ms}ms ($mode)."
                            printf '%s %s->%s IPv%s via %s first observed delivery %d ms after fault\n' \
                                "$mode" "$source" "$target" "$family" "$backup" "$elapsed"
                            recovered[$source-$family]=1
                            (( checks += 1 ))
                        fi
                    done
                done
            fi
            sleep 0.25
        done
    }

    printf '\n=== %s four-node overlay failover (EasyTier AES-GCM configured) ===\n' "$mode"
    for label in a b c d; do
        ns[$label]="et-failover-$label-$suffix"
        ip netns add "${ns[$label]}"
        ip -n "${ns[$label]}" link set lo up
    done
    # Disjoint point-to-point links leave A and C without an underlay path to one another.
    connect_edge a b 1 2
    connect_edge b c 5 6
    connect_edge a d 9 10
    connect_edge d c 13 14
    if ip -n "${ns[a]}" -4 route get "${underlay[c-b]}" >/dev/null 2>&1 ||
        ip -n "${ns[c]}" -4 route get "${underlay[a-b]}" >/dev/null 2>&1; then
        die "A and C are unexpectedly connected on the underlay."
    fi

    for label in b d a c; do
        start_node "$label"
    done
    wait_for "A's direct tunnels to both relays" direct_relays_ready a
    wait_for "C's direct tunnels to both relays" direct_relays_ready c
    wait_for "A's advertised dual-stack route to C" selected_relay a c >/dev/null
    wait_for "C's advertised dual-stack route to A" selected_relay c a >/dev/null
    wait_for "A to C IPv4 through TUN" probe 4 a c
    wait_for "A to C IPv6 through TUN" probe 6 a c
    wait_for "C to A IPv4 through TUN" probe 4 c a
    wait_for "C to A IPv6 through TUN" probe 6 c a

    local primary reverse backup failure_ms
    primary=$(selected_relay a c)
    reverse=$(selected_relay c a)
    if [[ $primary == b ]]; then backup=d; else backup=b; fi
    printf '%s initial A->C via %s and C->A via %s. Isolating %s with %s already connected.\n' \
        "$mode" "$primary" "$reverse" "$primary" "$backup"
    failure_ms=$(monotonic_ms)
    ip -n "${ns[$primary]}" link set "$primary-a" down
    ip -n "${ns[$primary]}" link set "$primary-c" down
    # Closing the process after isolating its links prevents a graceful route withdrawal over those links.
    kill -TERM "${pids[$primary]}" 2>/dev/null || true
    wait_for_backup "$backup" "$failure_ms"
)

run_case wg
run_case mixed
