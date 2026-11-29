#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

die() {
    printf '%s\n' "$*" >&2
    exit 1
}

[[ $# == 2 ]] || die "Usage: sudo bash $0 /absolute/path/easytier-core /absolute/path/easytier-cli"
[[ $(uname -s) == Linux && $EUID == 0 ]] || die "Run this test with sudo on Linux."
[[ -x $1 && $1 == /* && -x $2 && $2 == /* ]] || die "Supply absolute paths to both EasyTier binaries."
[[ -c /dev/net/tun ]] || die "The TUN character device /dev/net/tun is missing."
for command in ip ss jq ping iperf3 timeout; do
    command -v "$command" >/dev/null || die "Required command is missing: $command"
done

core=$1
cli=$2
core_bytes=$(stat -Lc %s "$core")
clk_tck=$(getconf CLK_TCK)
configured_mtu=1380
tun_name=et-baseline
tunnel_port=31123
rpc_portal=127.0.0.1:31888
iperf_port=5201
iperf_duration=5
ping_count=100
server_ip=10.144.145.1
client_ip=10.144.145.2
server_underlay=192.0.2.1
client_underlay=192.0.2.2

umask 077
work_dir=$(mktemp -d /tmp/easytier-wg-awg-baseline.XXXXXXXX)
trap 'rm -rf -- "$work_dir"' EXIT

uptime_ms() {
    awk '{ printf "%.0f\n", $1 * 1000 }' /proc/uptime
}

run_case() (
    local protocol=$1 case_dir="$work_dir/$1" suffix=${work_dir##*.}
    local server_ns="etb-$protocol-s-$suffix" client_ns="etb-$protocol-c-$suffix"
    local server_pid='' client_pid='' iperf_server_pid='' iperf_client_pid=''
    local -a namespaces=()

    cleanup_case() {
        local status=$? pid ns log
        trap - EXIT
        if (( status != 0 )); then
            for ns in "${namespaces[@]}"; do
                ip -n "$ns" -brief address show >&2 || true
                ip -n "$ns" -4 route show >&2 || true
            done
            for log in "$case_dir"/*.log "$case_dir"/iperf.json; do
                [[ -f $log ]] || continue
                printf '\n--- %s ---\n' "${log##*/}" >&2
                tail -n 80 "$log" >&2 || true
            done
        fi

        for pid in "$iperf_client_pid" "$iperf_server_pid" "$client_pid" "$server_pid"; do
            [[ -n $pid ]] || continue
            kill -TERM "$pid" 2>/dev/null || true
        done
        sleep 0.2
        for pid in "$iperf_client_pid" "$iperf_server_pid" "$client_pid" "$server_pid"; do
            [[ -n $pid ]] || continue
            kill -KILL "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        done
        for ns in "${namespaces[@]}"; do
            ip netns delete "$ns" || status=1
        done
        exit "$status"
    }
    trap cleanup_case EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    write_config() {
        local node=$1 address=$2 server_listener="$protocol://$server_underlay:$tunnel_port"
        local listeners='[]'
        if [[ $node == server ]]; then
            listeners="[\"$server_listener\"]"
        fi
        cat >"$case_dir/$node.toml" <<EOF
instance_name = "baseline-$node"
ipv4 = "$address/24"
listeners = $listeners
stun_servers = []
stun_servers_v6 = []
tcp_stun_servers = []

[network_identity]
network_name = "easytier-netns-baseline"
network_secret = "netns-baseline-test"

[flags]
dev_name = "$tun_name"
mtu = $configured_mtu
no_tun = false
enable_ipv6 = false
disable_upnp = true
disable_udp_hole_punching = true
disable_tcp_hole_punching = true
disable_sym_hole_punching = true
EOF
        if [[ $node == client ]]; then
            printf '\n[[peer]]\nuri = "%s"\n' "$server_listener" >>"$case_dir/$node.toml"
        fi
    }

    wait_for() {
        local description=$1 deadline=$((SECONDS + 40))
        shift
        until "$@"; do
            kill -0 "$server_pid" "$client_pid" 2>/dev/null || die "$protocol daemon exited while waiting for $description."
            (( SECONDS < deadline )) || die "$protocol timed out waiting for $description."
            sleep 0.1
        done
    }

    tun_route() {
        local route
        route=$(ip -n "$1" -4 route get "$2" 2>/dev/null) || return 1
        [[ $route == *" dev $tun_name "* ]]
    }

    first_packet() {
        tun_route "$client_ns" "$server_ip" && tun_route "$server_ns" "$client_ip" &&
            ip netns exec "$client_ns" ping -4 -n -q -I "$tun_name" -c 1 -W 0.15 -w 1 "$server_ip" >/dev/null 2>&1
    }

    direct_peer() {
        timeout --kill-after=1s 3s ip netns exec "$1" "$cli" \
            --rpc-portal "$rpc_portal" --output json peer list 2>/dev/null |
            jq -e --arg protocol "$protocol" --arg peer "$2" '
                any(.[]; .ipv4 == $peer and .cost == "p2p"
                    and ((.tunnel_proto | split(",") | index($protocol)) != null))
            ' >/dev/null
    }

    iperf_listening() {
        kill -0 "$iperf_server_pid" 2>/dev/null || die "$protocol iperf3 server exited before listening."
        ip netns exec "$server_ns" ss -ltnH "sport = :$iperf_port" |
            awk -v endpoint="$server_ip:$iperf_port" '$4 == endpoint { found = 1 } END { exit !found }'
    }

    resource_sample() {
        awk '
            FNR == 1 && FILENAME ~ /\/stat$/ {
                # Strip the PID and parenthesized command. utime and stime are then fields 12 and 13.
                sub(/^.*\) /, "")
                ticks += $12 + $13
                stat_files++
            }
            /^VmRSS:/ { rss_kib += $2; rss_fields++ }
            END {
                if (stat_files != 2 || rss_fields != 2 || rss_kib <= 0) exit 1
                print ticks, rss_kib
            }
        ' "/proc/$server_pid/stat" "/proc/$server_pid/status" "/proc/$client_pid/stat" "/proc/$client_pid/status"
    }

    mkdir "$case_dir"
    ip netns add "$server_ns"
    namespaces+=("$server_ns")
    ip netns add "$client_ns"
    namespaces+=("$client_ns")
    ip -n "$server_ns" link add underlay-server type veth peer name underlay-client netns "$client_ns"
    ip -n "$server_ns" address add "$server_underlay/30" dev underlay-server
    ip -n "$client_ns" address add "$client_underlay/30" dev underlay-client
    ip -n "$server_ns" link set underlay-server up
    ip -n "$client_ns" link set underlay-client up
    ip -n "$server_ns" link set lo up
    ip -n "$client_ns" link set lo up
    write_config server "$server_ip"
    write_config client "$client_ip"

    local startup_start_ms startup_ms server_mtu client_mtu
    startup_start_ms=$(uptime_ms)
    # ip netns exec launches a single command in place so $! is the EasyTier PID.
    ip netns exec "$server_ns" "$core" --config-file "$case_dir/server.toml" \
        --state-dir "$case_dir/state-server" --rpc-portal "$rpc_portal" >"$case_dir/server.log" 2>&1 &
    server_pid=$!
    ip netns exec "$client_ns" "$core" --config-file "$case_dir/client.toml" \
        --state-dir "$case_dir/state-client" --rpc-portal "$rpc_portal" >"$case_dir/client.log" 2>&1 &
    client_pid=$!
    wait_for 'the first ICMP reply through TUN' first_packet
    startup_ms=$(($(uptime_ms) - startup_start_ms))
    wait_for 'the direct overlay peer on the client' direct_peer "$client_ns" "$server_ip"
    wait_for 'the direct overlay peer on the server' direct_peer "$server_ns" "$client_ip"

    server_mtu=$(ip -n "$server_ns" -j link show dev "$tun_name" | jq -er '.[0].mtu')
    client_mtu=$(ip -n "$client_ns" -j link show dev "$tun_name" | jq -er '.[0].mtu')
    [[ $server_mtu == "$client_mtu" ]] || die "$protocol TUN MTUs differ between peers."
    if [[ $protocol == wg ]]; then
        printf '%s\n' "$server_mtu" >"$work_dir/wg-mtu"
    else
        [[ $server_mtu == "$(<"$work_dir/wg-mtu")" ]] || die "$protocol and WireGuard TUN MTUs differ."
    fi

    local rtt
    timeout --kill-after=1s 9s ip netns exec "$client_ns" ping -4 -n -I "$tun_name" \
        -c "$ping_count" -i 0.05 -W 1 "$server_ip" >"$case_dir/ping.log"
    rtt=$(sed -nE 's/.* time=([0-9]+([.][0-9]+)?) ms.*/\1/p' "$case_dir/ping.log" | sort -n |
        awk '{ sample[NR] = $1 } END {
            if (NR == 0) exit 1
            printf "{\"replies\":%d,\"p50_ms\":%s,\"p95_ms\":%s,\"p99_ms\":%s}",
                NR, sample[int((50 * NR + 99) / 100)], sample[int((95 * NR + 99) / 100)], sample[int((99 * NR + 99) / 100)]
        }') || die "$protocol ping returned no parseable RTT measurements."

    timeout --kill-after=1s 15s ip netns exec "$server_ns" iperf3 -s -1 -B "$server_ip" \
        -p "$iperf_port" >"$case_dir/iperf-server.log" 2>&1 &
    iperf_server_pid=$!
    wait_for 'iperf3 to listen on the overlay IP' iperf_listening

    local start_ms end_ms start_ticks end_ticks rss_kib peak_rss_kib sample cpu_percent
    sample=$(resource_sample) || die "Could not read $protocol daemon CPU/RSS before iperf3."
    read -r start_ticks peak_rss_kib <<<"$sample"
    start_ms=$(uptime_ms)
    timeout --kill-after=1s 12s ip netns exec "$client_ns" iperf3 -c "$server_ip" -B "$client_ip" \
        -p "$iperf_port" -t "$iperf_duration" -J >"$case_dir/iperf.json" 2>"$case_dir/iperf-client.log" &
    iperf_client_pid=$!
    while kill -0 "$iperf_client_pid" 2>/dev/null; do
        sample=$(resource_sample) || die "Could not sample $protocol daemon CPU/RSS during iperf3."
        read -r end_ticks rss_kib <<<"$sample"
        if (( rss_kib > peak_rss_kib )); then
            peak_rss_kib=$rss_kib
        fi
        sleep 0.2
    done
    wait "$iperf_client_pid" || die "$protocol iperf3 client failed."
    iperf_client_pid=''
    sample=$(resource_sample) || die "Could not read $protocol daemon CPU/RSS after iperf3."
    read -r end_ticks rss_kib <<<"$sample"
    end_ms=$(uptime_ms)
    if (( rss_kib > peak_rss_kib )); then
        peak_rss_kib=$rss_kib
    fi
    wait "$iperf_server_pid" || die "$protocol iperf3 server failed."
    iperf_server_pid=''

    (( end_ms > start_ms && end_ticks >= start_ticks )) || die "$protocol CPU measurement window is invalid."
    cpu_percent=$(awk -v ticks="$((end_ticks - start_ticks))" -v hz="$clk_tck" \
        -v elapsed_ms="$((end_ms - start_ms))" 'BEGIN {printf "%.2f", ticks * 100000 / (hz * elapsed_ms)}')

    # CPU is for both daemons as a percentage of one logical CPU. RSS is their peak sampled sum.
    local metrics
    metrics=$(jq -ce --arg protocol "$protocol" --argjson core_bytes "$core_bytes" \
        --argjson configured_mtu "$configured_mtu" --argjson effective_mtu "$server_mtu" \
        --argjson startup_ms "$startup_ms" --argjson ping_count "$ping_count" --argjson rtt "$rtt" \
        --argjson duration "$iperf_duration" --argjson cpu "$cpu_percent" --argjson rss "$peak_rss_kib" '
        def positive_number: type == "number" and . > 0;
        select(.error == null and (.end.sum_received.bytes | positive_number)
            and (.end.sum_received.bits_per_second | positive_number))
        | {
            protocol: $protocol,
            core_binary_bytes: $core_bytes,
            configured_tun_mtu: $configured_mtu,
            effective_tun_mtu: $effective_mtu,
            daemon_and_tun_startup_to_first_icmp_reply_ms: $startup_ms,
            icmp_rtt: ($rtt + {requests: $ping_count}),
            tcp_test_seconds: $duration,
            tcp_received_bytes: .end.sum_received.bytes,
            tcp_receiver_bits_per_second: .end.sum_received.bits_per_second,
            daemon_cpu_percent_of_one_core: $cpu,
            daemon_peak_sampled_rss_kib: $rss
        }
    ' "$case_dir/iperf.json") || die "$protocol iperf3 did not report a positive TCP transfer."
    printf 'BASELINE %s\n' "$metrics"
)

run_case wg
run_case awg
