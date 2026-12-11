#!/usr/bin/env bash

set -Eeuo pipefail
export LC_ALL=C

usage() {
    cat <<'EOF'
Usage: benchmark-two-node.sh BINARY {udp|tcp|awg} [OUTPUT_DIR] [REPEATS] [SECONDS]

Measures a single iperf3 flow in each direction across two EasyTier
endpoints in isolated Linux network namespaces.

Environment:
  CORE_A_CPU          CPU for the listener core (default: 8)
  CORE_B_CPU          CPU for the connector core (default: 10)
  CORE_RELAY_CPU      CPU for the optional relay core (default: 6)
  IPERF_SERVER_CPU    CPU for the iperf3 server (default: 12)
  IPERF_CLIENT_CPU    CPU for the iperf3 client (default: 14)
  IPERF_OMIT_SECONDS  Warm-up omitted by iperf3 (default: 2)
  BENCH_TOPOLOGY      direct or relay (default: direct)
  BENCH_DELAY_MS      One-way delay on the first link, in both directions (default: 0)
  BENCH_UDP_PAYLOAD   iperf3 UDP payload bytes, e.g. 64, 256 or 1200 (default: TCP flow)
  BENCH_UDP_RATE      Offered iperf3 UDP load (default: 100M)
  EASYTIER_CLI        CLI for route verification and metrics (default: sibling binary, required for relay)
EOF
}

if [[ $# -lt 2 || $# -gt 5 ]]; then
    usage >&2
    exit 2
fi

if [[ ${EUID} -ne 0 ]]; then
    echo "benchmark must run as root" >&2
    exit 1
fi

binary=$(realpath "$1")
protocol=$2
output_dir=${3:-}
repeats=${4:-3}
duration=${5:-10}
topology=${BENCH_TOPOLOGY:-direct}
delay_ms=${BENCH_DELAY_MS:-0}
udp_payload=${BENCH_UDP_PAYLOAD:-}
udp_rate=${BENCH_UDP_RATE:-100M}
omit_seconds=${IPERF_OMIT_SECONDS:-2}
cli=${EASYTIER_CLI:-$(dirname "$binary")/easytier-cli}
rpc_portal=127.0.0.1:15895

case "$protocol" in
    udp | tcp | awg) ;;
    *)
        echo "unsupported EasyTier transport: $protocol" >&2
        exit 2
        ;;
esac

if [[ ! -x "$binary" ]]; then
    echo "EasyTier binary is not executable: $binary" >&2
    exit 1
fi

if [[ "$topology" != direct && "$topology" != relay ]] ||
   [[ ! "$delay_ms" =~ ^(0|[1-9][0-9]*)$ ]] ||
   [[ ! "$omit_seconds" =~ ^(0|[1-9][0-9]*)$ ]] ||
   [[ ! "$repeats" =~ ^[1-9][0-9]*$ || ! "$duration" =~ ^[1-9][0-9]*$ ]] ||
   [[ -n "$udp_payload" && ! "$udp_payload" =~ ^[1-9][0-9]*$ ]]; then
    usage >&2
    exit 2
fi

if [[ -x "$cli" ]]; then
    cli=$(realpath "$cli")
elif [[ "$topology" == relay || -n "${EASYTIER_CLI:-}" ]]; then
    echo "EasyTier CLI is not executable: $cli" >&2
    exit 1
else
    cli=
fi

commands=(ip iperf3 jq taskset ping getconf sha256sum)
if [[ "$delay_ms" != 0 ]]; then
    commands+=(tc)
fi
if [[ -n "$cli" ]]; then
    commands+=(timeout)
fi
for command in "${commands[@]}"; do
    if ! command -v "$command" >/dev/null; then
        echo "required command is missing: $command" >&2
        exit 1
    fi
done

if [[ -z "$output_dir" ]]; then
    output_dir=$(mktemp -d "/tmp/easytier-two-node-${protocol}.XXXXXX")
elif [[ -e "$output_dir" ]]; then
    echo "output directory already exists: $output_dir" >&2
    exit 1
else
    mkdir -p "$output_dir"
fi
output_dir=$(realpath "$output_dir")
sha256sum "$binary" >"$output_dir/core.sha256"

core_a_cpu=${CORE_A_CPU:-8}
core_b_cpu=${CORE_B_CPU:-10}
core_relay_cpu=${CORE_RELAY_CPU:-6}
iperf_server_cpu=${IPERF_SERVER_CPU:-12}
iperf_client_cpu=${IPERF_CLIENT_CPU:-14}

namespace_a="etpa$$"
namespace_b="etpb$$"
namespace_relay="etpr$$"
veth_a="etva$$"
veth_b="etvb$$"
veth_relay_a="etra$$"
veth_relay_b="etrb$$"
core_a_pid=
core_b_pid=
core_relay_pid=
iperf_server_pid=
ping_pid=

cleanup() {
    trap - EXIT INT TERM
    for pid in "$ping_pid" "$iperf_server_pid" "$core_b_pid" "$core_a_pid" "$core_relay_pid"; do
        if [[ -n "$pid" ]]; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
    ip netns delete "$namespace_b" 2>/dev/null || true
    ip netns delete "$namespace_a" 2>/dev/null || true
    if [[ "$topology" == relay ]]; then
        ip netns delete "$namespace_relay" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

create_namespace() {
    ip netns add "$1"
    ip -n "$1" link set lo up
}

connect_namespaces() {
    local left=$1 left_dev=$2 left_addr=$3 right=$4 right_dev=$5 right_addr=$6
    ip link add "$left_dev" type veth peer name "$right_dev"
    ip link set "$left_dev" netns "$left"
    ip link set "$right_dev" netns "$right"
    ip -n "$left" addr add "$left_addr/24" dev "$left_dev"
    ip -n "$right" addr add "$right_addr/24" dev "$right_dev"
    ip -n "$left" link set "$left_dev" up
    ip -n "$right" link set "$right_dev" up
}

create_namespace "$namespace_a"
create_namespace "$namespace_b"
first_link_remote_ns=$namespace_b
first_link_remote_dev=$veth_b
peer_b_addr=198.18.0.1
if [[ "$topology" == relay ]]; then
    create_namespace "$namespace_relay"
    first_link_remote_ns=$namespace_relay
    first_link_remote_dev=$veth_relay_a
    peer_b_addr=198.18.1.1
    connect_namespaces "$namespace_relay" "$veth_relay_b" "$peer_b_addr" \
        "$namespace_b" "$veth_b" 198.18.1.2
fi
connect_namespaces "$namespace_a" "$veth_a" 198.18.0.1 \
    "$first_link_remote_ns" "$first_link_remote_dev" 198.18.0.2

if [[ "$delay_ms" != 0 ]]; then
    ip netns exec "$namespace_a" tc qdisc add dev "$veth_a" root netem limit 65536 delay "${delay_ms}ms"
    ip netns exec "$first_link_remote_ns" tc qdisc add dev "$first_link_remote_dev" \
        root netem limit 65536 delay "${delay_ms}ms"
fi

common_args=(
    --network-name codex-perf
    --network-secret codex-perf
    --disable-p2p true
    --disable-tcp-hole-punching true
    --disable-udp-hole-punching true
    --disable-upnp true
    --disable-ipv6 true
    --multi-thread false
    --mtu 1360
    --console-log-level warn
)

core_a_args=(--listeners "${protocol}://0.0.0.0:11010")
if [[ "$topology" == relay ]]; then
    ip netns exec "$namespace_relay" taskset -c "$core_relay_cpu" "$binary" \
        "${common_args[@]}" --hostname perf-relay --instance-name perf-relay \
        --ipv4 10.250.0.3 --listeners "${protocol}://0.0.0.0:11010" \
        --rpc-portal "$rpc_portal" --state-dir "$output_dir/state-relay" \
        >"$output_dir/core-relay.log" 2>&1 &
    core_relay_pid=$!
    core_a_args=(--no-listener --peers "${protocol}://198.18.0.2:11010")
fi

ip netns exec "$namespace_a" taskset -c "$core_a_cpu" "$binary" \
    "${common_args[@]}" \
    --hostname perf-a \
    --instance-name perf-a \
    --ipv4 10.250.0.1 \
    "${core_a_args[@]}" --rpc-portal "$rpc_portal" --state-dir "$output_dir/state-a" \
    >"$output_dir/core-a.log" 2>&1 &
core_a_pid=$!

sleep 1

ip netns exec "$namespace_b" taskset -c "$core_b_cpu" "$binary" \
    "${common_args[@]}" \
    --hostname perf-b \
    --instance-name perf-b \
    --ipv4 10.250.0.2 \
    --no-listener \
    --peers "${protocol}://${peer_b_addr}:11010" \
    --rpc-portal "$rpc_portal" --state-dir "$output_dir/state-b" \
    >"$output_dir/core-b.log" 2>&1 &
core_b_pid=$!

connected=false
for _ in $(seq 1 100); do
    if ip netns exec "$namespace_b" ping -c 1 -W 1 10.250.0.1 \
        >"$output_dir/ping.log" 2>&1; then
        connected=true
        break
    fi
    if ! kill -0 "$core_a_pid" 2>/dev/null ||
        ! kill -0 "$core_b_pid" 2>/dev/null; then
        echo "an EasyTier core exited before connectivity was established" >&2
        exit 1
    fi
    sleep 0.2
done

if [[ "$connected" != true ]]; then
    echo "EasyTier peers did not become reachable" >&2
    exit 1
fi

rpc() {
    local namespace=$1
    shift
    timeout --kill-after=1s 3s ip netns exec "$namespace" "$cli" --rpc-portal "$rpc_portal" "$@"
}

verify_relay_route() {
    local namespace=$1 hostname=$2
    rpc "$namespace" --output json --verbose route list |
        jq -e --arg host "$hostname" '
            [.peer_routes[].route] as $routes
            | any($routes[]; .hostname == $host and .cost == 2 and
                (.next_hop_peer_id as $next | any($routes[];
                    .peer_id == $next and .hostname == "perf-relay" and .cost == 1)))
        ' >/dev/null
}

if [[ "$topology" == relay ]]; then
    verify_relay_route "$namespace_a" perf-b
    verify_relay_route "$namespace_b" perf-a
fi

snapshot_node() {
    local namespace=$1 pid=$2 output=$3
    # Strip the parenthesized process name before using the /proc field offsets.
    awk -v hz="$clock_ticks_per_second" '
        { sub(/^.*\) /, ""); printf "%.6f\n", ($12 + $13) / hz }
    ' "/proc/$pid/stat" >"$output.cpu-seconds"
    ip -s -j -n "$namespace" link show >"$output.links.json"
    if [[ "$delay_ms" != 0 ]]; then
        ip netns exec "$namespace" tc -s -j qdisc show >"$output.qdisc.json"
    fi
    if [[ -n "$cli" ]]; then
        rpc "$namespace" stats prometheus >"$output.metrics"
    fi
}

snapshot_nodes() {
    local output=$1
    snapshot_node "$namespace_a" "$core_a_pid" "$output-a"
    snapshot_node "$namespace_b" "$core_b_pid" "$output-b"
    if [[ "$topology" == relay ]]; then
        snapshot_node "$namespace_relay" "$core_relay_pid" "$output-relay"
    fi
}

clock_ticks_per_second=$(getconf CLK_TCK)
traffic_args=()
if [[ -n "$udp_payload" ]]; then
    traffic_args=(-u -l "$udp_payload" -b "$udp_rate")
fi

ip netns exec "$namespace_a" taskset -c "$iperf_server_cpu" iperf3 -s --json \
    >"$output_dir/iperf-server.log" 2>&1 &
iperf_server_pid=$!
sleep 0.5

ip netns exec "$namespace_b" taskset -c "$iperf_client_cpu" \
    iperf3 -c 10.250.0.1 -t 2 -O 1 --json --get-server-output "${traffic_args[@]}" \
    >"$output_dir/warmup.json"

for direction in forward reverse; do
    reverse_arg=()
    if [[ "$direction" == reverse ]]; then
        reverse_arg=(-R)
    fi
    for iteration in $(seq 1 "$repeats"); do
        output="$output_dir/${direction}-${iteration}"
        snapshot_nodes "$output-before"
        ip netns exec "$namespace_b" ping -n -i 0.05 -w "$((duration + omit_seconds))" 10.250.0.1 \
            >"$output.ping" 2>&1 &
        ping_pid=$!
        ip netns exec "$namespace_b" taskset -c "$iperf_client_cpu" \
            iperf3 -c 10.250.0.1 \
            -t "$duration" \
            -O "$omit_seconds" \
            --json --get-server-output \
            "${traffic_args[@]}" \
            "${reverse_arg[@]}" \
            >"$output.json"
        wait "$ping_pid" || true
        ping_pid=
        snapshot_nodes "$output-after"
        awk -F'time=' '/time=/ { split($2, value, " "); print value[1] }' "$output.ping" |
            jq -s 'sort | if length == 0 then null else .[(length * 0.95 | ceil) - 1] end' \
            >"$output.rtt-p95-ms"
    done
done

median_bps() {
    local direction=$1 iteration
    local -a results=()
    for ((iteration = 1; iteration <= repeats; iteration++)); do
        results+=("$output_dir/$direction-$iteration.json")
    done
    jq -s '
        map(if .error then error(.error) else
            (.end.sum_received.bits_per_second // .end.sum.bits_per_second // error("missing throughput"))
        end) | sort |
        if length % 2 == 1 then
            .[length / 2 | floor]
        else
            (.[length / 2 - 1] + .[length / 2]) / 2
        end
    ' "${results[@]}"
}

forward_bps=$(median_bps forward)
reverse_bps=$(median_bps reverse)
jq -n \
    --arg binary "$binary" \
    --arg protocol "$protocol" \
    --arg topology "$topology" \
    --argjson delay_ms "$delay_ms" \
    --arg udp_payload "$udp_payload" \
    --arg udp_rate "$udp_rate" \
    --argjson repeats "$repeats" \
    --argjson duration_seconds "$duration" \
    --argjson forward_bps "$forward_bps" \
    --argjson reverse_bps "$reverse_bps" \
    '{
        binary: $binary,
        peer_transport: $protocol,
        topology: $topology,
        first_link_one_way_delay_ms: $delay_ms,
        udp_payload_bytes: (if $udp_payload == "" then null else $udp_payload | tonumber end),
        udp_offered_rate: (if $udp_payload == "" then null else $udp_rate end),
        repeats: $repeats,
        duration_seconds: $duration_seconds,
        forward_bps: $forward_bps,
        reverse_bps: $reverse_bps,
        directional_median_bps: (($forward_bps + $reverse_bps) / 2)
    }' | tee "$output_dir/summary.json"

echo "results: $output_dir"
