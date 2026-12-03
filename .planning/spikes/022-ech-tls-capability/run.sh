#!/usr/bin/env bash
set -euo pipefail

root=$(git rev-parse --show-toplevel)
spike="$root/.planning/spikes/022-ech-tls-capability"
source_commit=f3aae41ab55964847e90047597aa58452755aed6
output=${1:?Usage: bash run.sh /absolute/path/to/new-output-directory}
mkdir "$output"
output=$(cd "$output" && pwd)

git -C "$root" show "$source_commit:easytier/src/tunnel/tls.rs" |
    sed -n '1,71p' > "$output/easytier-tls.rs"
git -C "$root" show "$source_commit:easytier/src/tunnel/tls_transport.rs" |
    sed -n '19,43p' > "$output/easytier-transport-tls.rs"

export EASYTIER_TLS_SOURCE="$output/easytier-tls.rs"
export EASYTIER_TRANSPORT_TLS_SOURCE="$output/easytier-transport-tls.rs"
export CARGO_TARGET_DIR="${PROBE_TARGET_DIR:-"$output/target"}"
cargo run --offline --locked --quiet --manifest-path "$spike/probe/Cargo.toml" > "$output/rustls-ring.txt"
cargo run --offline --locked --quiet --manifest-path "$spike/probe/Cargo.toml" \
    --features hpke-control > "$output/rustls-hpke.txt"
(
    cd "$root/.planning/spikes/004-endpoint-ech"
    GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local CGO_ENABLED=0 go run .
) > "$output/go-loopback.json"
(
    cd "$output"
    shasum -a 256 easytier-tls.rs easytier-transport-tls.rs \
        rustls-ring.txt rustls-hpke.txt go-loopback.json > SHA256SUMS
)
python3 "$spike/verify.py" "$output"
