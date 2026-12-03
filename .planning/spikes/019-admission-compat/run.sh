#!/usr/bin/env bash
set -euo pipefail

if (($# != 1)); then
    printf 'usage: bash %s NEW_SCRATCH_DIRECTORY\n' "$0" >&2
    exit 2
fi

spike_dir="$(cd -- "$(dirname -- "$0")" && pwd)"
repo_dir="$(git -C "$spike_dir" rev-parse --show-toplevel)"
revision=f3aae41ab55964847e90047597aa58452755aed6
mkdir -- "$1"
scratch_dir="$(cd -- "$1" && pwd)"
source_dir="$scratch_dir/source"
mkdir -- "$source_dir"
git -C "$repo_dir" archive "$revision" | tar -xf - -C "$source_dir"
test_dir="$source_dir/easytier-core/src/peers/conn"
cp -- "$spike_dir/probe.rs" "$test_dir/peer_conn_dpi019_probe.rs"
printf '\ninclude!("peer_conn_dpi019_probe.rs");\n' >> "$test_dir/peer_conn_security_tests.rs"

export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$scratch_dir/target}"
config_args=()
if [[ -n "${DPI019_CARGO_CONFIG:-}" ]]; then
    config_args=(--config "$DPI019_CARGO_CONFIG")
fi
{
    git -C "$repo_dir" show --no-patch --format='revision=%H%ntree=%T' "$revision"
    cargo --version
    rustc --version
    (
        cd -- "$source_dir"
        shasum -a 256 Cargo.lock easytier-core/src/peers/conn/{peer_conn.rs,peer_conn_dpi019_probe.rs,peer_conn_security_tests.rs}
    )
} > "$scratch_dir/provenance.txt"
cargo "${config_args[@]}" test --manifest-path "$source_dir/Cargo.toml" --locked --offline \
    -p easytier-core --lib peers::conn::peer_conn::security_tests -- --nocapture > "$scratch_dir/test.log" 2>&1
printf 'Evidence in %s\n' "$scratch_dir"
