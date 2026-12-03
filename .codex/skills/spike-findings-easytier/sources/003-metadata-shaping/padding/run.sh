#!/usr/bin/env bash
set -euo pipefail

spike_dir="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$spike_dir" rev-parse --show-toplevel)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

commit=d608509fb8610a198061ee447609f295906a8037
source=easytier/src/tunnel/protected_padding.rs
mkdir "$work/src"
git -C "$repo" show "$commit:$source" >"$work/full-source.rs"
expected_source_sha=5348d8c2c8b962f1616f2025845ecbb10c5958bd2cde60e38739844417b418a7
printf '%s  %s\n' "$expected_source_sha" "$work/full-source.rs" | shasum -a 256 -c - >&2
awk '/^const BUCKET_SIZE:/ { emit=1 } /^pub\(super\) struct RecordEncoder/ { exit } emit' \
    "$work/full-source.rs" >"$work/src/pinned_padding.rs"
cp "$spike_dir/probe_padding.rs" "$work/src/main.rs"
cat >"$work/Cargo.toml" <<'EOF'
[package]
name = "dpi3-padding-probe"
version = "0.1.0"
edition = "2024"

[dependencies]
bytes = "=1.12.1"
EOF

cargo run --offline --quiet --manifest-path "$work/Cargo.toml"
