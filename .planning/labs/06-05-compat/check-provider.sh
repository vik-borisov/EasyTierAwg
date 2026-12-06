#!/usr/bin/env bash
set -euo pipefail

lab=$(cd -- "$(dirname -- "$0")" && pwd)
quinn=${QUINN_0605_CHECKOUT:-"$lab/../../../../../.worktrees/quinn-upstream-quic-v2-06-05"}
patched=${QUINN_0605_RUSTLS_SOURCE:-}
archive48_sha=86c8de8f13bac4bb046743409c751e2343621c0293a805c143ede57c5c95c3f8
archive46_sha=48e13bd8c0e9365c43cfa5c9e8f9ad49d3c8444926c9aac819e0e4dc503c8fdf

unpack() {
    local version=$1 checksum=$2 patch_file=$3 output=$4 archive=$5
    mkdir "$output"
    if [[ -z "$archive" ]]; then
        local candidates=()
        shopt -s nullglob
        candidates=("${CARGO_HOME:-$HOME/.cargo}"/registry/cache/*/rustls-"$version".crate)
        shopt -u nullglob
        archive=${candidates[0]:-}
    fi
    if [[ -z "$archive" ]]; then
        archive="$output/archive.crate"
        curl --fail --location --silent --show-error \
            "https://static.crates.io/crates/rustls/rustls-$version.crate" --output "$archive"
    fi
    printf '%s  %s\n' "$checksum" "$archive" | shasum -a 256 -c -
    tar -xzf "$archive" --strip-components=1 -C "$output"
    if [[ "$archive" == "$output/archive.crate" ]]; then
        rm "$archive"
    fi
    patch --batch -d "$output" -p1 < "$patch_file"
}

materialize() {
    unpack 0.23.48 "$archive48_sha" "$lab/rustls-quic-version.patch" "$1" \
        "${QUINN_0605_RUSTLS_ARCHIVE:-}"
}

if [[ "${1:-}" == --materialize ]]; then
    materialize "$2"
    exit
fi

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
if [[ -z "$patched" ]]; then
    patched="$scratch/rustls-local"
    materialize "$patched"
fi
patched=$(cd -- "$patched" && pwd -P)

if [[ "${1:-}" == --quinn-pair || "${1:-}" == --quinn-regressions ]]; then
    cargo_quinn() {
        local subcommand=$1
        shift
        cargo --config "patch.crates-io.rustls.path='$patched'" "$subcommand" \
            --manifest-path "$quinn/Cargo.toml" "$@"
    }
    cargo_quinn tree --locked --offline -p quinn-proto -i rustls --depth 0 | rg -F "rustls v0.23.48 ($patched)"
    for provider in rustls-ring rustls-aws-lc-rs; do
        features=(--no-default-features --features "$provider")
        if [[ "$1" == --quinn-pair ]]; then
            names=$(cargo_quinn test --locked --offline -p quinn-proto "${features[@]}" "$2" -- --list)
            printf '%s\n' "$names"
            printf '%s\n' "$names" | rg "^tests(::[a-z_]+)*::$2[^ ]*: test$"
            cargo_quinn test --locked --offline -p quinn-proto "${features[@]}" "$2"
        else
            cargo_quinn test --locked --offline -p quinn-proto "${features[@]}"
            cargo_quinn test --locked --offline -p quinn --lib --no-default-features \
                --features "runtime-tokio,$provider"
        fi
    done
    exit
fi

baseline="$scratch/baseline"
mkdir "$baseline"
old="$lab/../06-quinn-rustls/provider-contract"
cp "$old/Cargo.toml" "$old/Cargo.lock" "$baseline/"
cp -R "$old/src" "$baseline/"
unpack 0.23.46 "$archive46_sha" "$old/rustls-0.23.46.patch" "$baseline/rustls-local" \
    "${QUINN_0605_BASELINE_ARCHIVE:-}"

replay="$scratch/replay"
mkdir "$replay"
cp "$lab/provider-probe/Cargo.toml" "$lab/provider-probe/Cargo.lock" "$replay/"
cp -R "$lab/provider-probe/src" "$replay/"
ln -s "$patched" "$replay/rustls-local"

for probe in "$baseline" "$replay"; do
    (
        cd "$probe"
        cargo fmt --check
        for provider in ring aws-lc-rs; do
            output=$(cargo run --locked --offline --quiet --no-default-features --features "$provider")
            printf '%s\n' "$output"
            expected=23
            if [[ "$probe" == "$baseline" ]]; then
                expected=14
            fi
            [[ $(printf '%s\n' "$output" | rg -c ' PASS$') == "$expected" ]]
        done
    )
done
