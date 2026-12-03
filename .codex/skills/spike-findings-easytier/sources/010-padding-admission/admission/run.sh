#!/usr/bin/env bash
set -euo pipefail

if (($# > 1)); then
    printf 'usage: bash %s [new-scratch-directory]\n' "$0" >&2
    exit 2
fi
dpi010_source="$(cd -- "$(dirname -- "$0")" && pwd)"
dpi010_repo="$(git -C "$dpi010_source" rev-parse --show-toplevel)"
if (($# == 1)); then
    mkdir -- "$1"
    dpi010_work="$(cd -- "$1" && pwd)"
else
    dpi010_work="$(mktemp -d)"
fi
mkdir -- "$dpi010_work/logs"

export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
for revision in bea3953925fd95514145e9fa158b595e20655b87 d608509fb8610a198061ee447609f295906a8037; do
    short="${revision:0:8}"
    checkout="$dpi010_work/$short"
    mkdir -- "$checkout"
    git -C "$dpi010_repo" archive "$revision" | tar -xf - -C "$checkout"
    # Archive mtimes differ from checkout mtimes. Never share a Cargo target between revisions.
    export CARGO_TARGET_DIR="$dpi010_work/target-$short"
    stock_status=0
    stock_log="$dpi010_work/logs/stock-$short.log"
    cargo test --manifest-path "$checkout/Cargo.toml" --locked --offline -p easytier-core --lib \
        peers::conn::peer_conn::security_tests -- --nocapture > "$stock_log" 2>&1 || stock_status=$?
    if [[ "$short" == bea39539 ]]; then
        ((stock_status == 0))
        rg -Fq 'test result: ok. 14 passed; 0 failed' "$stock_log"
    else
        # This exact revision contains a known failing expectation, retained in its pristine log.
        ((stock_status == 101))
        rg -Fq 'test result: FAILED. 16 passed; 1 failed' "$stock_log"
        rg -Fq 'security_tests::unverified_responder_receives_no_identity ... FAILED' "$stock_log"
    fi

    tests="$checkout/easytier-core/src/peers/conn"
    cp -- "$dpi010_source/observe.rs" "$tests/peer_conn_dpi010_observe.rs"
    printf '\ninclude!("peer_conn_dpi010_observe.rs");\n' >> "$tests/peer_conn_security_tests.rs"
    cargo test --manifest-path "$checkout/Cargo.toml" --locked --offline -p easytier-core --lib \
        peers::conn::peer_conn::security_tests::dpi010_compare_admission_frames \
        -- --nocapture > "$dpi010_work/logs/observe-$short.log" 2>&1
done

python3 "$dpi010_source/verify.py" "$dpi010_work/logs/observe-bea39539.log" \
    "$dpi010_work/logs/observe-d608509f.log" > "$dpi010_work/comparison.json"
printf 'Evidence in %s\n' "$dpi010_work"
