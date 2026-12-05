# QUIC version selection inside rustls 0.23.46

This local probe exercises both sides of compatible QUIC v1 and v2 selection in one TLS handshake. It uses a patched copy of the published rustls crate, synthetic certificates and transport parameters, and no UDP sockets.

## Reproduce

Run from the root of the EasyTier checkout. Set `archive` to the cached rustls 0.23.46 archive on your machine. The offline runs require the dependencies pinned in `Cargo.lock` to be in the local Cargo cache. The AWS-LC run also needs its native build tools.

```sh
set -eu
probe="$PWD/.planning/labs/06-quinn-rustls/provider-contract"
archive="/absolute/path/to/rustls-0.23.46.crate"
printf '%s  %s\n' '48e13bd8c0e9365c43cfa5c9e8f9ad49d3c8444926c9aac819e0e4dc503c8fdf' "$archive" | shasum -a 256 -c -
scratch="$(mktemp -d)"
cp "$probe"/Cargo.toml "$probe"/Cargo.lock "$scratch"/
cp -R "$probe"/src "$scratch"/
mkdir "$scratch"/rustls-local
tar -xzf "$archive" --strip-components=1 -C "$scratch"/rustls-local
patch -d "$scratch"/rustls-local -p1 < "$probe"/rustls-0.23.46.patch
cd "$scratch"
cargo fmt --check
cargo run --locked --offline --quiet
cargo run --locked --offline --quiet --no-default-features --features aws-lc-rs
```

## Observations

Both ring and AWS-LC passed fourteen scenarios on arm64 with Rust 1.95.0. The assertions cover full handshakes, resumption, accepted 0-RTT during a switch, cross-version ticket rejection, and forced TLS HelloRetryRequest (HRR).

| TLS provider | ClientHello bytes without and with a ticket | ClientHello bytes with forced HRR | Passing scenarios |
|---|---:|---:|---:|
| ring | 197 and 296 | 228 | 14 |
| AWS-LC | 207 and 306 | 236 | 14 |

The server received ClientHello one byte at a time. Before the final byte, it produced no TLS output and never invoked version selection. After the final byte, selection ran once. In forced HRR cases, the server chose before emitting HRR and kept the choice through the second ClientHello. The harness forces HRR by offering secp256r1 first on the client and configuring the server to use X25519 only. Both endpoints report the expected TLS handshake kind.

The v1→v2 and v2→v1 cases completed with matching Handshake, 1-RTT, and first key-update packet keys in both directions. The normal paths emitted two client and three server TLS chunks. Paths with forced HRR emitted three client and four server chunks. Same-version controls emitted the same counts as switched connections for each path. The probe counts local TLS output chunks. QUIC packet handling and network RTT require separate transport tests.

When resuming across a switch, both sides used the original version for the ticket lookup and 0-RTT packet keys. The new ticket was bound to the selected version and resumed when that version was original for a later connection. A ticket tagged with the selected version but mismatched to the original version fell back to a full handshake, and the server rejected 0-RTT.

## Provider contract exercised

- The client emits ClientHello with the original version. Once it has a version candidate from the first decryptable server Initial, Quinn needs to call the one-shot version transition before supplying any server TLS bytes. The harness directly supplies the candidate and checks the server's selected version in the authenticated transport parameters after TLS completion.
- The server installs a one-shot callback before consuming handshake bytes. The rustls deframer assembles ClientHello and passes its complete QUIC transport parameters to the callback. The callback returns the selected version and the complete server transport parameters, which rustls installs before sending any TLS output or deriving Handshake keys. A forced HRR reuses that selection and requires the same client transport parameters in the second ClientHello.
- Handshake, 1-RTT, and key updates use the selected version. The original version remains available for early keys and TLS ticket eligibility. The server attaches the selected version to issued tickets. The probe's client ticket store scopes lookup and issuance separately.

The patch is a feasibility prototype for the provider boundary. It uses a local ticket format that causes older untagged QUIC tickets to fall back to a full handshake. The measured cases use stateful TLS tickets. The stateless branch shares the version checks but still needs a dedicated test, as do ticket migration, typed error mapping, and Quinn's public integration.
