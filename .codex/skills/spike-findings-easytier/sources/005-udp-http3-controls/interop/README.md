# AWG 3.1 interoperability and QUICv2 capability

The ignored EasyTier interoperability test passed on macOS ARM64 in 19.32 seconds. EasyTier source and Cargo.lock came from `dd29164cd92f31c0fdf62c3040a2c27459397327`. The sibling amneziawg-go checkout had a clean tracked tree at `08fe3d33bbb116be09a6183d02609311b8b0c9e8`. The run used Rust 1.95.0 and a cached Go 1.25.0 toolchain. [Test log](../../../../../../.planning/spikes/005-udp-http3-controls/interop/amneziawg-interop-darwin-arm64.log)

The test ran ten positive configurations with both initiators over IPv4 loopback UDP. It checked byte-for-byte IPv4 and IPv6 inner packet delivery through the Rust userspace tunnel and Go ChannelTUN, using vanilla WG as a control and covering AWG H/S/J, random trailers, disabled cookies on one or both peers, header protection, content padding addition and rekey. An H1 mismatch and an incorrect peer key prevented delivery with either initiator. Two additional Go-initiated cases over IPv6 loopback UDP checked the Rust responder's cookie behavior under a test-forced load condition.

The result covers userspace interoperability. Linux kernel TUN, mobile peers, real network DPI and performance are outside this run. The project-specific QUIC imitation path likewise needs separate measurements with two EasyTier nodes. The stock Go peer accepts configurable CPS packets including I1, and its test configuration implements none of the EasyTier profile's QUIC-like short-header behavior or its Initial adaptation. See [the pinned EasyTier imitation profile](https://github.com/vik-borisov/EasyTierAwg/blob/dd29164cd92f31c0fdf62c3040a2c27459397327/docs/amneziawg-prototype.md#fixed-quic-imitation) and [the upstream Go UAPI](https://github.com/amnezia-vpn/amneziawg-go/blob/08fe3d33bbb116be09a6183d02609311b8b0c9e8/device/uapi.go#L435).

## Reproduce the offline run

The archived source was unpacked into `/private/tmp/easytier-dpi2-awg-interop/src`. The only edit in that temporary export changed `Command::new("go")` at line 488 of `easytier/tests/amneziawg_interop.rs` to the absolute cached Go 1.25.0 binary. The system launcher attempted checksum verification even with its toolchain present in the cache. The test assertions, Go fixture, product source and lockfile stayed at the pinned revision.

```sh
export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local CARGO_NET_OFFLINE=true
export AWG_GO_DIR=/Users/viborisov/github/easytier-awg/easytier/amneziawg-go
export AWG_GO_REV=08fe3d33bbb116be09a6183d02609311b8b0c9e8
export GOCACHE=/private/tmp/easytier-dpi2-awg-interop/gocache
export CARGO_TARGET_DIR=/private/tmp/easytier-dpi2-awg-interop/target
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
cargo test --manifest-path /private/tmp/easytier-dpi2-awg-interop/src/Cargo.toml \
  --locked --offline -p easytier --no-default-features --features amneziawg \
  --test amneziawg_interop -- --ignored --nocapture
```

The Go executable used by that export is `/Users/viborisov/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.25.0.darwin-arm64/bin/go`.

## Genuine QUICv2

The pinned EasyTier native `quic://` dialer and listener select QUIC version 1. The existing HTTP/3 control and native transport use Quinn 0.11.12 and quinn-proto 0.11.18. A temporary loopback probe using that HTTP/3 control's exact Cargo manifest and lock received `ConnectError::UnsupportedVersion` for RFC 9369 wire version `0x6b3343cf` both with the default endpoint and after forcing that value into the supported-version list. The error occurred synchronously before sending any datagram. The cached Go x/net v0.44.0 declares the v2 constant, while its endpoint and receive paths handle only v1. A genuine QUICv2 data-transfer result needs a locally available v2-capable client and server. [Capability log](../../../../../../.planning/spikes/005-udp-http3-controls/interop/quic-v2-capability-darwin-arm64.log), [native transport source](https://github.com/vik-borisov/EasyTierAwg/blob/dd29164cd92f31c0fdf62c3040a2c27459397327/easytier/src/tunnel/quic.rs#L454-L478)
