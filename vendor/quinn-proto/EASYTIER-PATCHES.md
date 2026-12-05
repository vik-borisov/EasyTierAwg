# EasyTier QUICv2 support

The base package is the official crates.io quinn-proto 0.11.19 distribution.

- Archive SHA-256 `0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe`
- Registry source `https://crates.io/api/v1/crates/quinn-proto/0.11.19/download`
- The archive checksum matches the official sparse index entry for 0.11.19.

The local changes export `QUIC_VERSION_2`, encode and decode the RFC 9369 long-header packet types, and select Rustls QUICv2 Initial keys and Retry integrity parameters. The default supported version list retains its upstream values. EasyTier selects native tunnel versions through explicit endpoint configuration.

The standalone workspace declaration allows the vendored crate's upstream tests to run directly. A packet-type regression covers both QUIC versions.

This package includes upstream 0.11.19 Retry handling fixes. The upstream MIT and Apache licenses are retained in this directory.
