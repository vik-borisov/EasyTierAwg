# AmneziaWG 3.1 transport

Build EasyTier with the `amneziawg` feature to enable the `awg://` transport. It uses WireSock BoringTun 0.8.0 as a library, pinned to revision `ea0f5f85946ed69fcb0ad2f4dadfb46a672e1c0d`. The standard `wg://` transport and VPN portal use `boringtun-easytier` 0.6.1.

## Running two nodes

```sh
cargo build --locked -p easytier --features amneziawg --bin easytier-core
target/debug/easytier-core --config-file /absolute/path/node.toml
```

Set the same EasyTier network identity on both machines. For the initial connection, add a reachable AWG listener to the peer list. The default port for `awg://` is UDP 11011. Use different UDP ports if WG and AWG listeners share an IP address.

Use the following settings in node **B**'s main TOML file.

```toml
instance_name = "awg-b"
ipv4 = "10.144.144.2"
listeners = ["awg://10.0.0.2:11011"]

[network_identity]
network_name = "awg-lab"
network_secret = "<shared overlay secret>"
```

On node **A**, set a different `instance_name`, use `10.144.144.1` and configure its own listener address. Add node **B** as a peer at the end of the file. Once nodes have overlay connectivity, EasyTier can discover direct routes to peers with reachable AWG listeners.

```toml
[[peer]]
uri = "awg://10.0.0.2:11011"
```

By default, EasyTier derives separate AWG initiator and listener keys from the network identity. On a network without a shared secret, anyone can derive the transport bootstrap keys from the public network identity. The standard EasyTier overlay handshake authenticates the peer and checks whether it can join the network. Each listener socket supports up to 4,096 concurrent sessions, including up to 128 pending handshakes.

The built-in profile also derives a separate header protection key from the network name and secret. This hides packet type markers shared across installations from observers who lack the key. On a network without a shared secret, anyone can derive the header protection key from the network name. Packet sizes and timing remain visible. When migrating from an older built-in profile, update both ends of the AWG connection.

## Optional local profile

To use a custom profile, set `amneziawg_profile` in the main TOML file. Coordinate the settings with the peer, then put this node's private key and the expected peer's public key in the profile as Base64 strings. Restrict access to the file with `chmod 600`. Keep it outside the directory passed to `--config-dir`, where each TOML file starts its own EasyTier instance.

```toml
private_key = "<this node's private key>"
peer_public_key = "<peer's public key>"
h1 = [100, 101]
h2 = [200, 201]
h3 = [300, 301]
h4 = [400, 401]
s1 = 20
s2 = 24
s3 = 16
s4 = 32
jc = 2
jmin = 73
jmax = 90
random_trailers = true
```

The profile supports inclusive ranges for header values `h1`–`h4`, prefixes `s1`–`s4` of up to 64 bytes and up to eight pre-handshake datagrams of up to 1,200 bytes each. It also supports `random_trailers`, an optional `header_protection_key` and `content_padding_addition = [min, max]` of up to 32 bytes. Cookie protection is enabled by default (`disable_cookies = false`). Each node applies its own `disable_cookies` setting. Header values, prefixes, header protection and `random_trailers` must be compatible at both ends.

Both the outer UDP connection and the TUN interface support IPv4 and IPv6. The outer UDP payload limit is 1,232 bytes. AWG splits EasyTier frames that exceed a single datagram's capacity into fragments within the encrypted session. The receiver reassembles them. If the operating system rejects a datagram because of its size, AWG lowers the session's datagram budget and splits the frame again. Configure the TUN MTU as you would for any EasyTier instance.

## Fixed QUIC imitation

When using built-in network keys, add the following setting to the main TOML file on both nodes, before the first table.

```toml
amneziawg_protocol_imitation = "quic"
```

If the nodes use `amneziawg_profile`, set the mode in each local profile file instead.

```toml
protocol_imitation = "quic"
```

Configure the mode in one place only. Set it to `"none"` or omit the field to use the ordinary profile. The setting applies to all `awg://` connections for that instance. The built-in QUIC profile uses a derived header protection key. To enable header protection with a local profile file, use the same `header_protection_key` on both nodes and set each of S1–S4 to 12–64 bytes. With no header protection key, QUIC imitation requires at least one byte in each prefix.

Before each handshake attempt, the initiator sends one QUIC v1 Initial containing a curl-profile TLS ClientHello. This Initial replaces the additional Jc datagrams. Both nodes then use WireSock's QUIC-like short headers for the AWG handshake and subsequent traffic. Data travels within the encrypted AWG session.

The pinned WireSock generator produces 1,250-byte Initial datagrams for curl and Chrome and 1,252-byte datagrams for Firefox. EasyTier decrypts the locally generated curl Initial, preserves the entire CRYPTO frame, removes 50 bytes of PADDING, and applies packet protection again with a new connection ID. The resulting Initial sent over the network is 1,200 bytes. Every outer UDP payload is limited to 1,232 bytes, which fits within the 1,280-byte IPv6 MTU with the 40-byte IPv6 base header and 8-byte UDP header. [WireSock generator](https://github.com/Wiresock-Foundation/wiresock-boringtun/blob/ea0f5f85946ed69fcb0ad2f4dadfb46a672e1c0d/boringtun/src/noise/quic/generator.rs) · [Minimum QUIC Initial size](https://www.rfc-editor.org/rfc/rfc9000.html#section-14.1)

## Migrating from `wg://` to `awg://`

Start by deploying a build with `amneziawg` on both ends of one link. Add an `awg://` listener on a free UDP port on the receiving node, then add that address to the other node's `peer` list. Keep the network identity and TUN addresses. Other nodes can continue using WG links on the same overlay.

Run `easytier-cli peer list` to verify an active AWG connection to the expected peer. Use `easytier-cli route list` to check the next hop for remote overlay addresses, then verify delivery through TUN. Once those checks pass, remove the old `wg://` entry for this link. To roll back, restore the previous WG listener and peer entry, then repeat the route and delivery checks.

## Local checks

```sh
cargo check --locked -p easytier --no-default-features --features amneziawg --lib
cargo check --locked -p easytier --all-targets
cargo build --locked -p easytier --bin easytier-core
cargo test --locked -p easytier --features amneziawg --lib amneziawg
cargo test --locked -p easytier --features amneziawg --lib wireguard
GOPROXY=https://proxy.golang.org cargo test --locked -p easytier \
  --features amneziawg --test amneziawg_interop -- --ignored --nocapture
```

The last command requires Go 1.25 and a sibling checkout of `amneziawg-go` at `08fe3d33bbb116be09a6183d02609311b8b0c9e8`. Use `AWG_GO_DIR` and `AWG_GO_REV` to select a different local checkout and revision. For the older revision `b5928efb6ca19f0153958460c3d141f04abc5c2e`, the test harness primes ChannelTUN with an empty frame after loading the profile. The first Go read can otherwise use a stale `S4` value. The newer revision includes the fix from `7a9b2d2`.

The Rust tests for the QUIC profile use IPv6 loopback to check the Initial size, header protection in both directions, handshake retries after dropping the first initiation, and delivery of 1,500-byte frames. A separate test decrypts the adapted Initial and compares its TLS ClientHello with the original. A pair of EasyTier instances using built-in keys also verifies direct routing and bidirectional IPv4 delivery over the overlay. Assessing the effect of imitation on DPI requires measurements on the specific operator's network.

The interoperability test compares IPv4 and IPv6 packets sent in both directions. Both Go revisions passed these checks on macOS arm64.

| Profile or condition | Result |
| --- | --- |
| Vanilla WG, AWG H/S/J, and both AWG 3.1 flags tested separately and together | Delivery succeeds with either Rust or Go as initiator |
| `DisableCookies` on just the Rust side or just the Go side | Delivery succeeds with either Rust or Go as initiator |
| Header protection, CPA, and a combined profile with session rekeying | Delivery succeeds and the combined profile rekeys the session |
| Mismatched `H1` or an incorrect public key | Delivery fails with either initiator |
| Go initiator, Rust responder under forced load over IPv6 UDP | The initiator receives a cookie challenge when protection is enabled. With `DisableCookies`, the exchange proceeds without one. |

## Linux test lab

The full test suite requires `iproute2`, `bridge-utils`, `iputils-ping`, `jq`, `iperf3`, `/dev/net/tun`, kernel WireGuard support and permission to manage network namespaces.

The `EasyTier AWG Linux` workflow runs on `ubuntu-24.04` on pushes to `ci/awg-linux` or `ci/awg-linux/**`. You can also run it manually in Actions when the workflow is present on the default branch. It checks the `full,amneziawg` build, the standard build without AWG, an AWG library build without WG, the standard WG mesh and VPN portal, both pinned `amneziawg-go` revisions, and Linux TUN. [GitHub Actions workflow dispatch](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_dispatch)

You can run the TUN check on its own on Linux. The script creates two temporary network namespaces connected by a veth pair with an MTU of 1,280. It generates keys and verifies routing and bidirectional IPv4 ICMP delivery through the system TUN interfaces used by EasyTier.

```sh
cargo build --locked -p easytier --features full,amneziawg --bin easytier-core
sudo bash .github/scripts/test-awg-linux-netns.sh "$PWD/target/debug/easytier-core"
```

The parity test also covers a listener serving multiple peers, direct route discovery, peer address changes, reconnection after a disconnect, IPv4 and IPv6 underlays, IPv4 and IPv6 delivery through TUN, and reductions in the underlay MTU.

```sh
cargo build --locked -p easytier --features full,amneziawg --bin easytier-core --bin easytier-cli
sudo bash .github/scripts/test-wg-awg-linux-parity.sh \
  "$PWD/target/debug/easytier-core" "$PWD/target/debug/easytier-cli"
```

The four-node failover test switches between two routes through different relays. It runs a WG baseline, then uses the same topology with one AWG link and one WG link on each route. Both runs use AES-GCM overlay encryption. The test verifies the two route transitions in the routing table, isolates the selected relay and records the time to the first successful reply over the backup path for IPv4 and IPv6 in both directions. The log records which relay carried the return traffic before the failure.

```sh
sudo bash .github/scripts/test-wg-awg-linux-failover.sh \
  "$PWD/target/debug/easytier-core" "$PWD/target/debug/easytier-cli"
```

The baseline benchmark runs WG and AWG on the same two-node IPv4 setup with an MTU of 1,380. For each transport, it sends 100 ICMP requests and runs one five-second TCP stream with `iperf3`. The `BASELINE` summary reports receiver throughput, p50/p95/p99 round-trip times, startup time including TUN and route setup, combined CPU usage and RSS for the two EasyTier processes, and the size of the shared debug build. CI also compares the size of `easytier-core` built with `full,amneziawg` and with `full`.

```sh
sudo bash .github/scripts/test-wg-awg-linux-baseline.sh \
  "$PWD/target/debug/easytier-core" "$PWD/target/debug/easytier-cli"
```

These scenarios exercise AWG over veth and TUN on Linux. Direct AWG connectivity through NAT, lossy or filtered networks, individual handshake timings, sustained workloads and other platforms require separate testing.
