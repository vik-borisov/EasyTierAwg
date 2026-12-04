# TLS constructor observer

This laboratory build adds timing observations to the admitted client-setup
probe recipe. It does not change TLS configuration, cryptographic providers,
algorithms, CA validation, required ECH, peer admission, or the buffered server.
It uses a private Rustls 0.23.46 source copy, CARGO_HOME and target cache.

Run from the EasyTier Git root:

```bash
python3 -B .planning/labs/02-wss/bench/tls-constructor/instrument/build.py --self-test
python3 -B .planning/labs/02-wss/bench/tls-constructor/instrument/build.py
```

The builder requires a fresh `target/dpi-phase2-build/tls-constructor*` work
directory. It verifies all original Rustls package files against the pinned
offline `.crate` archive and its Cargo.lock checksum. The only lockfile change
removes Rustls's registry source and checksum for the explicit local path patch.
It resolves the selected EasyTier normal/build graph, then compiles ARM64 MUSL
release with `--locked --offline`. The historical CLI is copied without rebuild.

`prepare.py` regenerates both patches from the verified original source and
the retained `client-setup-probe01` source. The build consumes the published
patches, rather than regenerating them implicitly.

The new environment switch is `EASYTIER_LAB_WSS_TLS_CONSTRUCTOR_PROBE`.
Absent or `off` disables collection. `on` enables it. Other values reject the
connection before the constructor. The independent previous switch
`EASYTIER_LAB_WSS_CLIENT_SETUP_PROBE=on` retains its existing 7/3 setup spans.
The runner enables both only in its observed conditions.

| Stage | Parent | Depth | Present without ECH |
| --- | --- | ---: | --- |
| constructor | root | 0 | yes |
| hello_input | constructor | 1 | yes |
| initial_key_share | constructor | 1 | yes |
| ech_state | constructor | 1 | no |
| hpke_setup | ech_state | 2 | no |
| emit_client_hello | constructor | 1 | yes |
| ech_hello | emit_client_hello | 2 | no |
| hpke_seal | ech_hello | 3 | no |

`seq` is zero-based entry order. Records are emitted in that order. Parent
intervals contain children. ECH-only intervals are structurally absent without
ECH. Do not sum parent and child durations. Preserve the unmeasured remainder.

Every endpoint independently samples Linux `CLOCK_MONOTONIC`,
`CLOCK_THREAD_CPUTIME_ID` and Linux `SYS_gettid`. `clock_valid=true` requires
successful clocks, an unchanged TID and nondecreasing readings. All nodes must
share the constructor's TID when verifying a complete capture. Values use
nanoseconds as units without promising nanosecond accuracy. Wall/CPU readings
are sequential, not simultaneous; interpretation must retain measured observer
uncertainty. A wall-minus-thread-CPU difference alone cannot identify its cause.

The bounded, non-Send Rustls guard is active only during synchronous
`TlsConnector::connect`. Its thread-local state is cleared before `.await`,
including on unwind. It captures at most 32 nodes at depth below eight. There
is no log I/O inside intervals. Markers are emitted only after TLS succeeds and
required ECH is accepted, with the original TCP local/peer tuple. The runner
must additionally match that tuple to the actual bidirectional payload socket.

Marker prefix is `wss_tls_constructor_probe=stage`. Fields are `role`,
`local_addr`, `peer_addr`, `ech`, `stage`, `parent`, `seq`, `depth`, `clock`,
`cpu_clock`, `start_ns`, `end_ns`, `cpu_start_ns`, `cpu_end_ns`, `thread_start`,
`thread_end`, and `clock_valid`. No key/config/certificate bytes are logged.

Pinned Rustls boundaries are `client_conn.rs:891` for hello input,
`hs.rs:156–182` for initial key share, ECH state and hello emission, and
`hs.rs:422` for ECH hello transformation. `hpke_setup` wraps
`ech.rs:351–354`, including argument serialization/public-key cloning.
`hpke_seal` wraps `ech.rs:442–444`, including outer hello encoding. Neither is
an isolated cryptographic primitive measurement. `send_msg` queues the hello
inside Rustls; socket transmission occurs during the subsequent awaited future.

The explicit no_std wrapper compile check covers Rustls's prelude boundary.
The five isolated observer unit checks cover inactive normal/error returns,
entry ordering and nesting, rejected nested activation, unwind cleanup, and
capacity overflow. They do not replace the runner's socket/ECH/peer/payload
checks. A successful build alone makes no latency or budget claim.

`attempts.json` preserves the two preparation failures before compilation,
including the unwanted dependency re-resolution and the unrelated full-workspace
metadata cache miss. Both are retained under their original target directories.
It also preserves the first integration compile's missing Vec import, which the
standalone std unit tests had not exposed. Subsequent resolution and compilation
use private caches. The successful attempt must show actual integrated Rustls
and EasyTier release compilation, independently of the observer checks.
