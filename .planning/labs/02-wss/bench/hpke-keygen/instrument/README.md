# First-use key generation and RNG helper

Run the standalone Linux ARM64 MUSL executable with:

```text
hpke-keygen --mode K|R --probe off|on --slot-id ASCII --wait-stdin
```

The optional stdin gate reads one byte before native t0. It permits the runner
to verify post-exec PID, executable SHA, command line, main task and starttime.
Only argument parsing, record allocation and native clock reads occur in the
helper's own code before t0. Library startup before main remains unobserved.

Mode K performs a no-RNG control. R calls ordinary aws_lc_rs::rand::fill for
32 bytes before key one, records its full interval and zeroizes the temporary
buffer. Both modes generate eight fresh X25519 PrivateKey values sequentially
on the main thread. Each result is timed before status inspection and dropped
normally. t1 is exactly the first keygen's end snapshot, not another clock read.
The full t0..t1 includes control, scratch cleanup and intervening bookkeeping.

The same ELF switches nested observations with --probe off/on. The private
AWS-LC patch wraps the original one RAND_bytes call inside X25519_keypair,
passes the original buffer and length, returns its integer result unchanged,
and retains AWSLC_ABORT_IF_NOT_ONE. Rust hooks receive only length/status and
capture bracketed clocks into fixed in-memory records. No key, public-key or
random-buffer contents are logged. Scalar processing and public-key derivation
are unchanged. Records are printed only after the generation loop completes.

Stdout is one schema=1 JSON object with slot_id, mode, probe (a string), PID,
TID, start_gate, startup_boundary, t0, t1, control and keygen. Each of eight
successful keygen rows has a one-based index, success, start/end snapshots and
rng. With probe off rng is null; on success with probe on it contains calls=1,
len=32, result=1 and start/end snapshots. Snapshot fields are identical to
02-11: PID, mono_before_ns, cpu_ns, mono_after_ns, TID before/after, error mask
and three individual clock errno values. Abort or incomplete processes remain
unusable; the parent must retain their exit status and any stdout without
inventing missing records.

Build from the EasyTier Git root:

```bash
python3 -B .planning/labs/02-wss/bench/hpke-keygen/instrument/build.py
```

The recipe creates a private Cargo home and target, verifies the original
aws-lc-sys crate and every source member, and applies one C-file patch.
The diagnostic dependency graph is a subset of the accepted parent graph plus
the helper root and local sys source override. Selected versions are unchanged.
Actual provider features, Rust flags and release configuration are checked.
The existing no-crypto clock calibrator is copied with its original SHA.

The first successful 1m08s build encountered an overstrict final guard requiring
equality of Cargo's opaque profile fingerprint across two workspace graphs.
Both providers' effective Rust profiles were independently confirmed identical
with JSON-only Cargo unit graphs; native compiler settings and raw build outputs
are also preserved. RUSTC_BOOTSTRAP is used only to print these unit graphs,
never to compile the helper. The unequal opaque hashes remain in features.json.
No crypto source or helper code changed during this receipt-only recovery:

```bash
python3 -B .planning/labs/02-wss/bench/hpke-keygen/instrument/build.py --resume-verify --expected-binary aeee72fbf6ef6611ef09dd30b5d7df3ab638e9697cb0371ea798ed90226ff86a
```

The original builder, completed binary and build log remain in the work tree.
The receipt records the recovery and leaves lost Python elapsed time unset;
Cargo's actual success line is retained. The immutable verification.json binds
the executable SHA to ELF64/AArch64 and absence of PT_INTERP and DT_NEEDED.
Optional rustfmt was unavailable in the pinned toolchain; no component download
or global cache mutation was attempted. Timing correctness and the clean-lab
process series require the runner's own registered measurements.
