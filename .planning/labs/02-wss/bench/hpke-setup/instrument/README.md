# HPKE setup observer

This is an isolated measurement build based on the admitted 02-09 ELF
`a5cb56cf29cccc1c276d5faa9378ccb5c663046d84f5b878939b3d5000c963ab`.
It preserves the selected HPKE suite, crypto providers, fresh ephemeral-key
generation, TLS/certificate/peer policy and the 16 KiB server buffer.

From the EasyTier Git root:

```bash
python3 -B .planning/labs/02-wss/bench/hpke-setup/instrument/build.py --self-test
python3 -B .planning/labs/02-wss/bench/hpke-setup/instrument/build.py
```

The recipe reuses the already private 02-09 Cargo home and clones its target
cache into the exclusively owned `hpke-setup-cache01`. Core release compilation
is locked and offline. The Rustls path override retains the accepted lock graph.
The exported original-source lock is first normalized exactly as in 02-09;
`Cargo.lock.parent` then describes that accepted path-patched parent graph.

`prepare.py` creates incremental patches against the retained 02-09 sources.
`make-builder.py` derives the explicit builder delta from the accepted recipe.
The build consumes the published patches. It verifies the pinned parent receipt,
ELF, source patches, Rustls crate archive and original package files.

Keep `EASYTIER_LAB_WSS_TLS_CONSTRUCTOR_PROBE` absent or `off` to disable the new
observations, or set it to `on`. Other values reject before TLS construction.
The independent existing `EASYTIER_LAB_WSS_CLIENT_SETUP_PROBE=on` retains its
setup markers. Both are enabled only in the runner's observed conditions.

The new marker prefix is `wss_hpke_setup_probe=stage`. Record metadata includes
role, local/peer socket, ECH requirement, PID, stage, parent, zero-based entry
sequence and depth. Records are emitted in entry order only after successful TLS
and required ECH acceptance. The runner must match the tuple to actual admitted
bidirectional payload delivery. No secrets or sampled random bytes are logged.

The stage tree is fixed, with 20 records in ECH mode and four without ECH:

```text
constructor
  hello_input
  initial_key_share
  ech_state
    hpke_setup
      hpke_info
      hpke_public_clone
      setup_sealer
        sealer_new
          encap
            keygen
            public_key
            kem_context
            agree
              extract_expand
            encap_result
          key_schedule
  emit_client_hello
    ech_hello
      hpke_seal
```

Non-ECH mode has only constructor, hello_input, initial_key_share and
emit_client_hello. Missing HPKE stages are structural absence. All ECH records
carry the public suite IDs selected by the actual setup_sealer implementation;
the guard propagates this metadata to enclosing spans at finish. Non-ECH records
have `suite_present=false` and IDs zero. No suite is inferred from a default.

Preparation retains original left-to-right hpke_info/public-key argument order.
Agreement includes its extract/KDF callback. Its full duration must be reported
alongside the remainder after excluding extract_expand. Never add nested parent
and child durations. Preserve residuals, including result wrapping and argument
temporary destruction. The bounded non-Send guard clears before awaiting TLS,
including on unwind, and rejects capture beyond 32 records/depth eight.

`native-clock.rs` is copied into the private EasyTier source and compiled into
both the actual callback and standalone `clock-calibration` through the same
source file. Rustls retains a safe data-only Snapshot and receives a field-for-
field conversion. Rustls's forbid(unsafe_code) remains effective.

Each native snapshot reads PID, TID, CLOCK_MONOTONIC, CLOCK_THREAD_CPUTIME_ID,
CLOCK_MONOTONIC and TID, in that order. Endpoint fields are mono_before_ns,
cpu_ns, mono_after_ns, tid_before, tid_after, error_mask and individual clock
errno values. Markers prefix these fields with start_ and end_. The mask bits
are 0/1/2 for clock failures, 3/4 for invalid TIDs, 5 for invalid PID, 6 for TID
change and 7 for reversed monotonic readings. Cross-endpoint order, PID/TID and
nondecreasing CPU are also required by clock_valid. CPU-to-wall validity and
uncertainty are evaluated separately by the registered verifier.

For CPU-read timestamps, wall_low=max(0,end.before-start.after) and
wall_high=end.after-start.before. Individual bracket widths remain in raw data.
Nanoseconds are units, not an accuracy claim. Prior 02-09 exclusions remain
unchanged; this experiment must validate its own uncertainty and CPU direction.

`clock-calibration` takes no arguments and emits one JSON object with schema=1,
PID, clock_resolution, counts and intervals. It captures 128 fast pairs, eight
100 ms compute intervals and eight 100 ms sleep intervals in its own process.
Each interval has kind, zero-based index, requested_ns, start and end snapshots.
The executable has its own `build.clock_calibration.sha256`; it is not included
in the historical two-element executables map. Core and helper must both link
as AArch64 Linux MUSL ELF. A successful build alone makes no runtime timing or
latency-budget claim.

The self-test validates both incremental patches, the safe no_std Rustls module,
five original observer guard/failure checks and the complete 20-record tree with
maximum depth seven and selected-suite propagation. Actual integrated release
compilation and helper linkage are verified separately before publication.

If core compilation has completed and only helper completion failed, use the
reproducible recovery command without compiling the core again:

```bash
python3 -B .planning/labs/02-wss/bench/hpke-setup/instrument/build.py --resume-helper --expected-core 5701f60a8924a629723bd4d57b67b1d1f24db74d049c3a64754986ee2062ba48
```

Recovery requires a successful core build log, its exact unchanged SHA and the
unchanged shared native clock. Failed helper sources/logs and the original core
builder remain in the work directory. The receipt includes these hashes and
the recovery chain. A resumed receipt leaves Python's lost elapsed duration
unset and preserves Cargo's actual completion line. The first helper failed
on a documentation comment after its generated module declaration; its only
source correction changes that comment. A subsequent short tool deadline
interrupted helper linking; the final recovery uses the background build window.
