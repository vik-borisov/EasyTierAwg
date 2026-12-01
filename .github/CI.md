# CI

[中文](CI.zh-CN.md)

| Trigger | Core | GUI | Mobile |
| --- | --- | --- | --- |
| PR targeting `main`/`develop`, or push to either branch | Core/Web `cargo check`: Linux x64, Windows x64, macOS ARM64 | Linux frontend build and Rust check | Android GUI and VPN tests, ARM64 AWG preview APK |
| Push to `releases/**`, or manual dispatch | 17 targets and Magisk artifacts | Installers for 7 targets | APKs for 4 architectures |

Full Core, GUI, and Mobile builds enable `amneziawg` in this fork.

Test runs CI script tests, fmt, clippy, WASI, Cargo.lock validation, and
Linux tests for `easytier`/`easytier-core`, including `three_node`. Full mode
also checks each `easytier` feature except `macos-ne`. On release branch pushes
and manual runs, Test enables AWG and checks TUN, WG/AWG parity, mixed-mesh
failover, and interoperability with both pinned `amneziawg-go` revisions.
Enable `awg_benchmark` when dispatching Test to also measure throughput and
latency and compare debug binary sizes.

Linux tests run on one runner with 32 concurrent nextest processes. Network
integration tests use separate namespaces and bridges for each test. Subnet
proxy cases run at most eight at a time. Tests that use host-wide network state,
measure bandwidth, or make time-sensitive connectivity assertions run first,
exclusively, before the parallel tests.

These four workflows skip build/test jobs for draft PRs. Path and duplicate
content checks can skip ordinary builds and Rust jobs. The result jobs are
`core-result`, `gui-result`, `mobile-result`, and `test`.

PR dashboard builds run only for frontend, Core configuration, schema, or
build configuration changes. Ordinary branch pushes build the dashboard.
Core checks run independently; Web embedding is compiled only in full mode.
Test skips the frontend build in ordinary mode; its test archive builds
only Rust packages.

The Linux runner builds and runs its tests locally. The dashboard is uploaded
only in full mode.
Core binaries, GUI installers, release APKs, and Magisk artifacts require full
mode. Ordinary Mobile checks use a temporary key and upload the APK as
`easytier-mobile-check-android-aarch64` for device testing.
Compilation outputs are cached. Ordinary pushes do not cancel full builds.

## Nightly

Scheduled at 03:17 Asia/Shanghai, or started manually on `main`. Check Core,
GUI, Mobile, and Test separately. Compare main HEAD with that workflow's latest
successful `workflow_dispatch` run: skip matching commits; dispatch otherwise.
Core's `sign_windows` is set to `false` for nightly builds.

Nightly waits for the dispatched runs, retrying failed jobs once. A second
failure or a cancelled run fails Nightly and prevents publication. The build
and wait job has a three-hour timeout. Once all four workflows succeed at the
same commit, Nightly updates the rolling `nightly` prerelease using that commit,
even if main advances while builds are running. If main changes between the
dispatch requests and the builds target different commits, Nightly fails and
must be started again.

Builds dispatched with `GITHUB_TOKEN` do not trigger downstream `workflow_run`
jobs, so scheduled publication and retries run directly in Nightly. Completion
events still handle full main builds dispatched manually by a maintainer.
Nightly Release can also be started manually to publish existing main HEAD
builds without rebuilding them.

Nightly uses the same asset names and archive layout as version releases.
Core, Web, and Magisk ZIP names include the built commit's version (for example,
`easytier-linux-x86_64-v2.7.1-awg.zip`). GUI installers and Android APKs retain their
original filenames without an extra ZIP wrapper. `SHA256SUMS` covers every
download. Asset URLs can change when the project version changes; use the
fixed `nightly` release page to find the current files. The first nightly can
publish before the fork has a version release.

## Manual builds and releases

To prepare a version, push a `releases/**` branch with these workflow files,
or dispatch Core, GUI, Mobile, and Test on the same branch. Record the four
successful run IDs and launch **EasyTier Release** from `main`
with a version such as `v2.7.1-awg`. The workflow checks the shared source
commit, packages the assets with `SHA256SUMS`, and prepares a draft for
review and manual publication.

Windows Core SignPath test signing is opt-in on manual build runs. macOS GUI
packages use ad-hoc signing unless all six `APPLE_*` signing and notarization
secrets in `gui.yml` are configured.

Android uses the separate application ID `com.kkrainbow.easytier.awgpreview`.
For APKs that can update between builds, configure
`AWG_ANDROID_KEYSTORE_BASE64`, `AWG_ANDROID_STORE_PASSWORD`,
`AWG_ANDROID_KEY_ALIAS`, and `AWG_ANDROID_KEY_PASSWORD`. With no signing
secrets the workflow generates a temporary preview key for each job, so
installing a later APK requires uninstalling the previous preview first.

Enable `routing_test` in a manual Mobile run and leave `routing_apk_run`
empty to also build a side-by-side ARM64 APK with its own profile storage.
With configured signing, its application ID is
`com.kkrainbow.easytier.awgpreview.routingtest`. When CI generates a temporary
signing key, it appends `.r<RUN_ID>a<RUN_ATTEMPT>` so each attempt can install
alongside earlier copies.
Download `easytier-mobile-routingtest-aarch64` from that run's artifacts.

The same option runs the regular x86_64 preview APK on a fresh Android 14
emulator. Two test apps with separate UIDs exercise standard, excluded-app
and selected-app routing against a temporary Linux AWG peer built from the
same commit. The tests use generated profiles and check overlay traffic,
MagicDNS and the direct AWG connection. Download `android-routing-results`
for the test report. When requested, the emulator test must pass for
`mobile-result` to succeed. If the emulator job fails after the builds
succeed, **Re-run failed jobs** reuses the binaries from that run while its
artifacts are available.

On a feature branch, set both `routing_test=true` and `routing_apk_run` to
retest a changed controller. Enter the ID of an earlier manual Mobile run
on the same branch whose x86_64 build succeeded. CI checks the source
commit, build definition and artifact digest before using that APK on a
fresh emulator. Only the routing tests, CI documentation and Mobile
workflow can differ. This run rebuilds the Linux peer and produces a test
report. Leave the run ID empty for the final four-ABI build and device APK.

## Other workflows

- OHOS runs independently. Relevant PRs run bridge tests and check the bindings
  for the host and ARM64 OHOS. Non-PR runs build and upload HAR artifacts;
  publishing and downstream builds retain their existing main/manual conditions.
- Go, JavaScript Hosts, and Nix use their own path filters.
- Docker is manual; it downloads a specified Core run's artifacts and pushes images.
