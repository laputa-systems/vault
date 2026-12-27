Prefix: VLT
Next: 12

# Backlog: vault

### VLT-10 · P0 · Qualify and release named-secret leases on macOS

- **Area:** Needs owner · security · macOS Secure Enclave · release
- **Where:** src/macos.rs, src/lease_cache.rs; [#74](https://github.com/laputa-systems/vault/issues/74)
- **Problem:** The latest release and the binaries installed from it still cache a store-wide age identity, so one unlock authorizes unrelated secrets. Main has only named leases and is qualified on Linux amd64 and arm64 musl, but the Secure Enclave path needs a person at the Mac. The owner deferred that check and the release on 2026-12-23, with no date set.
- **Recommendation:** On native macOS arm64 with a disposable store, run the two ignored Secure Enclave tests, then unlock one name, confirm an unrelated name is refused without a prompt, lock it, and recover the store. Release from the qualified commit, install it, and close #74.
- **Fix with:** none
- **Effort:** S

### VLT-3 · P3 · Cross-Mac recovery has no end-to-end check

- **Area:** Needs owner · two-Mac recovery
- **Where:** src/macos.rs:281, src/macos.rs:2160, tests/security_macos/README.md:19
- **Problem:** Test-gap finding: recovery decrypts the backup identity and replaces the device-bound sidecar, but the ignored roundtrip exercises only one Mac; the harness documentation says cross-Mac recovery requires a separate check. Failure of cross-Mac recovery is unproven. A user discovering an incompatibility only after moving a backup could lose access to secrets.
- **Recommendation:** Add a documented, repeatable two-Mac recovery boundary check using a disposable store, verifying recovery and readback after transfer, plus rejection of a wrong passphrase. Include src/macos.rs, src/secure_enclave.rs and src/store.rs in the critical mutation scope.
- **Fix with:** test-audit
- **Effort:** M

### VLT-4 · P3 · No macOS test starts the named-lease daemon

- **Area:** tests
- **Where:** src/lease_cache.rs `connect_or_start`, `run`; tests/terminal_cli.rs `named_lease_lifecycle_is_fully_headless` (Linux only)
- **Problem:** The real daemon lifecycle runs only on Linux. macOS covers expiry and the protocol in process, so a failure to spawn, bind or detach the daemon there would reach users unseen. The stranded branches' cache_spawn.rs covered the removed store-wide cache and cannot be ported.
- **Recommendation:** Start the daemon through the test binary on macOS with synthetic values, read and lock a name, and prove the test with one injected startup fault. Then delete the stranded branches (origin/deslop/budget-receipt, origin/deslop/store-gate) after checking they hold nothing else.
- **Fix with:** none
- **Effort:** S

### VLT-5 · P3 · Secret retrieval latency has no representative measurement

- **Area:** Performance · retrieval
- **Where:** src/macos.rs:158, src/macos.rs:189, src/linux.rs:218, README.md:80
- **Problem:** Unproven regression risk: [#88](https://github.com/laputa-systems/vault/pull/88) records synthetic PTY timings on the optimized Linux x86-64 and ARM64 named-lease builds, including warm get and two-name exec, authenticated one-shot get and unlock. Warm get takes about 20.7/30.7 ms p50/p95 (24 samples per architecture, including process startup). These are unpaired observations, not controlled comparisons across representative workloads. No comparable native macOS Secure Enclave timing is recorded. The installed release predates named leases; VLT-10 retains the separate owner qualification and release gate.
- **Recommendation:** Measure verified warm named-lease get and exec and freshly authenticated get and unlock on disposable stores, using controlled interleaved baseline and candidate runs on Linux and, after native macOS qualification, on macOS. Separate authentication interaction from processing time; record host, samples, verified results and baseline, and use platform profilers to attribute regressions.
- **Fix with:** bench-pyramid
- **Effort:** M

### VLT-6 · P3 · Store growth has no list or retrieval performance evidence

- **Area:** Performance · scaling
- **Where:** src/macos.rs:241, src/linux.rs:315, src/macos.rs:158, src/linux.rs:218
- **Problem:** Unproven regression risk: no representative list or get workload compares store sizes or secret sizes, so a scaling regression can ship without being noticed until users have larger stores.
- **Recommendation:** Measure successful list and get on disposable stores across representative entry counts and value sizes, verify names and values, and compare interleaved runs against a recorded baseline; use filesystem syscall counts and CPU sampling for attribution.
- **Fix with:** bench-pyramid
- **Effort:** M

### VLT-7 · P3 · CLI startup and distribution size have no ongoing performance comparison

- **Area:** Performance · startup
- **Where:** Makefile:41, Cargo.toml:26
- **Problem:** Unproven regression risk: a one-off release-profile size comparison is not an ongoing distribution-size or startup measurement, so changes can increase download footprint or delay every invocation unnoticed.
- **Recommendation:** Record distribution binary size and verified CLI startup latency for representative release builds on supported platforms, with host and baseline and interleaved timing; use process-level CPU sampling if startup regresses.
- **Fix with:** bench-pyramid
- **Effort:** S

### VLT-11 · P3 · No version output to name the installed build

- **Area:** Owned-tool CLI
- **Where:** `src/main.rs`; `tests/integration.rs`; https://github.com/joshuarli/usr/blob/728d4a2b/dotfiles/base/.agents/standards/design-cli.md#owned-tools
- **Problem:** `vault --version` exits 1, so nothing on the command line says which build is installed.
- **Recommendation:** Print the name, the version and the source revision embedded at build time for `--version`, and end it with the maintainer footer once when stdout is a terminal. Keep the redirected output one plain line. Test both on a PTY and redirected.
- **Acceptance:** A PTY test and a redirected test cover the version output, and the next release prints it.
- **Fix with:** none
- **Effort:** S

