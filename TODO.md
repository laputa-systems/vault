Prefix: VLT
Next: 11

# Backlog: vault

### VLT-10 · P0 · Named-secret leases only; eliminate store-wide identity caching

- **Area:** security · CLI · Linux/macOS cache · upgrade
- **Problem:** A normal read or an explicit lease currently retains a store-wide age identity, authorizing unrelated secrets. This violates the required least-privilege boundary.
- **Recommendation:** Implement only explicit named leases, with independent fixed deadlines, no persistent master identity/passphrase, no implicit unlock, fail-closed noninteractive misses, targeted revocation, mutation invalidation, and legacy cache retirement. Keep existing encrypted store/recovery formats. See [#74](https://github.com/laputa-systems/vault/issues/74).
- **Acceptance:** Exact-head native macOS arm64 and Linux amd64/arm64 musl verification; negative tests for unrelated keys and mixed exec; expiry, concurrent set/rm/lock, missing/invalid keys, stale daemon, migration, crash and recovery. Remove obsolete identity-cache implementation/tests and fleet callsites; no merge/release before qualification.
- **Effort:** L

### VLT-9 · P3 · The macOS idle-cache expiry test fails on m1-max

- **Area:** tests · macOS identity cache
- **Where:** src/macos.rs `identity_cache_expires_after_inactivity` (the first `fetch_cached_identity` assertion)
- **Problem:** The test serves a cache with a 100 ms idle timeout and asserts the first fetch still finds the identity. On m1-max (load average about 6, 2026-12-18) it failed in 4 of 6 runs with the 30-day lease change and in 3 of 3 on `b29edaf` before it, so it is a timing race in the test, not a cache regression; the hosted macOS runner passed it in release run 50370634416.
- **Recommendation:** Prove expiry without racing the first read: hold the daemon's clock or start the idle window only after the first fetch, then assert expiry. Regression: run the test 50 times under `cpu-guard` load on m1-max with no failure.
- **Fix with:** root-cause
- **Effort:** S

### VLT-3 · P3 · Cross-Mac recovery has no end-to-end check

- **Area:** Needs owner · two-Mac recovery
- **Where:** src/macos.rs:281, src/macos.rs:2160, tests/security_macos/README.md:19
- **Problem:** Test-gap finding: recovery decrypts the backup identity and replaces the device-bound sidecar, but the ignored roundtrip exercises only one Mac; the harness documentation says cross-Mac recovery requires a separate check. Failure of cross-Mac recovery is unproven. A user discovering an incompatibility only after moving a backup could lose access to secrets.
- **Recommendation:** Add a documented, repeatable two-Mac recovery boundary check using a disposable store, verifying recovery and readback after transfer, plus rejection of a wrong passphrase. Include src/macos.rs, src/secure_enclave.rs and src/store.rs in the critical mutation scope.
- **Fix with:** test-audit
- **Effort:** M

### VLT-4 · P3 · Port the native cache startup test from the stranded branches

- **Area:** tests
- **Where:** commit 7d88e51a:tests/cache_spawn.rs; Cargo.toml test targets
- **Problem:** The stranded branches carry a native cache startup test that needs its own Cargo test target; it was not ported when the other branch tests landed, so cache spawn and startup on macOS have no witness on main.
- **Recommendation:** Port the test with its Cargo test target, prove it with one injected startup fault, then delete the stranded branches.
- **Fix with:** none
- **Effort:** S

### VLT-5 · P3 · Secret retrieval latency has no representative measurement

- **Area:** Performance · retrieval
- **Where:** src/macos.rs:158, src/macos.rs:189, src/linux.rs:218, README.md:80
- **Problem:** Unproven regression risk: normal get and exec retrieval have no performance workload, so slower cache hits or unlocks can reach users unseen. macOS uses a socket cache or Secure Enclave and Linux uses a keyring or passphrase; authentication interaction must be separated from processing time.
- **Recommendation:** Measure verified retrieval on disposable stores for macOS cache hit and unlock and Linux keyring hit and passphrase unlock; record host, samples, baseline and completed results, and use platform profilers to attribute regressions.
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

### VLT-8 · P3 · Linux keyring cache assertions lack host qualification

- **Area:** Linux cache testing
- **Where:** src/linux.rs identity_cache_permissions_expiry_refresh_and_revocation_are_enforced, identity_cache_lease_outlives_reads_replaces_its_deadline_and_ends_without_an_idle_copy and cache_clear_is_store_scoped_and_recipient_replacement_does_not_hide_stale_cache; AGENTS.md verification
- **Problem:** The CI container denies keyctl and masks `/proc/keys`, so permission, expiry, refresh, lease, revocation and cache-scope assertions skip there; a regression could remain undetected.
- **Recommendation:** Run `CI=true cargo test identity_cache_ -- --test-threads=1` and `CI=true cargo test cache_clear_is_store_scoped -- --nocapture` in the builder image started with `--security-opt seccomp=unconfined --security-opt systempaths=unconfined`, which exposes the VM kernel keyring and `/proc/keys`; also run them once on a Linux host login session, whose session keyring differs from a container's.
- **Fix with:** none
- **Effort:** S
