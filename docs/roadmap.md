# Roadmap

This is the single plan for this repository: all current and future work, and the handoff for resuming it. Campaigns are sections below, and their items interleave in **Sequence**. "Resume the roadmap" means continue from **Status**.

## Status

P0 VLT-10 ([#74](https://github.com/laputa-systems/vault/issues/74)) replaces store-wide leases with named ones. The implementation is on main ([#75](https://github.com/laputa-systems/vault/pull/75), [#77](https://github.com/laputa-systems/vault/pull/77)), and the unreachable macOS store-wide cache is removed; only the code that stops an old daemon remains. At #77's head `2687ee6a`, [CI](https://github.com/laputa-systems/vault/actions/runs/50676497659) and [Lint](https://github.com/laputa-systems/vault/actions/runs/50676497588) passed on both Linux musl architectures, including the overlapping named-operation test. Warm leased reads measured p50/p95 about 20.5/30.5 ms on both hosts at `2cfa658`, including process startup.

**Left before a release:** the owner's Secure Enclave authentication and recovery check on native macOS arm64. The latest release and installed binaries predate named leases, so they still use the store-wide cache until then.

## Sequence

1. Remove all production routes that cache or reuse the store-wide age identity, including implicit idle caching and legacy daemon entrypoints.
2. Require explicit literal names for every unlock; publish only successfully authenticated named secret values to a volatile per-store cache. Keep per-key fixed deadlines; targeted revocation and no implicit renewal. Revoke on overwrite, remove, purge and recovery.
3. Qualify legacy retirement and upgrade; remove unreachable legacy cache creation/serving code, replace old contract tests rather than merely skipping them, audit fleet callsites, and retain only the old-cache revocation mechanism.
4. Run Linux amd64/arm64 musl checks entirely in CI with synthetic credentials, real PTYs, isolated stores, bounded child lifetimes and legacy keyring fixture. Reserve owner interaction exclusively for native macOS arm64 Secure Enclave checks. Verify mixed exec, missing keys, unauthorized unrelated keys, independent expiry, status, mutation, concurrency, daemon failure, stale socket and upgrade. Inspect daemon memory/IPC boundaries and expiry under suspend/clock changes. Use only disposable stores.
5. Merge and publish only after exact-head green CI and owner host evidence. The remaining work is the [backlog](../work/tickets).
