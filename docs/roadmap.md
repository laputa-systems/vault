# Roadmap

This is the single plan for this repository: all current and future work, and the handoff for resuming it. Campaigns are sections below, and their items interleave in **Sequence**. "Resume the roadmap" means continue from **Status**.

## Status

P0 VLT-10 ([#74](https://github.com/laputa-systems/vault/issues/74)) supersedes store-wide leases. The named implementation is on main from [#75](https://github.com/laputa-systems/vault/pull/75); follow-up verification stays draft in [#77](https://github.com/laputa-systems/vault/pull/77). At `2cfa658055163fdacf908476025c3497c7a9a5d7`, [CI](https://github.com/laputa-systems/vault/actions/runs/50673063143) and [Lint](https://github.com/laputa-systems/vault/actions/runs/50673063092) passed. Both Linux musl architectures ran 56 unit, 27 CLI and 9 terminal tests, the pinned rage interoperability check, static distribution verification, and the real optimized PTY lifecycle. Warm leased reads measured p50/p95 about 20.5/30.5 ms on both hosts, including process startup. macOS software ran 68 unit, 30 CLI and 4 terminal tests without failures; two hardware-only tests were not run.

The next exact draft must also pass repeated concurrent Linux lifecycle cases. Final owner verification is native macOS arm64 Secure Enclave authentication and recovery only. Do not release until qualified. The indexed consumer audit found one old unnamed-unlock example in the OpenRouter worker diagnostic; [usr #268](https://github.com/joshuarli/usr/pull/268) corrects the example without changing how credentials are read.

## Sequence

1. Remove all production routes that cache or reuse the store-wide age identity, including implicit idle caching and legacy daemon entrypoints.
2. Require explicit literal names for every unlock; publish only successfully authenticated named secret values to a volatile per-store cache. Keep per-key fixed deadlines; targeted revocation and no implicit renewal. Revoke on overwrite, remove, purge and recovery.
3. Qualify legacy retirement and upgrade; remove unreachable legacy cache creation/serving code, replace old contract tests rather than merely skipping them, audit fleet callsites, and retain only the old-cache revocation mechanism.
4. Run Linux amd64/arm64 musl checks entirely in CI with synthetic credentials, real PTYs, isolated stores, bounded child lifetimes and legacy keyring fixture. Reserve owner interaction exclusively for native macOS arm64 Secure Enclave checks. Verify mixed exec, missing keys, unauthorized unrelated keys, independent expiry, status, mutation, concurrency, daemon failure, stale socket and upgrade. Inspect daemon memory/IPC boundaries and expiry under suspend/clock changes. Use only disposable stores.
5. Merge and publish only after exact-head green CI and owner host evidence. The remaining work is the [backlog](../TODO.md).
