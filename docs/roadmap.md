# Roadmap

This is the single plan for this repository: all current and future work, and the handoff for resuming it. Campaigns are sections below, and their items interleave in **Sequence**. "Resume the roadmap" means continue from **Status**.

## Status

P0 VLT-10 ([#74](https://github.com/laputa-systems/vault/issues/74)) supersedes the store-wide lease campaign. Draft implementation on `p0/named-secret-leases`; native compilation, legacy test cleanup, migration and host qualification remain open. No release until verified.

## Sequence

1. Remove all production routes that cache or reuse the store-wide age identity, including implicit idle caching and legacy daemon entrypoints.
2. Require explicit literal names for every unlock; publish only successfully authenticated named secret values to a volatile per-store cache. Keep per-key fixed deadlines; targeted revocation and no implicit renewal. Revoke on overwrite, remove, purge and recovery.
3. Qualify legacy retirement and upgrade; remove unreachable legacy cache creation/serving code, replace old contract tests rather than merely skipping them, audit fleet callsites, and retain only the old-cache revocation mechanism.
4. Run native macOS arm64 Secure Enclave checks and Linux amd64/arm64 musl host checks. Verify mixed exec, missing keys, unauthorized unrelated keys, independent expiry, status, mutation, concurrency, daemon failure, stale socket and upgrade. Inspect daemon memory/IPC boundaries and expiry under suspend/clock changes. Use only disposable stores.
5. Merge and publish only after exact-head green CI and owner host evidence. The remaining work is the [backlog](../TODO.md).
