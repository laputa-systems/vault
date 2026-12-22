# vault

`vault` stores secrets on macOS and Linux and can pass them to child commands.

## Install

Download a prerelease from
[GitHub Releases](https://github.com/laputa-systems/vault/releases). The tag is
`release-<commit>`. The assets are `vault-aarch64-apple-darwin.zip`,
`vault-aarch64-unknown-linux-musl.zip`, `vault-x86_64-unknown-linux-musl.zip`,
and `SHA256SUMS`. Unzip the archive for your machine, check it against
`SHA256SUMS`, and put the executable on your `PATH`. The file inside the zip
has the same name as the archive. Linux executables are static musl binaries.

## Store and retrieve secrets

```sh
vault set API_KEY
printf '%s' 'secret' | vault isset API_KEY
vault get API_KEY
vault ls
vault rm API_KEY
vault purge
```

`set` reads a hidden terminal prompt or stdin. `isset` reads stdin without a
prompt or echo. `get` prints the value with a trailing newline. `ls` lists names,
`rm` deletes one secret, and `purge` deletes all secrets managed by vault.

## Run a command with secrets

List secret names or literal environment assignments before `--`, then give
the command and its arguments:

```sh
vault API_KEY DATABASE_URL RUST_LOG=debug -- cargo run
```

`vault` starts the command without a shell. The child inherits the current
environment and standard streams, and vault returns the child's exit status.

## Unlock for unattended work

```sh
vault unlock API_KEY --for 8h
vault unlock GITHUB_TOKEN VERCEL_TOKEN --for 2h
vault status
vault status API_KEY
vault lock API_KEY
vault lock
```

Every unlock requires one or more explicit literal names and fresh authentication.
Only those existing secret values are retained in a volatile per-store daemon;
the master age identity and passphrase are never retained across operations.
There is no implicit idle cache, global unlock, wildcard, or `--all`.
A normal authenticated read does not create a lease. A noninteractive read or
exec with any unleased name fails rather than granting new authorization.

Each lease has a fixed deadline, independent of other names. Reads do not extend
it. Re-unlocking a named key replaces its deadline, leaving other leases intact.
DURATION uses days, hours and minutes in that order, up to 30d. The draft daemon
limits the active cache to 128 names and 64 MiB of secret values.

`status` lists named leases, or prints per-name state if names are supplied.
It exits 0 when every requested key is leased (or at least one lease exists
when no names are given), 1 otherwise, and 2 on usage/state errors.
`lock NAME...` revokes those names; argumentless `lock` revokes all.
Successful replacement/removal invalidates the affected lease; purge and
recovery revoke all. A daemon exit discards leases.

**Upgrade boundary:** before switching binaries, stop unattended work, run
`vault lock` with the old binary for each store, and remove old versions from
PATH. The new binary never uses the legacy identity cache and attempts to clear
it. On Linux, an upgraded store must successfully retire its legacy keyring
before using or granting named leases. A store initialized by the new binary
can use named leases without keyctl if the kernel interface is unavailable.
When the interface is available, Vault still checks for and retires legacy
entries. Do not mix new and old Vault binaries against the same store.
Previously exposed identities cannot be recalled; upgrading does not rotate
identities or credentials.

## macOS storage and recovery

Secrets use age encryption with an X25519 identity wrapped by a Secure
Enclave P-256 key. Secure Enclave operations require macOS 10.15 or later and
supported Secure Enclave hardware. Device-owner authentication may use Touch ID
or the Mac login password.

The first stored secret creates a recovery identity and asks for a separate
recovery passphrase. Back up the complete store and keep that passphrase safe.
The default store is `~/Library/Application Support/vault`, or
`$XDG_DATA_HOME/vault` when `XDG_DATA_HOME` is absolute. The opaque Secure
Enclave identity file cannot be used on another Mac by itself. Run
`vault recover` with the recovery passphrase to create a new device-bound key.
Vault no longer reads or writes Keychain items; macOS secrets are available only
from the age store.

A locked secret read authenticates once using a controlling terminal and
device-owner authentication. The master identity is used only for that
operation. The named-lease daemon uses a distinct socket and never receives
the master identity. Recovery clears named leases before replacing the sidecar.

## Linux storage and recovery

Linux encrypts secrets with age and protects the identity with a master
passphrase. The first stored secret asks you to create and confirm it. Reads of
unleased names and every explicit unlock require the passphrase. Losing it makes
that store unrecoverable.

The default store is `$HOME/.local/share/vault`, or `$XDG_DATA_HOME/vault` when
`XDG_DATA_HOME` is absolute. Back up the complete directory and retain the
passphrase separately.

## Limits

Secret values are limited to 16 MiB and must be valid UTF-8. Secret names and
public recipient metadata are visible. The cache is not a same-UID sandbox:
processes running as the owner can read authorized values during their leases,
and may retain copies beyond expiry. No master identity is cached, but a
same-user process may interfere with the store or running processes. An old
binary or previously copied identity is outside the new lease boundary.
Do not run old and new binaries concurrently.

Secret values in the cache are volatile process memory, not deliberately
written to disk; OS swap, dumps, and physical erasure are separate concerns.
A same-user process with write access to the store can replace files; the
normal authenticated write path verifies the identity against the recipient.
Removing a secret does not securely erase storage media. `get` prints secrets
to stdout. Exec mode places secrets in child environment variables, which
other same-user processes may be able to inspect.

## License

Original Vault code is licensed under [Apache-2.0](LICENSE); see the
[licensing scope and deployment notice](LICENSING.md).

Run `vault --help` for the complete command reference and examples. For commands
that take a secret name (`set`, `isset`, `get`, and `rm`), `-h` and `--help`
are valid names; use top-level help to avoid treating them as secret names.
