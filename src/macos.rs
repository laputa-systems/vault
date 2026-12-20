use age::secrecy::{ExposeSecret, SecretString};
use crate::lease_cache;
use crate::cache::{CacheExpiry, CacheState, LeaseDuration, UtcTime};
use crate::secure_enclave::{
    Interaction, SecureEnclaveError, unwrap_identity, validate_sidecar, wrap_identity,
};
use crate::store::{
    MAX_IDENTITY_CIPHERTEXT, MAX_RECIPIENT_BYTES, MAX_SECRET_CIPHERTEXT, MAX_SECRET_BYTES,
    decrypt_identity, decrypt_secret, encrypt_identity, encrypt_secret, parse_recipient,
    validate_identity_recipient,
};
use rustix::fs::{
    AtFlags, CWD, Dir, FileType, FlockOperation, Mode, OFlags, RenameFlags, fchmod, flock,
    fsync, fstat, mkdirat, openat, renameat_with, statat, unlinkat,
};
use rustix::io::Errno;
use std::ffi::{CString, OsString};
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};
use rustix::process::geteuid;

unsafe extern "C" {
    fn setsid() -> i32;
}

const STORE_NAME: &str = "vault";
const SECRETS_NAME: &str = "secrets";
const LOCK_NAME: &str = ".vault.lock";
const IDENTITY_NAME: &str = "identity.age";
const SECURE_ENCLAVE_NAME: &str = "identity.se";
const RECIPIENT_NAME: &str = "recipient";
const INIT_PREFIX: &str = ".vault-init-";
const TEMP_PREFIX: &str = ".tmp-";
const PRIVATE_FILE_MODE: u32 = 0o600;
const PRIVATE_DIRECTORY_MODE: u32 = 0o700;
const MAX_NAME_BYTES: usize = 125;
const MAX_SECURE_ENCLAVE_SIDECAR: usize = 1 << 20;
const IDENTITY_BINDING_PREFIX: &[u8] = b"dev.joshuarli.vault\0age-x25519\0";

pub(crate) const CACHE_DAEMON_ARG: &str = "__cache-daemon";
const CACHE_SOCKET_NAME: &str = "cache.sock";
const CACHE_PROTOCOL: &str = "v2";
const UNKNOWN_REQUEST_REPLY: &[u8] = b"err unknown request";
const IDENTITY_CACHE_TTL: Duration = Duration::from_secs(15 * 60);
const CACHE_LINE_MAX: usize = 2048;
const CACHE_IO_TIMEOUT: Duration = Duration::from_secs(5);
const CACHE_START_RETRIES: u32 = 50;
const CACHE_START_RETRY_INTERVAL: Duration = Duration::from_millis(10);
const CACHE_POLL_INTERVAL: Duration = Duration::from_millis(25);
const MAX_SOCKET_PATH: usize = 103;
const DAEMON_SEED_MAX: u64 = 2049;

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

pub(crate) enum RecoveryPrompt {
    Create,
    Confirm,
    Unlock,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CacheClearResult {
    Cleared,
    AlreadyClear,
}

impl RecoveryPrompt {
    pub(crate) fn prompt(&self) -> &'static str {
        match self {
            Self::Create => "Create recovery passphrase: ",
            Self::Confirm => "Confirm recovery passphrase: ",
            Self::Unlock => "Recovery passphrase: ",
        }
    }
}

struct Store {
    root: File,
    secrets: File,
}

pub(crate) fn set_secret(
    name: &str,
    value: &[u8],
    prompt: impl FnMut(RecoveryPrompt) -> Result<SecretString, String>,
) -> Result<(), String> {
    let data_home = data_home()?;
    set_secret_at(&data_home, name, value, prompt)
}

fn set_secret_at(
    data_home: &Path,
    name: &str,
    value: &[u8],
    mut prompt: impl FnMut(RecoveryPrompt) -> Result<SecretString, String>,
) -> Result<(), String> {
    validate_store_name(name)?;
    if value.len() > MAX_SECRET_BYTES {
        return Err(format!(
            "vault: {name}: secret exceeds the {} MiB limit",
            MAX_SECRET_BYTES / (1024 * 1024)
        ));
    }
    let data = open_data_home(data_home, true)?.expect("data home was created");
    let lock = open_lock_file(&data)?;
    flock(&lock, FlockOperation::LockExclusive)
        .map_err(|source| io_error("lock macOS store", source))?;

    if let Some(store) = open_store(&data)? {
        let recipient = read_recipient(&store.root)?;
        validate_recovery_identity(&store.root)?;
        let sidecar = read_secure_enclave_sidecar(&store.root)?;
        retire_legacy(data_home)?;
        let identity = unwrap_store_identity(&sidecar, &recipient)?;
        validate_identity_recipient(&identity, &recipient)?;
        let public_key = identity.to_public();
        let ciphertext = encrypt_secret(&public_key, value)
            .map_err(|_| format!("vault: {name}: encryption failed"))?;
        if ciphertext.len() > MAX_SECRET_CIPHERTEXT {
            return Err(format!("vault: {name}: encrypted secret exceeds the storage limit"));
        }
        lease_cache::lock(&lease_cache::socket(data_home), &[name])?;
        atomic_write(&store.secrets, &secret_filename(name)?, &ciphertext)
    } else {
        let passphrase = prompt(RecoveryPrompt::Create)?;
        if passphrase.expose_secret().is_empty() {
            return Err("vault: recovery passphrase must not be empty".to_owned());
        }
        let confirmation = prompt(RecoveryPrompt::Confirm)?;
        if passphrase.expose_secret() != confirmation.expose_secret() {
            return Err("vault: recovery passphrases do not match".to_owned());
        }
        initialize_store(&data, name, value, passphrase)
    }
}

pub(crate) fn get_secret(
    name: &str,
    cache_warning: impl FnMut(&str) -> std::io::Result<()>,
) -> Result<String, String> {
    let mut values = get_secrets(&[name], cache_warning)?;
    Ok(values.remove(0))
}

pub(crate) fn get_secrets(
    names: &[&str],
    mut cache_warning: impl FnMut(&str) -> std::io::Result<()>,
) -> Result<Vec<String>, String> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    for name in names {
        validate_name(name)?;
    }
    let data_home = data_home()?;
    let data = open_data_home(&data_home, false)?
        .ok_or_else(|| "vault: Secure Enclave store is not initialized".to_owned())?;
    let lock = open_lock_file(&data)?;
    flock(&lock, FlockOperation::LockShared)
        .map_err(|source| io_error("lock macOS store", source))?;
    let store = open_store(&data)?
        .ok_or_else(|| "vault: Secure Enclave store is not initialized".to_owned())?;
    retire_legacy(&data_home)?;
    for name in names {
        let filename = secret_filename(name)?;
        read_private_file(&store.secrets, &filename, MAX_SECRET_CIPHERTEXT)?;
    }
    if let Some(values) = lease_cache::get(&lease_cache::socket(&data_home), names)? {
        return Ok(release_values(values));
    }
    require_interactive()?;
    Ok(release_values(read_age_values(&store, names, None, &mut cache_warning)?))
}

fn read_age_values(
    store: &Store,
    names: &[&str],
    _socket: Option<&Path>,
    _cache_warning: &mut impl FnMut(&str) -> std::io::Result<()>,
) -> Result<Vec<Zeroizing<String>>, String> {
    let recipient = read_recipient(&store.root)?;
    let sidecar = read_secure_enclave_sidecar(&store.root)?;
    let identity = unwrap_store_identity(&sidecar, &recipient)?;
    validate_identity_recipient(&identity, &recipient)?;

    let mut values = Vec::with_capacity(names.len());
    for name in names {
        let filename = secret_filename(name)?;
        let ciphertext = read_private_file(&store.secrets, &filename, MAX_SECRET_CIPHERTEXT)?;
        let value = decrypt_secret(&identity, &ciphertext).map_err(|error| {
            format!("vault: {name}: encrypted secret is damaged or cannot be decrypted: {error}")
        })?;
        values.push(value);
    }
    Ok(values)
}

fn release_values(values: Vec<Zeroizing<String>>) -> Vec<String> {
    values
        .into_iter()
        .map(|mut value| std::mem::take(&mut *value))
        .collect()
}

pub(crate) fn delete_secret(name: &str) -> Result<(), String> {
    validate_store_name(name)?;
    let data_home = data_home()?;
    let data = open_data_home(&data_home, false)?
        .ok_or_else(|| format!("vault: {name}: not found"))?;
    let lock = open_lock_file(&data)?;
    flock(&lock, FlockOperation::LockExclusive)
        .map_err(|source| io_error("lock macOS store", source))?;
    let store = open_store(&data)?.ok_or_else(|| format!("vault: {name}: not found"))?;
    lease_cache::lock(&lease_cache::socket(&data_home), &[name])?;
    unlinkat(&store.secrets, secret_filename(name)?.as_str(), AtFlags::empty())
        .map_err(|source| {
            if source == Errno::NOENT {
                format!("vault: {name}: not found")
            } else {
                io_error(&format!("remove secret {name}"), source)
            }
        })?;
    fsync(&store.secrets).map_err(|source| io_error("sync secrets directory", source))
}

pub(crate) fn list_secrets() -> Result<Vec<String>, String> {
    let data_home = data_home()?;
    let Some(data) = open_data_home(&data_home, false)? else {
        return Ok(Vec::new());
    };
    let Some(store) = open_store(&data)? else {
        return Ok(Vec::new());
    };
    managed_names(&store.secrets, false)
}

pub(crate) fn purge_secrets() -> Result<usize, String> {
    let data_home = data_home()?;
    let mut removed_from_store = 0;
    if let Some(data) = open_data_home(&data_home, false)? {
        let lock = open_lock_file(&data)?;
        flock(&lock, FlockOperation::LockExclusive)
            .map_err(|source| io_error("lock macOS store", source))?;
        if let Some(store) = open_store(&data)? {
            lease_cache::lock(&lease_cache::socket(&data_home), &[])?;
            let names = managed_names(&store.secrets, true)?;
            for name in names {
                match unlinkat(&store.secrets, secret_filename(&name)?.as_str(), AtFlags::empty()) {
                    Ok(()) => removed_from_store += 1,
                    Err(Errno::NOENT) => {}
                    Err(source) => return Err(io_error(&format!("remove secret {name}"), source)),
                }
            }
            fsync(&store.secrets).map_err(|source| io_error("sync secrets directory", source))?;
        }
    }
    Ok(removed_from_store)
}

pub(crate) fn recover(
    prompt: impl FnOnce(RecoveryPrompt) -> Result<SecretString, String>,
) -> Result<(), String> {
    let data_home = data_home()?;
    recover_at(&data_home, prompt)
}

fn recover_at(
    data_home: &Path,
    prompt: impl FnOnce(RecoveryPrompt) -> Result<SecretString, String>,
) -> Result<(), String> {
    let data = open_data_home(data_home, false)?
        .ok_or_else(|| "vault: Secure Enclave store is not initialized".to_owned())?;
    let lock = open_lock_file(&data)?;
    flock(&lock, FlockOperation::LockExclusive)
        .map_err(|source| io_error("lock macOS store", source))?;
    let store = open_store(&data)?
        .ok_or_else(|| "vault: Secure Enclave store is not initialized".to_owned())?;
    let encrypted_identity = read_private_file(
        &store.root,
        IDENTITY_NAME,
        MAX_IDENTITY_CIPHERTEXT,
    )?;
    let recipient = read_recipient(&store.root)?;
    let identity = decrypt_identity(&encrypted_identity, prompt(RecoveryPrompt::Unlock)?)?;
    validate_identity_recipient(&identity, &recipient)?;
    let private_key = identity.to_string();
    let identity_bytes = Zeroizing::new(private_key.expose_secret().as_bytes().to_vec());
    let sidecar = wrap_identity(&identity_bytes, &identity_binding(&recipient))
        .map_err(format_secure_enclave_error)?;
    validate_sidecar(&sidecar).map_err(format_secure_enclave_error)?;
    retire_legacy(data_home)?;
    lease_cache::lock(&lease_cache::socket(data_home), &[])?;
    atomic_write(&store.root, SECURE_ENCLAVE_NAME, &sidecar)
}

fn retire_legacy(home: &Path) -> Result<(), String> {
    if let Some(socket) = cache_socket_path(home) {
        clear_identity_cache_at(&socket)?;
    }
    Ok(())
}

fn require_interactive() -> Result<(), String> {
    let tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty")
        .map_err(|_| "vault: a controlling terminal is required to authenticate a locked secret".to_owned())?;
    if !rustix::termios::isatty(&tty) {
        return Err("vault: a controlling terminal is required to authenticate a locked secret".to_owned());
    }
    Ok(())
}

pub(crate) fn unlock_named(names: &[&str], lease: LeaseDuration) -> Result<UtcTime, String> {
    if names.is_empty() { return Err("vault: explicit names required".to_owned()); }
    for name in names { validate_store_name(name)?; }
    let home = data_home()?;
    let data = open_data_home(&home, false)?
        .ok_or_else(|| "vault: Secure Enclave store is not initialized".to_owned())?;
    let lock = open_lock_file(&data)?;
    flock(&lock, FlockOperation::LockExclusive)
        .map_err(|e| io_error("lock macOS store", e))?;
    let store = open_store(&data)?
        .ok_or_else(|| "vault: Secure Enclave store is not initialized".to_owned())?;
    retire_legacy(&home)?;
    require_interactive()?;
    let values = read_age_values(&store, names, None, &mut |_| Ok(()))?;
    lease_cache::put(&lease_cache::socket(&home), names, &values, lease)
}

pub(crate) fn lock_named(names: &[&str]) -> Result<(), String> {
    for name in names { validate_store_name(name)?; }
    let home = data_home()?;
    let Some(data) = open_data_home(&home, false)? else { return Ok(()); };
    let lock = open_lock_file(&data)?;
    flock(&lock, FlockOperation::LockExclusive)
        .map_err(|e| io_error("lock macOS store", e))?;
    if open_store(&data)?.is_none() { return Ok(()); }
    lease_cache::lock(&lease_cache::socket(&home), names)?;
    retire_legacy(&home)
}

pub(crate) fn named_status(names: &[&str]) -> Result<Vec<(String, UtcTime)>, String> {
    for name in names { validate_store_name(name)?; }
    let home = data_home()?;
    let Some(data) = open_data_home(&home, false)? else { return Ok(Vec::new()); };
    let lock = open_lock_file(&data)?;
    flock(&lock, FlockOperation::LockShared)
        .map_err(|e| io_error("lock macOS store", e))?;
    if open_store(&data)?.is_none() { return Ok(Vec::new()); }
    lease_cache::status(&lease_cache::socket(&home), names)
}

pub(crate) fn clear_identity_cache() -> Result<CacheClearResult, String> {
    let data_home = data_home()?;
    let Some(socket) = cache_socket_path(&data_home) else {
        return Ok(CacheClearResult::AlreadyClear);
    };
    clear_identity_cache_at(&socket)
}

pub(crate) fn unlock_for(lease: LeaseDuration) -> Result<UtcTime, String> {
    let data_home = data_home()?;
    let socket = required_cache_socket_path(&data_home)?;
    let data = open_data_home(&data_home, false)?
        .ok_or_else(|| "vault: Secure Enclave store is not initialized".to_owned())?;
    let lock = open_lock_file(&data)?;
    flock(&lock, FlockOperation::LockShared)
        .map_err(|source| io_error("lock macOS store", source))?;
    let store = open_store(&data)?
        .ok_or_else(|| "vault: Secure Enclave store is not initialized".to_owned())?;
    let recipient = read_recipient(&store.root)?;
    let identity = match fetch_cached_identity(&socket, &recipient)? {
        Some(identity) => identity,
        None => unwrap_store_identity(&read_secure_enclave_sidecar(&store.root)?, &recipient)?,
    };
    validate_identity_recipient(&identity, &recipient)?;
    lease_cached_identity(&socket, &recipient, &identity, lease)
}

pub(crate) fn identity_cache_state() -> Result<CacheState, String> {
    let data_home = data_home()?;
    let Some(socket) = cache_socket_path(&data_home) else {
        return Ok(CacheState::Locked);
    };
    let Some(data) = open_data_home(&data_home, false)? else {
        return Ok(CacheState::Locked);
    };
    let Some(store) = open_store(&data)? else {
        return Ok(CacheState::Locked);
    };
    let recipient = read_recipient(&store.root)?;
    query_cache_state(&socket, &recipient)
}

fn clear_identity_cache_at(socket: &Path) -> Result<CacheClearResult, String> {
    let Some(mut stream) = connect_cache(socket)? else {
        return Ok(CacheClearResult::AlreadyClear);
    };
    set_cache_timeouts(&stream)?;
    stream
        .write_all(b"lock\n")
        .map_err(|source| io_error("write identity cache request", source))?;
    let reply = read_cache_line(&mut stream)?;
    if reply.as_slice() == b"ok" {
        Ok(CacheClearResult::Cleared)
    } else {
        Err("vault: identity cache returned an invalid reply".to_owned())
    }
}

pub(crate) fn run_cache_daemon() -> Result<(), String> {
    let data_home = data_home()?;
    let socket = required_cache_socket_path(&data_home)?;
    let (recipient_text, identity_text) = read_daemon_seed()?;
    let recipient = parse_recipient(recipient_text.as_bytes())?;
    let identity = parse_cached_identity(identity_text.as_str(), &recipient)?;
    serve_cache(&socket, recipient.to_string(), identity, IDENTITY_CACHE_TTL)
}

fn cache_socket_path(data_home: &Path) -> Option<PathBuf> {
    let socket = data_home.join(STORE_NAME).join(CACHE_SOCKET_NAME);
    if socket.as_os_str().len() > MAX_SOCKET_PATH {
        return None;
    }
    Some(socket)
}

fn required_cache_socket_path(data_home: &Path) -> Result<PathBuf, String> {
    cache_socket_path(data_home)
        .ok_or_else(|| "vault: identity cache path exceeds the maximum socket path length".to_owned())
}

fn try_cached_identity(
    socket: Option<&Path>,
    recipient: &age::x25519::Recipient,
    cache_warning: &mut impl FnMut(&str) -> std::io::Result<()>,
) -> Option<age::x25519::Identity> {
    let socket = socket?;
    match fetch_cached_identity(socket, recipient) {
        Ok(identity) => identity,
        Err(error) => {
            report_cache_warning(cache_warning, error);
            None
        }
    }
}

fn cache_unlocked_identity(
    socket: &Path,
    recipient: &age::x25519::Recipient,
    identity: &age::x25519::Identity,
    cache_warning: &mut impl FnMut(&str) -> std::io::Result<()>,
) {
    if let Err(error) = store_cached_identity(socket, recipient, identity) {
        report_cache_warning(cache_warning, error);
    }
}

fn report_cache_warning(
    cache_warning: &mut impl FnMut(&str) -> std::io::Result<()>,
    detail: impl std::fmt::Display,
) {
    let _ = cache_warning(&format!("macOS identity cache unavailable: {detail}"));
}

fn fetch_cached_identity(
    socket: &Path,
    recipient: &age::x25519::Recipient,
) -> Result<Option<age::x25519::Identity>, String> {
    let request = format!("{CACHE_PROTOCOL} get {recipient}\n");
    let CacheExchange::Reply(reply) = exchange_cache_request(socket, request.as_bytes())? else {
        return Ok(None);
    };
    if reply.as_slice() == b"miss" {
        return Ok(None);
    }
    if let Some(text) = reply.strip_prefix(b"ok ") {
        let text = std::str::from_utf8(text)
            .map_err(|_| "vault: identity cache returned an invalid reply".to_owned())?;
        return parse_cached_identity(text, recipient).map(Some);
    }
    Err(cache_reply_error(&reply))
}

fn query_cache_state(
    socket: &Path,
    recipient: &age::x25519::Recipient,
) -> Result<CacheState, String> {
    let request = format!("{CACHE_PROTOCOL} status {recipient}\n");
    let CacheExchange::Reply(reply) = exchange_cache_request(socket, request.as_bytes())? else {
        return Ok(CacheState::Locked);
    };
    if reply.as_slice() == b"miss" {
        return Ok(CacheState::Locked);
    }
    if let Some(expires_at) = reply.strip_prefix(b"idle ").and_then(parse_utc_time) {
        return Ok(CacheState::Unlocked(CacheExpiry::Idle { expires_at }));
    }
    if let Some(deadline) = reply.strip_prefix(b"lease ").and_then(parse_utc_time) {
        return Ok(CacheState::Unlocked(CacheExpiry::Lease { deadline }));
    }
    Err(cache_reply_error(&reply))
}

fn cache_reply_error(reply: &[u8]) -> String {
    match reply.strip_prefix(b"err ") {
        Some(detail) => format!(
            "vault: identity cache request failed: {}",
            String::from_utf8_lossy(detail)
        ),
        None => "vault: identity cache returned an invalid reply".to_owned(),
    }
}

fn parse_utc_time(digits: &[u8]) -> Option<UtcTime> {
    parse_decimal(digits).map(UtcTime::from_unix_seconds)
}

fn parse_decimal(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

enum CacheExchange {
    NoDaemon,
    Reply(Zeroizing<Vec<u8>>),
}

fn exchange_cache_request(socket: &Path, request: &[u8]) -> Result<CacheExchange, String> {
    let Some(mut stream) = connect_cache(socket)? else {
        return Ok(CacheExchange::NoDaemon);
    };
    set_cache_timeouts(&stream)?;
    match stream.write_all(request) {
        Err(source) if matches!(source.kind(), std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset) => {
            return Ok(CacheExchange::NoDaemon);
        }
        result => result.map_err(|source| io_error("write identity cache request", source))?,
    }
    let Some(reply) = read_cache_reply(&mut stream)? else {
        return Ok(CacheExchange::NoDaemon);
    };
    if reply.as_slice() != UNKNOWN_REQUEST_REPLY {
        return Ok(CacheExchange::Reply(reply));
    }
    drop(stream);
    clear_identity_cache_at(socket).map_err(|error| {
        format!("{error} (stopping an identity cache daemon that does not speak protocol {CACHE_PROTOCOL})")
    })?;
    Ok(CacheExchange::NoDaemon)
}

enum PutOutcome {
    Stored,
    NoDaemon,
}

fn store_cached_identity(
    socket: &Path,
    recipient: &age::x25519::Recipient,
    identity: &age::x25519::Identity,
) -> Result<(), String> {
    request_with_cache_daemon(recipient, identity, || {
        Ok(match put_cached_identity(socket, recipient, identity)? {
            PutOutcome::Stored => Some(()),
            PutOutcome::NoDaemon => None,
        })
    })
}

fn lease_cached_identity(
    socket: &Path,
    recipient: &age::x25519::Recipient,
    identity: &age::x25519::Identity,
    lease: LeaseDuration,
) -> Result<UtcTime, String> {
    request_with_cache_daemon(recipient, identity, || {
        request_lease(socket, recipient, identity, lease)
    })
}

fn request_with_cache_daemon<T>(
    recipient: &age::x25519::Recipient,
    identity: &age::x25519::Identity,
    mut request: impl FnMut() -> Result<Option<T>, String>,
) -> Result<T, String> {
    if let Some(value) = request()? {
        return Ok(value);
    }
    spawn_cache_daemon(recipient, identity)?;
    for _ in 0..CACHE_START_RETRIES {
        if let Some(value) = request()? {
            return Ok(value);
        }
        std::thread::sleep(CACHE_START_RETRY_INTERVAL);
    }
    Err("vault: identity cache daemon did not start".to_owned())
}

fn put_cached_identity(
    socket: &Path,
    recipient: &age::x25519::Recipient,
    identity: &age::x25519::Identity,
) -> Result<PutOutcome, String> {
    let secret = identity.to_string();
    let request = Zeroizing::new(format!(
        "{CACHE_PROTOCOL} put {recipient} {}\n",
        secret.expose_secret()
    ));
    let CacheExchange::Reply(reply) = exchange_cache_request(socket, request.as_bytes())? else {
        return Ok(PutOutcome::NoDaemon);
    };
    if reply.as_slice() == b"ok" {
        Ok(PutOutcome::Stored)
    } else if reply.strip_prefix(b"err ").is_some() {
        Err("vault: identity cache refused the unlocked identity".to_owned())
    } else {
        Err("vault: identity cache returned an invalid reply".to_owned())
    }
}

fn request_lease(
    socket: &Path,
    recipient: &age::x25519::Recipient,
    identity: &age::x25519::Identity,
    lease: LeaseDuration,
) -> Result<Option<UtcTime>, String> {
    let secret = identity.to_string();
    let request = Zeroizing::new(format!(
        "{CACHE_PROTOCOL} lease {} {recipient} {}\n",
        lease.as_secs(),
        secret.expose_secret()
    ));
    let CacheExchange::Reply(reply) = exchange_cache_request(socket, request.as_bytes())? else {
        return Ok(None);
    };
    match reply.strip_prefix(b"ok ").and_then(parse_utc_time) {
        Some(deadline) => Ok(Some(deadline)),
        None => Err(cache_reply_error(&reply)),
    }
}

fn connect_cache(socket: &Path) -> Result<Option<UnixStream>, String> {
    match UnixStream::connect(socket) {
        Ok(stream) => Ok(Some(stream)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
            remove_stale_socket(socket);
            Ok(None)
        }
        Err(error) => Err(io_error("connect identity cache", error)),
    }
}

fn set_cache_timeouts(stream: &UnixStream) -> Result<(), String> {
    stream
        .set_read_timeout(Some(CACHE_IO_TIMEOUT))
        .map_err(|source| io_error("configure identity cache timeout", source))?;
    stream
        .set_write_timeout(Some(CACHE_IO_TIMEOUT))
        .map_err(|source| io_error("configure identity cache timeout", source))
}

fn read_cache_line(stream: &mut UnixStream) -> Result<Zeroizing<Vec<u8>>, String> {
    read_cache_reply(stream)?
        .ok_or_else(|| "vault: identity cache connection closed early".to_owned())
}

fn read_cache_reply(stream: &mut UnixStream) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    let mut line = Zeroizing::new(Vec::new());
    let mut byte = [0u8; 1];
    loop {
        if line.len() > CACHE_LINE_MAX {
            return Err("vault: identity cache line exceeds the maximum size".to_owned());
        }
        match stream.read(&mut byte) {
            Ok(0) if line.is_empty() => return Ok(None),
            Ok(0) => return Err("vault: identity cache connection closed early".to_owned()),
            Ok(_) => {
                line.push(byte[0]);
                if byte[0] == b'\n' {
                    line.pop();
                    return Ok(Some(line));
                }
            }
            Err(source) if line.is_empty() && source.kind() == std::io::ErrorKind::ConnectionReset => {
                return Ok(None);
            }
            Err(source) => return Err(io_error("read identity cache reply", source)),
        }
    }
}

fn parse_cached_identity(
    text: &str,
    recipient: &age::x25519::Recipient,
) -> Result<age::x25519::Identity, String> {
    let identity = age::x25519::Identity::from_str(text)
        .map_err(|_| "vault: cached identity is not a valid age X25519 identity".to_owned())?;
    validate_identity_recipient(&identity, recipient)?;
    if identity.to_string().expose_secret() != text {
        return Err("vault: cached identity is not in canonical form".to_owned());
    }
    Ok(identity)
}

fn remove_stale_socket(socket: &Path) {
    if std::fs::symlink_metadata(socket)
        .map(|metadata| metadata.file_type().is_socket())
        .unwrap_or(false)
    {
        let _ = std::fs::remove_file(socket);
    }
}

fn spawn_cache_daemon(
    recipient: &age::x25519::Recipient,
    identity: &age::x25519::Identity,
) -> Result<(), String> {
    let executable =
        std::env::current_exe().map_err(|source| io_error("locate vault executable", source))?;
    let mut command = Command::new(executable);
    command.arg(CACHE_DAEMON_ARG);
    command.stdin(Stdio::piped());
    command.stdout(Stdio::null());
    command.stderr(Stdio::null());
    // SAFETY: setsid takes no pointer arguments and only detaches the child into its own session.
    unsafe {
        command.pre_exec(|| {
            if setsid() == -1 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    let mut child = command
        .spawn()
        .map_err(|source| io_error("spawn identity cache daemon", source))?;
    let secret = identity.to_string();
    let seed = Zeroizing::new(format!("{recipient}\n{}\n", secret.expose_secret()));
    if let Some(mut stdin) = child.stdin.take() {
        let result = stdin
            .write_all(seed.as_bytes())
            .and_then(|()| stdin.flush());
        drop(stdin);
        result.map_err(|source| io_error("seed identity cache daemon", source))?;
    }
    Ok(())
}

fn read_daemon_seed() -> Result<(String, Zeroizing<String>), String> {
    let mut raw = Zeroizing::new(Vec::new());
    std::io::stdin()
        .lock()
        .take(DAEMON_SEED_MAX)
        .read_to_end(&mut raw)
        .map_err(|source| io_error("read identity cache seed", source))?;
    if raw.len() as u64 >= DAEMON_SEED_MAX {
        return Err("vault: identity cache seed exceeds the maximum size".to_owned());
    }
    let mut parts = raw.split(|byte| *byte == b'\n');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(recipient), Some(identity), Some([]), None) => {
            let recipient = seed_line(recipient)?;
            let identity = seed_line(identity)?;
            if recipient.is_empty() || identity.is_empty() {
                return Err("vault: identity cache seed is missing the recipient or identity".to_owned());
            }
            Ok((recipient, Zeroizing::new(identity)))
        }
        _ => Err("vault: identity cache seed has an invalid format".to_owned()),
    }
}

fn seed_line(line: &[u8]) -> Result<String, String> {
    String::from_utf8(line.to_vec()).map_err(|error| {
        let mut bytes = error.into_bytes();
        bytes.zeroize();
        "vault: identity cache seed is not valid UTF-8".to_owned()
    })
}

enum CacheListener {
    Bound(UnixListener),
    Forwarded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CachePolicy {
    Idle { last_use: Instant },
    Lease { deadline: UtcTime },
}

impl CachePolicy {
    fn expired(self, idle_ttl: Duration, now: Instant, wall: Option<UtcTime>) -> bool {
        match self {
            Self::Idle { last_use } => now.saturating_duration_since(last_use) >= idle_ttl,
            Self::Lease { deadline } => wall.is_none_or(|wall| wall >= deadline),
        }
    }

    fn after_use(self, now: Instant) -> Self {
        match self {
            Self::Idle { .. } => Self::Idle { last_use: now },
            Self::Lease { .. } => self,
        }
    }

    fn expiry(self, idle_ttl: Duration, now: Instant, wall: UtcTime) -> CacheExpiry {
        match self {
            Self::Idle { last_use } => CacheExpiry::Idle {
                expires_at: wall.plus(idle_ttl.saturating_sub(now.saturating_duration_since(last_use))),
            },
            Self::Lease { deadline } => CacheExpiry::Lease { deadline },
        }
    }
}

struct CacheEntry {
    recipient: String,
    identity: age::x25519::Identity,
    policy: CachePolicy,
}

fn serve_cache(
    socket: &Path,
    recipient: String,
    identity: age::x25519::Identity,
    ttl: Duration,
) -> Result<(), String> {
    let listener = match bind_cache_listener(socket, &recipient, &identity)? {
        CacheListener::Bound(listener) => listener,
        CacheListener::Forwarded => return Ok(()),
    };
    listener
        .set_nonblocking(true)
        .map_err(|source| io_error("configure identity cache listener", source))?;
    let mut entry = CacheEntry {
        recipient,
        identity,
        policy: CachePolicy::Idle { last_use: Instant::now() },
    };
    loop {
        if entry.policy.expired(ttl, Instant::now(), UtcTime::now()) {
            remove_stale_socket(socket);
            return Ok(());
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                if stream.set_nonblocking(false).is_ok()
                    && let CacheAction::Shutdown = handle_cache_request(socket, &mut stream, &mut entry, ttl)
                {
                    remove_stale_socket(socket);
                    return Ok(());
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(CACHE_POLL_INTERVAL);
            }
            Err(error) => {
                remove_stale_socket(socket);
                return Err(io_error("accept identity cache connection", error));
            }
        }
    }
}

fn bind_cache_listener(
    socket: &Path,
    recipient: &str,
    identity: &age::x25519::Identity,
) -> Result<CacheListener, String> {
    match UnixListener::bind(socket) {
        Ok(listener) => {
            set_socket_permissions(socket)?;
            Ok(CacheListener::Bound(listener))
        }
        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
            if forward_to_running_daemon(socket, recipient, identity)? {
                return Ok(CacheListener::Forwarded);
            }
            remove_stale_socket(socket);
            let listener =
                UnixListener::bind(socket).map_err(|source| io_error("bind identity cache socket", source))?;
            set_socket_permissions(socket)?;
            Ok(CacheListener::Bound(listener))
        }
        Err(error) => Err(io_error("bind identity cache socket", error)),
    }
}

fn set_socket_permissions(socket: &Path) -> Result<(), String> {
    if let Err(source) = std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600)) {
        remove_stale_socket(socket);
        return Err(io_error("restrict identity cache socket permissions", source));
    }
    Ok(())
}

fn forward_to_running_daemon(
    socket: &Path,
    recipient: &str,
    identity: &age::x25519::Identity,
) -> Result<bool, String> {
    let parsed = age::x25519::Recipient::from_str(recipient)
        .map_err(|_| "vault: cached recipient is not a valid age X25519 recipient".to_owned())?;
    if parsed.to_string() != recipient {
        return Err("vault: cached recipient is not in canonical form".to_owned());
    }
    Ok(matches!(put_cached_identity(socket, &parsed, identity)?, PutOutcome::Stored))
}

enum CacheAction {
    Continue,
    Shutdown,
}

#[derive(Debug, PartialEq, Eq)]
enum CacheRequest<'a> {
    Lock,
    Get { recipient: &'a [u8] },
    Put { recipient: &'a [u8], identity: &'a [u8] },
    Lease { seconds: &'a [u8], recipient: &'a [u8], identity: &'a [u8] },
    Status { recipient: &'a [u8] },
    Malformed,
    Unknown,
}

fn parse_cache_request(line: &[u8]) -> CacheRequest<'_> {
    if line == b"lock" {
        return CacheRequest::Lock;
    }
    let Some(request) = line
        .strip_prefix(CACHE_PROTOCOL.as_bytes())
        .and_then(|rest| rest.strip_prefix(b" "))
    else {
        return CacheRequest::Unknown;
    };
    let fields: Vec<&[u8]> = request.split(|byte| *byte == b' ').collect();
    match fields.as_slice() {
        [b"get", recipient] => CacheRequest::Get { recipient },
        [b"put", recipient, identity] => CacheRequest::Put { recipient, identity },
        [b"lease", seconds, recipient, identity] => CacheRequest::Lease { seconds, recipient, identity },
        [b"status", recipient] => CacheRequest::Status { recipient },
        _ => CacheRequest::Malformed,
    }
}

fn handle_cache_request(
    socket: &Path,
    stream: &mut UnixStream,
    entry: &mut CacheEntry,
    idle_ttl: Duration,
) -> CacheAction {
    if set_cache_timeouts(stream).is_err() {
        return CacheAction::Continue;
    }
    let Ok(line) = read_cache_line(stream) else {
        return CacheAction::Continue;
    };
    let reply: Zeroizing<Vec<u8>> = match parse_cache_request(&line) {
        CacheRequest::Lock => {
            remove_stale_socket(socket);
            let _ = stream.write_all(b"ok\n");
            return CacheAction::Shutdown;
        }
        CacheRequest::Get { recipient } if recipient == entry.recipient.as_bytes() => {
            let secret = entry.identity.to_string();
            let reply = Zeroizing::new(format!("ok {}\n", secret.expose_secret()));
            if stream.write_all(reply.as_bytes()).is_ok() {
                entry.policy = entry.policy.after_use(Instant::now());
            }
            return CacheAction::Continue;
        }
        CacheRequest::Get { .. } => Zeroizing::new(b"miss\n".to_vec()),
        CacheRequest::Status { recipient } if recipient != entry.recipient.as_bytes() => {
            Zeroizing::new(b"miss\n".to_vec())
        }
        CacheRequest::Status { .. } => match UtcTime::now() {
            Some(wall) => Zeroizing::new(
                match entry.policy.expiry(idle_ttl, Instant::now(), wall) {
                    CacheExpiry::Idle { expires_at } => format!("idle {}\n", expires_at.unix_seconds()),
                    CacheExpiry::Lease { deadline } => format!("lease {}\n", deadline.unix_seconds()),
                }
                .into_bytes(),
            ),
            None => Zeroizing::new(b"err clock unavailable\n".to_vec()),
        },
        CacheRequest::Put { recipient, identity } => match parse_cache_entry(recipient, identity) {
            Ok((recipient, identity)) => {
                entry.recipient = recipient;
                entry.identity = identity;
                entry.policy = entry.policy.after_use(Instant::now());
                Zeroizing::new(b"ok\n".to_vec())
            }
            Err(_) => Zeroizing::new(b"err invalid identity\n".to_vec()),
        },
        CacheRequest::Lease { seconds, recipient, identity } => {
            match (parse_lease_seconds(seconds), parse_cache_entry(recipient, identity), UtcTime::now()) {
                (None, _, _) => Zeroizing::new(b"err invalid lease\n".to_vec()),
                (_, Err(_), _) => Zeroizing::new(b"err invalid identity\n".to_vec()),
                (_, _, None) => Zeroizing::new(b"err clock unavailable\n".to_vec()),
                (Some(lease), Ok((recipient, identity)), Some(now)) => {
                    let deadline = now.lease_deadline(lease);
                    entry.recipient = recipient;
                    entry.identity = identity;
                    entry.policy = CachePolicy::Lease { deadline };
                    Zeroizing::new(format!("ok {}\n", deadline.unix_seconds()).into_bytes())
                }
            }
        }
        CacheRequest::Malformed => Zeroizing::new(b"err invalid request\n".to_vec()),
        CacheRequest::Unknown => {
            let mut reply = UNKNOWN_REQUEST_REPLY.to_vec();
            reply.push(b'\n');
            Zeroizing::new(reply)
        }
    };
    let _ = stream.write_all(&reply);
    CacheAction::Continue
}

fn parse_lease_seconds(seconds: &[u8]) -> Option<LeaseDuration> {
    parse_decimal(seconds).and_then(|seconds| LeaseDuration::from_secs(seconds).ok())
}

fn parse_cache_entry(
    recipient: &[u8],
    identity: &[u8],
) -> Result<(String, age::x25519::Identity), String> {
    let recipient_text = std::str::from_utf8(recipient)
        .map_err(|_| "vault: cached recipient is not valid UTF-8".to_owned())?;
    let identity_text = std::str::from_utf8(identity)
        .map_err(|_| "vault: cached identity is not valid UTF-8".to_owned())?;
    let recipient = parse_recipient(format!("{recipient_text}\n").as_bytes())?;
    let identity = parse_cached_identity(identity_text, &recipient)?;
    Ok((recipient.to_string(), identity))
}

fn initialize_store(
    data: &File,
    name: &str,
    value: &[u8],
    passphrase: SecretString,
) -> Result<(), String> {
    initialize_store_with(data, name, value, passphrase, wrap_identity)
}

fn initialize_store_with(
    data: &File,
    name: &str,
    value: &[u8],
    passphrase: SecretString,
    wrap: impl Fn(&[u8], &[u8]) -> Result<Vec<u8>, SecureEnclaveError>,
) -> Result<(), String> {
    let (stage_name, stage) = create_staging_directory(data)?;
    let value = std::str::from_utf8(value)
        .map_err(|_| "vault: secret is not valid UTF-8".to_owned())?;
    let result = populate_staging_directory(&stage, name, value, passphrase, wrap);
    if let Err(primary) = result {
        drop(stage);
        return Err(cleanup_failure(data, &stage_name, primary));
    }
    if let Err(source) = renameat_with(data, &stage_name, data, STORE_NAME, RenameFlags::NOREPLACE) {
        drop(stage);
        return Err(cleanup_failure(
            data,
            &stage_name,
            io_error("publish initialized macOS store", source),
        ));
    }
    fsync(data).map_err(|source| io_error("sync application support directory", source))?;
    drop(stage);
    Ok(())
}

fn populate_staging_directory(
    stage: &File,
    name: &str,
    value: &str,
    passphrase: SecretString,
    wrap: impl Fn(&[u8], &[u8]) -> Result<Vec<u8>, SecureEnclaveError>,
) -> Result<(), String> {
    let identity = age::x25519::Identity::generate();
    let private_key = identity.to_string();
    let private_key_bytes = Zeroizing::new(private_key.expose_secret().as_bytes().to_vec());
    let mut recovery_bytes = Zeroizing::new(private_key_bytes.to_vec());
    recovery_bytes.push(b'\n');
    let encrypted_identity = encrypt_identity(recovery_bytes.as_slice(), passphrase)?;
    atomic_write(stage, IDENTITY_NAME, &encrypted_identity)?;

    let recipient = identity.to_public();
    let recipient_text = format!("{recipient}\n");
    atomic_write(stage, RECIPIENT_NAME, recipient_text.as_bytes())?;
    let sidecar = wrap(&private_key_bytes, &identity_binding(&recipient))
        .map_err(format_secure_enclave_error)?;
    atomic_write(stage, SECURE_ENCLAVE_NAME, &sidecar)?;

    mkdirat(stage, SECRETS_NAME, mode(PRIVATE_DIRECTORY_MODE))
        .map_err(|source| io_error("create secrets directory", source))?;
    let secrets = open_directory_at(stage, SECRETS_NAME, "secrets directory")?;
    set_directory_mode(&secrets, PRIVATE_DIRECTORY_MODE, "secrets directory")?;
    let ciphertext = encrypt_secret(&recipient, value.as_bytes())
        .map_err(|_| format!("vault: {name}: encryption failed"))?;
    let verified = decrypt_secret(&identity, &ciphertext)
        .map_err(|error| format!("vault: {name}: encrypted-store verification failed: {error}"))?;
    if verified.as_str() != value {
        return Err(format!("vault: encrypted-store verification failed for {name}"));
    }
    atomic_write(&secrets, &secret_filename(name)?, &ciphertext)?;
    fsync(&secrets).map_err(|source| io_error("sync secrets directory", source))?;
    fsync(stage).map_err(|source| io_error("sync initialized store", source))
}

fn data_home() -> Result<PathBuf, String> {
    data_home_from(
        std::env::var_os("XDG_DATA_HOME"),
        std::env::var_os("HOME"),
    )
}

fn data_home_from(xdg_data_home: Option<OsString>, home: Option<OsString>) -> Result<PathBuf, String> {
    if let Some(path) = xdg_data_home.filter(|path| !path.is_empty()) {
        let path = PathBuf::from(path);
        if path.is_absolute() {
            return Ok(path);
        }
    }
    let home = home.ok_or_else(|| "vault: HOME is not set and XDG_DATA_HOME is not absolute".to_owned())?;
    let home = PathBuf::from(home);
    if !home.is_absolute() {
        return Err("vault: HOME must be an absolute path".to_owned());
    }
    Ok(home.join("Library/Application Support"))
}

fn open_data_home(path: &Path, create: bool) -> Result<Option<File>, String> {
    if !path.is_absolute() {
        return Err("vault: application support directory must be absolute".to_owned());
    }
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => components.push(name),
            Component::ParentDir | Component::Prefix(_) => {
                return Err("vault: application support path contains an unsafe component".to_owned());
            }
        }
    }
    let Some((last, parents)) = components.split_last() else {
        return Err("vault: application support directory cannot be the filesystem root".to_owned());
    };
    let flags = OFlags::RDONLY
        | OFlags::DIRECTORY
        | OFlags::NOFOLLOW
        | OFlags::NONBLOCK
        | OFlags::CLOEXEC;
    let root = openat(CWD, "/", flags, Mode::empty())
        .map_err(|source| io_error("open filesystem root", source))?;
    let mut dir = File::from(root);
    ensure_trusted_parent(&dir, "filesystem root")?;

    for (index, component) in parents
        .iter()
        .copied()
        .chain(std::iter::once(*last))
        .enumerate()
    {
        let next = match openat(&dir, component, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) if create => {
                match mkdirat(&dir, component, mode(0o755)) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(source) => return Err(io_error("create application support directory", source)),
                }
                openat(&dir, component, flags, Mode::empty())
                    .map_err(|source| io_error("open application support directory", source))?
            }
            Err(Errno::NOENT) => return Ok(None),
            Err(source) => return Err(io_error("open application support directory", source)),
        };
        let next = File::from(next);
        let metadata = fstat(&next)
            .map_err(|source| io_error("inspect application support directory", source))?;
        if !FileType::from_raw_mode(metadata.st_mode).is_dir() {
            return Err("vault: application support path is not a directory".to_owned());
        }
        if index + 1 == components.len() {
            ensure_owned_data_home(&metadata)?;
        } else {
            ensure_trusted_directory(&metadata, "application support parent")?;
        }
        dir = next;
    }
    Ok(Some(dir))
}

fn ensure_trusted_parent(dir: &File, label: &str) -> Result<(), String> {
    let metadata = fstat(dir).map_err(|source| io_error(&format!("inspect {label}"), source))?;
    ensure_trusted_directory(&metadata, label)
}

fn ensure_trusted_directory(metadata: &rustix::fs::Stat, label: &str) -> Result<(), String> {
    let owner = geteuid().as_raw();
    let mode = u32::from(metadata.st_mode & 0o7777);
    if metadata.st_uid != 0 && metadata.st_uid != owner {
        return Err(format!("vault: {label} has an unexpected owner"));
    }
    if mode & 0o022 != 0 && !(metadata.st_uid == 0 && mode & 0o1000 != 0) {
        return Err(format!("vault: {label} is writable by other users"));
    }
    Ok(())
}

fn ensure_owned_data_home(metadata: &rustix::fs::Stat) -> Result<(), String> {
    if metadata.st_uid != geteuid().as_raw() {
        return Err("vault: application support directory is not owned by the current user".to_owned());
    }
    if u32::from(metadata.st_mode & 0o0022) != 0 {
        return Err("vault: application support directory is writable by other users".to_owned());
    }
    Ok(())
}

fn open_lock_file(data: &File) -> Result<File, String> {
    let fd = openat(
        data,
        LOCK_NAME,
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        mode(PRIVATE_FILE_MODE),
    )
    .map_err(|source| io_error("open macOS store lock", source))?;
    let file = File::from(fd);
    ensure_regular_file(&file, "macOS store lock")?;
    set_file_mode(&file, PRIVATE_FILE_MODE, "macOS store lock")?;
    Ok(file)
}

fn open_store(data: &File) -> Result<Option<Store>, String> {
    let stat = match statat(data, STORE_NAME, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => stat,
        Err(Errno::NOENT) => return Ok(None),
        Err(source) => return Err(io_error("inspect macOS store directory", source)),
    };
    if !FileType::from_raw_mode(stat.st_mode).is_dir() {
        return Err("vault: macOS store path is not a directory".to_owned());
    }
    let root = open_directory_at(data, STORE_NAME, "macOS store directory")?;
    set_directory_mode(&root, PRIVATE_DIRECTORY_MODE, "macOS store directory")?;
    let secrets = open_directory_at(&root, SECRETS_NAME, "secrets directory")
        .map_err(|error| format!("vault: macOS store is incomplete: {error}"))?;
    set_directory_mode(&secrets, PRIVATE_DIRECTORY_MODE, "secrets directory")?;
    Ok(Some(Store { root, secrets }))
}

fn open_directory_at(parent: &File, name: &str, label: &str) -> Result<File, String> {
    let fd = openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|source| io_error(&format!("open {label}"), source))?;
    let dir = File::from(fd);
    let metadata = fstat(&dir).map_err(|source| io_error(&format!("inspect {label}"), source))?;
    if !FileType::from_raw_mode(metadata.st_mode).is_dir() {
        return Err(format!("vault: {label} is not a directory"));
    }
    if metadata.st_uid != geteuid().as_raw() {
        return Err(format!("vault: {label} is not owned by the current user"));
    }
    Ok(dir)
}

fn set_directory_mode(dir: &File, expected: u32, label: &str) -> Result<(), String> {
    let before = fstat(dir).map_err(|source| io_error(&format!("inspect {label}"), source))?;
    if !FileType::from_raw_mode(before.st_mode).is_dir() || before.st_uid != geteuid().as_raw() {
        return Err(format!("vault: {label} is not an owned directory"));
    }
    fchmod(dir, mode(expected)).map_err(|source| io_error(&format!("set permissions on {label}"), source))?;
    let metadata = fstat(dir).map_err(|source| io_error(&format!("inspect {label}"), source))?;
    if u32::from(metadata.st_mode & 0o7777) != expected {
        return Err(format!("vault: {label} permissions must be {expected:04o}"));
    }
    Ok(())
}

fn ensure_regular_file(file: &File, label: &str) -> Result<(), String> {
    let metadata = fstat(file).map_err(|source| io_error(&format!("inspect {label}"), source))?;
    if !FileType::from_raw_mode(metadata.st_mode).is_file() {
        return Err(format!("vault: {label} is not a regular file"));
    }
    if metadata.st_uid != geteuid().as_raw() {
        return Err(format!("vault: {label} is not owned by the current user"));
    }
    if metadata.st_nlink != 1 {
        return Err(format!("vault: {label} has an unexpected hard link"));
    }
    Ok(())
}

fn set_file_mode(file: &File, expected: u32, label: &str) -> Result<(), String> {
    ensure_regular_file(file, label)?;
    fchmod(file, mode(expected)).map_err(|source| io_error(&format!("set permissions on {label}"), source))?;
    let metadata = fstat(file).map_err(|source| io_error(&format!("inspect {label}"), source))?;
    if u32::from(metadata.st_mode & 0o7777) != expected {
        return Err(format!("vault: {label} permissions must be {expected:04o}"));
    }
    Ok(())
}

fn read_recipient(root: &File) -> Result<age::x25519::Recipient, String> {
    let bytes = read_private_file(root, RECIPIENT_NAME, MAX_RECIPIENT_BYTES)
        .map_err(|error| format!("vault: cannot read public recipient: {error}"))?;
    parse_recipient(&bytes)
}

fn read_secure_enclave_sidecar(root: &File) -> Result<Vec<u8>, String> {
    let sidecar = read_private_file(root, SECURE_ENCLAVE_NAME, MAX_SECURE_ENCLAVE_SIDECAR)
        .map_err(|error| format!("vault: cannot read Secure Enclave identity: {error}"))?;
    validate_sidecar(&sidecar).map_err(format_secure_enclave_error)?;
    Ok(sidecar)
}

fn validate_recovery_identity(root: &File) -> Result<(), String> {
    let encrypted = read_private_file(root, IDENTITY_NAME, MAX_IDENTITY_CIPHERTEXT)
        .map_err(|error| format!("vault: cannot read recovery identity: {error}"))?;
    crate::store::validate_encrypted_identity(&encrypted)
}

fn read_private_file(dir: &File, name: &str, max_size: usize) -> Result<Vec<u8>, String> {
    let fd = openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|source| {
        if source == Errno::NOENT {
            format!("vault: {name}: not found")
        } else {
            io_error(&format!("open {name}"), source)
        }
    })?;
    let file = File::from(fd);
    ensure_regular_file(&file, name)?;
    set_file_mode(&file, PRIVATE_FILE_MODE, name)?;
    let metadata = fstat(&file).map_err(|source| io_error(&format!("inspect {name}"), source))?;
    if metadata.st_size < 0 || metadata.st_size as u64 > max_size as u64 {
        return Err(format!("vault: {name} exceeds the maximum file size"));
    }
    let mut contents = Vec::with_capacity((metadata.st_size as usize).min(max_size));
    file.take(max_size as u64 + 1)
        .read_to_end(&mut contents)
        .map_err(|source| io_error(&format!("read {name}"), source))?;
    if contents.len() > max_size {
        return Err(format!("vault: {name} exceeds the maximum file size"));
    }
    Ok(contents)
}

fn unwrap_store_identity(
    sidecar: &[u8],
    recipient: &age::x25519::Recipient,
) -> Result<age::x25519::Identity, String> {
    identity_from_bytes(
        unwrap_identity(sidecar, &identity_binding(recipient), Interaction::MayPrompt)
            .map_err(format_secure_enclave_error)?,
    )
}

fn identity_binding(recipient: &age::x25519::Recipient) -> Vec<u8> {
    let recipient = recipient.to_string();
    let mut binding = Vec::with_capacity(IDENTITY_BINDING_PREFIX.len() + recipient.len());
    binding.extend_from_slice(IDENTITY_BINDING_PREFIX);
    binding.extend_from_slice(recipient.as_bytes());
    binding
}

fn identity_from_bytes(mut bytes: Zeroizing<Vec<u8>>) -> Result<age::x25519::Identity, String> {
    let text = String::from_utf8(std::mem::take(&mut *bytes))
        .map_err(|error| {
            let mut bytes = error.into_bytes();
            bytes.zeroize();
            "vault: Secure Enclave returned an invalid age identity".to_owned()
        })?;
    let secret = SecretString::from(text);
    if secret.expose_secret().contains('\n') || secret.expose_secret().contains('\r') {
        return Err("vault: Secure Enclave returned an invalid age identity".to_owned());
    }
    age::x25519::Identity::from_str(secret.expose_secret())
        .map_err(|_| "vault: Secure Enclave returned an invalid age identity".to_owned())
}

fn validate_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("vault: empty name not allowed".to_owned());
    }
    if name.contains('\0') {
        return Err("vault: secret name contains a null character".to_owned());
    }
    Ok(())
}

fn validate_store_name(name: &str) -> Result<(), String> {
    validate_name(name)?;
    if name.len() > MAX_NAME_BYTES {
        return Err(format!("vault: secret name exceeds {MAX_NAME_BYTES} UTF-8 bytes"));
    }
    Ok(())
}

fn secret_filename(name: &str) -> Result<String, String> {
    validate_store_name(name)?;
    let mut filename = String::with_capacity(name.len() * 2 + 4);
    for byte in name.as_bytes() {
        use std::fmt::Write as _;
        write!(&mut filename, "{byte:02x}").expect("writing to a string cannot fail");
    }
    filename.push_str(".age");
    Ok(filename)
}

fn decode_secret_filename(filename: &str) -> Option<String> {
    let stem = filename.strip_suffix(".age")?;
    if stem.is_empty() || stem.len() % 2 != 0 || stem.len() > MAX_NAME_BYTES * 2 {
        return None;
    }
    let mut bytes = Vec::with_capacity(stem.len() / 2);
    for pair in stem.as_bytes().as_chunks::<2>().0 {
        let high = hex_digit(pair[0])?;
        let low = hex_digit(pair[1])?;
        bytes.push((high << 4) | low);
    }
    let name = String::from_utf8(bytes).ok()?;
    if validate_store_name(&name).is_err() || secret_filename(&name).ok()?.as_str() != filename {
        return None;
    }
    Some(name)
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn format_secure_enclave_error(error: SecureEnclaveError) -> String {
    format!("vault: {error}")
}

fn create_staging_directory(data: &File) -> Result<(String, File), String> {
    for _ in 0..32 {
        let name = next_temp_name(INIT_PREFIX);
        match mkdirat(data, name.as_str(), mode(PRIVATE_DIRECTORY_MODE)) {
            Ok(()) => {
                let dir = match open_directory_at(data, &name, "initialization directory") {
                    Ok(dir) => dir,
                    Err(primary) => return Err(cleanup_failure(data, &name, primary)),
                };
                if let Err(primary) = set_directory_mode(&dir, PRIVATE_DIRECTORY_MODE, "initialization directory") {
                    drop(dir);
                    return Err(cleanup_failure(data, &name, primary));
                }
                return Ok((name, dir));
            }
            Err(Errno::EXIST) => continue,
            Err(source) => return Err(io_error("create initialization directory", source)),
        }
    }
    Err("vault: could not allocate an initialization directory".to_owned())
}

fn remove_staging_directory(data: &File, name: &str) -> Result<(), String> {
    let stage = open_directory_at(data, name, "staged initialization directory")?;
    let secrets_stat = match statat(&stage, SECRETS_NAME, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Some(stat),
        Err(Errno::NOENT) => None,
        Err(source) => return Err(io_error("inspect staged secrets directory", source)),
    };
    if let Some(stat) = secrets_stat {
        if !FileType::from_raw_mode(stat.st_mode).is_dir() {
            return Err("vault: staged secrets path is not a directory".to_owned());
        }
        let secrets = open_directory_at(&stage, SECRETS_NAME, "staged secrets directory")?;
        remove_directory_entries(&secrets, "staged secret")?;
        drop(secrets);
        unlinkat(&stage, SECRETS_NAME, AtFlags::REMOVEDIR)
            .map_err(|source| io_error("remove staged secrets directory", source))?;
    }
    remove_directory_entries(&stage, "staged initialization file")?;
    drop(stage);
    unlinkat(data, name, AtFlags::REMOVEDIR)
        .map_err(|source| io_error("remove initialization directory", source))
}

fn remove_directory_entries(dir: &File, label: &str) -> Result<(), String> {
    for name in directory_names(dir)? {
        let stat = statat(dir, &name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|source| io_error(&format!("inspect {label}"), source))?;
        if FileType::from_raw_mode(stat.st_mode).is_dir() {
            return Err(format!("vault: unexpected nested directory in {label}"));
        }
        unlinkat(dir, &name, AtFlags::empty())
            .map_err(|source| io_error(&format!("remove {label}"), source))?;
    }
    Ok(())
}

fn atomic_write(dir: &File, destination: &str, contents: &[u8]) -> Result<(), String> {
    validate_filename(destination)?;
    match statat(dir, destination, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) if !FileType::from_raw_mode(stat.st_mode).is_file() => {
            return Err(format!("vault: {destination} is not a regular file"));
        }
        Ok(stat) if stat.st_nlink != 1 => {
            return Err(format!("vault: {destination} has an unexpected hard link"));
        }
        Ok(stat) if stat.st_uid != geteuid().as_raw() => {
            return Err(format!("vault: {destination} is not owned by the current user"));
        }
        Ok(_) | Err(Errno::NOENT) => {}
        Err(source) => return Err(io_error(&format!("inspect {destination}"), source)),
    }
    let (temporary, file) = create_temporary_file(dir)?;
    let write_result = (|| {
        ensure_regular_file(&file, &temporary)?;
        set_file_mode(&file, PRIVATE_FILE_MODE, &temporary)?;
        let mut file = &file;
        file.write_all(contents)
            .map_err(|source| io_error(&format!("write {destination}"), source))?;
        fsync(file).map_err(|source| io_error(&format!("sync {destination}"), source))
    })();
    drop(file);
    if let Err(primary) = write_result {
        return Err(cleanup_temporary_file(dir, &temporary, primary));
    }
    if let Err(source) = renameat_with(dir, temporary.as_str(), dir, destination, RenameFlags::empty()) {
        return Err(cleanup_temporary_file(
            dir,
            &temporary,
            io_error(&format!("replace {destination}"), source),
        ));
    }
    fsync(dir).map_err(|source| io_error("sync containing directory", source))
}

fn create_temporary_file(dir: &File) -> Result<(String, File), String> {
    for _ in 0..32 {
        let name = next_temp_name(TEMP_PREFIX);
        match openat(
            dir,
            name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            mode(PRIVATE_FILE_MODE),
        ) {
            Ok(fd) => return Ok((name, File::from(fd))),
            Err(Errno::EXIST) => continue,
            Err(source) => return Err(io_error("create temporary encrypted file", source)),
        }
    }
    Err("vault: could not allocate a temporary encrypted file".to_owned())
}

fn cleanup_temporary_file(dir: &File, name: &str, primary: String) -> String {
    match unlinkat(dir, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => primary,
        Err(cleanup) => format!("{primary}; temporary file cleanup failed: {cleanup}"),
    }
}

fn managed_names(dir: &File, include_symlinks: bool) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    for entry in directory_names(dir)? {
        let Ok(filename) = entry.to_str() else {
            continue;
        };
        let Some(name) = decode_secret_filename(filename) else {
            continue;
        };
        let stat = match statat(dir, &entry, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::NOENT) => continue,
            Err(source) => return Err(io_error("inspect secrets directory entry", source)),
        };
        let kind = FileType::from_raw_mode(stat.st_mode);
        if kind.is_file() || (include_symlinks && kind.is_symlink()) {
            names.push(name);
        }
    }
    names.sort_unstable();
    Ok(names)
}

fn directory_names(dir: &File) -> Result<Vec<CString>, String> {
    let mut entries = Dir::read_from(dir).map_err(|source| io_error("read directory", source))?;
    let mut names = Vec::new();
    while let Some(entry) = entries.read() {
        let entry = entry.map_err(|source| io_error("read directory entry", source))?;
        let name = entry.file_name();
        if name.to_bytes() != b"." && name.to_bytes() != b".." {
            names.push(name.to_owned());
        }
    }
    Ok(names)
}

fn validate_filename(filename: &str) -> Result<(), String> {
    if filename.is_empty() || filename.contains('/') || filename.contains('\0') || filename == "." || filename == ".." {
        return Err("vault: invalid internal file name".to_owned());
    }
    Ok(())
}

fn cleanup_failure(data: &File, name: &str, primary: String) -> String {
    match remove_staging_directory(data, name) {
        Ok(()) => primary,
        Err(cleanup) => format!("{primary}; initialization cleanup failed: {cleanup}"),
    }
}

fn next_temp_name(prefix: &str) -> String {
    format!("{prefix}{}-{}", std::process::id(), NEXT_TEMP.fetch_add(1, Ordering::Relaxed))
}

fn mode(bits: u32) -> Mode {
    Mode::from_raw_mode(bits as _)
}

fn io_error(operation: &str, source: impl std::fmt::Display) -> String {
    format!("vault: {operation} failed: {source}")
}

#[cfg(test)]
mod tests {
    use super::{
        SECURE_ENCLAVE_NAME, STORE_NAME, cleanup_failure,
        create_staging_directory, data_home_from, decode_secret_filename, initialize_store,
        open_data_home, open_store, read_age_values, recover_at,
        secret_filename, set_secret_at, validate_store_name,
        PRIVATE_DIRECTORY_MODE, validate_recovery_identity, CacheClearResult,
        cache_socket_path, clear_identity_cache_at, fetch_cached_identity,
        serve_cache, store_cached_identity, CachePolicy, CacheRequest, PutOutcome,
        UNKNOWN_REQUEST_REPLY, parse_cache_request, put_cached_identity, query_cache_state,
        read_cache_line, request_lease,
    };
    use crate::cache::{CacheExpiry, CacheState, LeaseDuration, UtcTime};
    use age::secrecy::{ExposeSecret, SecretString};
    use std::ffi::OsString;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::str::FromStr;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEST_DIR: AtomicU64 = AtomicU64::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let path = std::env::current_dir()
                .unwrap()
                .join(".work/tmp")
                .join(format!(
                    "v-{}-{}",
                    std::process::id(),
                    NEXT_TEST_DIR.fetch_add(1, Ordering::Relaxed)
                ));
            fs::create_dir_all(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(PRIVATE_DIRECTORY_MODE)).unwrap();
            Self(path)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            if let Err(error) = fs::remove_dir_all(&self.0) {
                let message = format!("failed to remove test store {}: {error}", self.0.display());
                if std::thread::panicking() {
                    eprintln!("{message}");
                } else {
                    panic!("{message}");
                }
            }
        }
    }

    #[test]
    fn atomic_file_native_fault_windows() {
        use super::io_error;
        use std::os::unix::process::{CommandExt, ExitStatusExt};
        use std::process::{Child, Command};
        use std::time::{Duration, Instant};

        struct OwnedChild(Child, bool);
        impl OwnedChild {
            fn kill_group(&self) {
                let pid = rustix::process::Pid::from_raw(i32::try_from(self.0.id()).unwrap()).unwrap();
                assert_ne!(pid.as_raw_pid(), 1);
                rustix::process::kill_process_group(pid, rustix::process::Signal::KILL).unwrap();
            }
        }
        impl Drop for OwnedChild {
            fn drop(&mut self) {
                if !self.1 {
                    let pid = rustix::process::Pid::from_raw(i32::try_from(self.0.id()).unwrap()).unwrap();
                    if pid.as_raw_pid() != 1 { let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL); }
                    let _ = self.0.wait();
                }
            }
        }
        fn wait(child: &mut OwnedChild) -> std::process::ExitStatus {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if let Some(status) = child.0.try_wait().unwrap() { child.1 = true; return status; }
                assert!(Instant::now() < deadline, "owned process exceeded five seconds");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        const ROOT: &str = "VAULT_ATOMIC_ROOT";
        const MODE: &str = "VAULT_ATOMIC_MODE";
        if let Some(root) = std::env::var_os(ROOT) {
            let root = PathBuf::from(root);
            let mode = std::env::var(MODE).unwrap();
            fs::write(root.join(".bootstrap"), b"ready").unwrap();
            let dir = fs::File::open(&root).unwrap();
            let result = super::atomic_write(&dir, "recipient", b"new-value");
            let io = rustix::io::Errno::IO;
            match mode.as_str() {
                "control" => assert_eq!(result, Ok(())),
                "write" => assert_eq!(result.unwrap_err(), io_error("write recipient", io)),
                "file-sync" => assert_eq!(result.unwrap_err(), io_error("sync recipient", io)),
                "rename" => assert_eq!(result.unwrap_err(), io_error("replace recipient", io)),
                "dir-sync" => assert_eq!(result.unwrap_err(), io_error("sync containing directory", io)),
                "cleanup" => assert_eq!(result.unwrap_err(), format!("{}; temporary file cleanup failed: {}", io_error("write recipient", io), rustix::io::Errno::ACCESS)),
                _ => panic!("unexpected completion for {mode}"),
            }
            fs::write(root.join(".complete"), b"done").unwrap();
            return;
        }
        let scratch = TestDir::new();
        let library = scratch.path().join("atomic_fault.dylib");
        let mut compiler = OwnedChild(Command::new("cc")
            .args(["-dynamiclib", "-Wall", "-Wextra", "-Werror"])
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/atomic_fault.c"))
            .arg("-o").arg(&library).process_group(0).spawn().unwrap(), false);
        assert!(wait(&mut compiler).success(), "compile fault library");
        for (mode, event, expected) in [
            ("control", "", b"new-value".as_slice()),
            ("write", "W", b"old-value".as_slice()),
            ("file-sync", "F", b"old-value".as_slice()),
            ("rename", "R", b"old-value".as_slice()),
            ("dir-sync", "D", b"new-value".as_slice()),
            ("cleanup", "WU", b"old-value".as_slice()),
            ("kill-file", "S", b"old-value".as_slice()),
            ("kill-rename", "N", b"new-value".as_slice()),
        ] {
            let root = scratch.path().join(mode);
            fs::create_dir(&root).unwrap();
            let root = fs::canonicalize(root).unwrap();
            fs::write(root.join("recipient"), b"old-value").unwrap();
            let mut command = Command::new(std::env::current_exe().unwrap());
            command.args(["--exact", "macos::tests::atomic_file_native_fault_windows"])
                .env(ROOT, &root).env(MODE, mode).process_group(0);
            if mode == "control" { command.env_remove("DYLD_INSERT_LIBRARIES"); }
            else { command.env("DYLD_INSERT_LIBRARIES", &library); }
            let mut child = OwnedChild(command.spawn().unwrap(), false);
            if mode.starts_with("kill-") {
                let deadline = Instant::now() + Duration::from_secs(5);
                while fs::read(root.join(".event")).ok().as_deref() != Some(event.as_bytes()) {
                    if let Some(status) = child.0.try_wait().unwrap() {
                        child.1 = true;
                        panic!("{mode}: child exited before event: {status}");
                    }
                    assert!(Instant::now() < deadline, "{mode}: missing injected event");
                    std::thread::sleep(Duration::from_millis(10));
                }
                child.kill_group();
                assert_eq!(wait(&mut child).signal(), Some(9));
            } else {
                assert!(wait(&mut child).success(), "{mode}: child failed");
                assert_eq!(fs::read(root.join(".complete")).unwrap(), b"done");
            }
            assert_eq!(fs::read(root.join(".bootstrap")).unwrap(), b"ready", "{mode}");
            if !event.is_empty() { assert_eq!(fs::read(root.join(".event")).unwrap(), event.as_bytes(), "{mode}"); }
            assert_eq!(fs::read(root.join("recipient")).unwrap(), expected, "{mode}");
            let mut names: Vec<_> = fs::read_dir(&root).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
            names.sort();
            let temps: Vec<_> = names.iter().filter(|n| n.starts_with(".tmp-")).cloned().collect();
            assert_eq!(temps.len(), usize::from(mode == "cleanup" || mode == "kill-file"), "{mode}: {names:?}");
            if let Some(temp) = temps.first() {
                assert_eq!(fs::read(root.join(temp)).unwrap(), if mode == "cleanup" { b"".as_slice() } else { b"new-value".as_slice() });
            }
            let mut expected_names = vec![".bootstrap".to_string(), "recipient".to_string()];
            if !event.is_empty() { expected_names.push(".event".to_string()); }
            if !mode.starts_with("kill-") { expected_names.push(".complete".to_string()); }
            expected_names.extend(temps);
            expected_names.sort();
            assert_eq!(names, expected_names, "{mode}");
            if mode.starts_with("kill-") {
                let dir = fs::File::open(&root).unwrap();
                super::atomic_write(&dir, "recipient", b"new-value").unwrap();
                assert_eq!(fs::read(root.join("recipient")).unwrap(), b"new-value");
                let mut after: Vec<_> = fs::read_dir(&root).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
                after.sort();
                assert_eq!(after, names, "{mode}: retry changed residue");
            }
        }
    }

    #[test]
    fn atomic_file_replacement_and_admission() {
        use std::os::unix::fs::{symlink, MetadataExt};
        let fixture = TestDir::new();
        let dir = fs::File::open(fixture.path()).unwrap();
        let path = fixture.path().join("recipient");
        super::atomic_write(&dir, "recipient", b"first").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"first");
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o7777, 0o600);
        super::atomic_write(&dir, "recipient", b"replacement").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"replacement");
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o7777, 0o600);
        assert_eq!(fs::read_dir(fixture.path()).unwrap().count(), 1);
        fs::hard_link(&path, fixture.path().join("hard")).unwrap();
        assert_eq!(super::atomic_write(&dir, "recipient", b"bad").unwrap_err(), "vault: recipient has an unexpected hard link");
        assert_eq!(fs::read(&path).unwrap(), b"replacement");
        assert_eq!(fs::metadata(&path).unwrap().ino(), fs::metadata(fixture.path().join("hard")).unwrap().ino());
        fs::remove_file(fixture.path().join("hard")).unwrap();
        symlink("recipient", fixture.path().join("link")).unwrap();
        assert_eq!(super::atomic_write(&dir, "link", b"bad").unwrap_err(), "vault: link is not a regular file");
        assert_eq!(fs::read_link(fixture.path().join("link")).unwrap(), std::path::Path::new("recipient"));
        assert_eq!(fs::read(&path).unwrap(), b"replacement");
        fs::create_dir(fixture.path().join("directory")).unwrap();
        assert_eq!(super::atomic_write(&dir, "directory", b"bad").unwrap_err(), "vault: directory is not a regular file");
        assert_eq!(fs::read_dir(fixture.path().join("directory")).unwrap().count(), 0);
        assert_eq!(fs::read_dir(fixture.path()).unwrap().count(), 3);
    }

    #[test]
    fn staging_list_names_and_enumeration() {
        use std::os::unix::ffi::OsStringExt;
        use std::os::unix::fs::symlink;
        let fixture = TestDir::new();
        let dir = fs::File::open(fixture.path()).unwrap();
        for name in ["7a.age", "41.age", "c3a9.age", "junk", "4G.age", "414.age"] {
            fs::write(fixture.path().join(name), b"dummy").unwrap();
        }
        fs::create_dir(fixture.path().join("42.age")).unwrap();
        fs::write(fixture.path().join("sentinel"), b"unchanged").unwrap();
        symlink("sentinel", fixture.path().join("4c.age")).unwrap();
        let invalid = OsString::from_vec(vec![0xff]);
        let non_utf8 = match fs::write(fixture.path().join(&invalid), b"dummy") {
            Ok(()) => true,
            Err(error) if error.raw_os_error() == Some(rustix::io::Errno::ILSEQ.raw_os_error()) => {
                eprintln!("non-UTF-8 filename case unrun: {error}");
                false
            }
            Err(error) => panic!("create non-UTF-8 filename: {error}"),
        };
        let mut actual: Vec<_> = super::directory_names(&dir).unwrap().into_iter().map(|s| s.into_bytes()).collect();
        actual.sort();
        let mut expected: Vec<Vec<u8>> = ["7a.age", "41.age", "c3a9.age", "junk", "4G.age", "414.age", "42.age", "sentinel", "4c.age"].iter().map(|s| s.as_bytes().to_vec()).collect();
        if non_utf8 { expected.push(vec![0xff]); }
        expected.sort();
        assert_eq!(actual, expected);
        assert_eq!(super::managed_names(&dir, false).unwrap(), ["A", "z", "é"]);
        assert_eq!(super::managed_names(&dir, true).unwrap(), ["A", "L", "z", "é"]);
        let file = fs::File::open(fixture.path().join("sentinel")).unwrap();
        assert!(super::directory_names(&file).unwrap_err().starts_with("vault: read directory"));
        assert!(super::managed_names(&file, false).is_err());
    }

    #[test]
    fn staging_list_cleanup_refuses_nested_directories() {
        let fixture = TestDir::new();
        let data = fs::File::open(fixture.path()).unwrap();
        fs::create_dir(fixture.path().join("stage")).unwrap();
        fs::create_dir(fixture.path().join("stage/secrets")).unwrap();
        fs::create_dir(fixture.path().join("stage/secrets/nested")).unwrap();
        fs::write(fixture.path().join("stage/secrets/nested/sentinel"), b"unchanged").unwrap();
        let error = cleanup_failure(&data, "stage", "primary".into());
        assert_eq!(error, "primary; initialization cleanup failed: vault: unexpected nested directory in staged secret");
        assert_eq!(fs::read(fixture.path().join("stage/secrets/nested/sentinel")).unwrap(), b"unchanged");
        fs::remove_dir_all(fixture.path().join("stage/secrets")).unwrap();
        fs::write(fixture.path().join("stage/secrets"), b"dummy").unwrap();
        assert_eq!(super::remove_staging_directory(&data, "stage").unwrap_err(), "vault: staged secrets path is not a directory");
        fs::remove_file(fixture.path().join("stage/secrets")).unwrap();
        fs::create_dir(fixture.path().join("stage/nested")).unwrap();
        assert_eq!(super::remove_staging_directory(&data, "stage").unwrap_err(), "vault: unexpected nested directory in staged initialization file");
        assert!(fixture.path().join("stage/nested").is_dir());
        fs::remove_dir(fixture.path().join("stage/nested")).unwrap();
        super::remove_staging_directory(&data, "stage").unwrap();
        let error = cleanup_failure(&data, "missing", "primary".into());
        assert!(error.starts_with("primary; initialization cleanup failed: vault:"));
    }

    #[test]
    fn lock_mode_descriptor_and_admission() {
        use super::io_error;
        use std::io::{Read, Seek, SeekFrom, Write};
        use std::os::unix::fs::symlink;
        let fixture = TestDir::new();
        let dir = fs::File::open(fixture.path()).unwrap();
        let path = fixture.path().join(".vault.lock");
        let mut lock = super::open_lock_file(&dir).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o7777, 0o600);
        assert!(rustix::io::fcntl_getfd(&lock).unwrap().contains(rustix::io::FdFlags::CLOEXEC));
        let flags = rustix::fs::fcntl_getfl(&lock).unwrap();
        assert!(flags.contains(rustix::fs::OFlags::NONBLOCK));
        assert!(flags.contains(rustix::fs::OFlags::RDWR));
        lock.write_all(b"original").unwrap();
        drop(lock);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        let mut lock = super::open_lock_file(&dir).unwrap();
        let mut bytes = Vec::new();
        lock.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"original");
        lock.seek(SeekFrom::End(0)).unwrap();
        lock.write_all(b"!").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"original!");
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o7777, 0o600);
        drop(lock);
        fs::hard_link(&path, fixture.path().join("hard")).unwrap();
        assert_eq!(super::open_lock_file(&dir).unwrap_err(), "vault: macOS store lock has an unexpected hard link");
        fs::remove_file(fixture.path().join("hard")).unwrap();
        assert!(super::open_lock_file(&dir).is_ok());
        fs::remove_file(&path).unwrap();
        symlink("missing", &path).unwrap();
        assert_eq!(super::open_lock_file(&dir).unwrap_err(), io_error("open macOS store lock", rustix::io::Errno::LOOP));
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert_eq!(super::open_lock_file(&dir).unwrap_err(), io_error("open macOS store lock", rustix::io::Errno::ISDIR));
        fs::remove_dir(&path).unwrap();
        assert!(super::open_lock_file(&dir).is_ok());
    }

    #[test]
    fn private_file_reads_and_repairs_owned_files() {
        use super::read_private_file;
        let fixture = TestDir::new();
        let dir = fs::File::open(fixture.path()).unwrap();
        fs::write(fixture.path().join("value"), b"abcd").unwrap();
        fs::set_permissions(fixture.path().join("value"), fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(read_private_file(&dir, "value", 4).unwrap(), b"abcd");
        assert_eq!(fs::metadata(fixture.path().join("value")).unwrap().permissions().mode() & 0o7777, 0o600);
        assert_eq!(read_private_file(&dir, "value", 3).unwrap_err(), "vault: value exceeds the maximum file size");
        fs::write(fixture.path().join("empty"), b"").unwrap();
        assert_eq!(read_private_file(&dir, "empty", 0).unwrap(), b"");
        assert_eq!(read_private_file(&dir, "missing", 4).unwrap_err(), "vault: missing: not found");
    }

    #[test]
    fn private_file_rejects_links_and_nonregular_files() {
        use super::{io_error, read_private_file};
        let fixture = TestDir::new();
        let dir = fs::File::open(fixture.path()).unwrap();
        fs::write(fixture.path().join("value"), b"yes").unwrap();
        assert_eq!(read_private_file(&dir, "value", 3).unwrap(), b"yes");
        std::os::unix::fs::symlink("value", fixture.path().join("link")).unwrap();
        assert_eq!(read_private_file(&dir, "link", 3).unwrap_err(), io_error("open link", rustix::io::Errno::LOOP));
        fs::hard_link(fixture.path().join("value"), fixture.path().join("hard")).unwrap();
        assert_eq!(read_private_file(&dir, "value", 3).unwrap_err(), "vault: value has an unexpected hard link");
        fs::remove_file(fixture.path().join("hard")).unwrap();
        assert_eq!(read_private_file(&dir, "value", 3).unwrap(), b"yes");
        fs::create_dir(fixture.path().join("directory")).unwrap();
        assert_eq!(read_private_file(&dir, "directory", 3).unwrap_err(), "vault: directory is not a regular file");
    }

    #[test]
    fn identity_input_identity_bytes() {
        use zeroize::Zeroizing;
        const IDENTITY: &str = "AGE-SECRET-KEY-1GQ9778VQXMMJVE8SK7J6VT8UJ4HDQAJUVSFCWCM02D8GEWQ72PVQ2Y5J33";
        let parsed = super::identity_from_bytes(Zeroizing::new(IDENTITY.as_bytes().to_vec())).unwrap();
        assert_eq!(parsed.to_string().expose_secret(), IDENTITY);
        for bytes in [b"malformed".to_vec(), vec![0xff], format!("{IDENTITY}\r").into_bytes(), format!("{IDENTITY}\n").into_bytes(), format!("{IDENTITY}\r\n").into_bytes()] {
            assert_eq!(super::identity_from_bytes(Zeroizing::new(bytes)).err().unwrap(), "vault: Secure Enclave returned an invalid age identity");
        }
    }

    #[test]
    fn identity_input_sidecar_read_and_validation() {
        let fixture = TestDir::new();
        let dir = fs::File::open(fixture.path()).unwrap();
        assert_eq!(super::read_secure_enclave_sidecar(&dir).unwrap_err(), "vault: cannot read Secure Enclave identity: vault: identity.se: not found");
        let path = fixture.path().join(SECURE_ENCLAVE_NAME);
        let sidecar = framed_sidecar();
        fs::write(&path, &sidecar).unwrap();
        assert_eq!(super::read_secure_enclave_sidecar(&dir).unwrap(), sidecar);
        fs::write(&path, b"bad header").unwrap();
        assert_eq!(super::read_secure_enclave_sidecar(&dir).unwrap_err(), "vault: Secure Enclave sidecar is corrupt: unsupported or truncated Secure Enclave sidecar");
    }

    #[test]
    fn bootstrap_domain_publishes_private_recoverable_store_and_refuses_replacement() {
        let fixture = TestDir::new();
        let data = open_data_home(fixture.path(), true).unwrap().unwrap();
        let passphrase = || SecretString::from("disposable passphrase".to_owned());
        let wrap = |key: &[u8], binding: &[u8]| {
            let entries: Vec<_> = fs::read_dir(fixture.path()).unwrap().map(|entry| entry.unwrap().path()).collect();
            let stage = entries.iter().find(|path| path.file_name().unwrap().to_str().unwrap().starts_with(super::INIT_PREFIX)).unwrap();
            let encrypted = fs::read(stage.join(super::IDENTITY_NAME)).unwrap();
            let identity = super::decrypt_identity(&encrypted, passphrase()).unwrap();
            let recipient = fs::read_to_string(stage.join(super::RECIPIENT_NAME)).unwrap();
            assert_eq!(recipient, format!("{}\n", identity.to_public()));
            assert_eq!(key, identity.to_string().expose_secret().as_bytes());
            assert_eq!(binding, format!("dev.joshuarli.vault\0age-x25519\0{}", identity.to_public()).as_bytes());
            assert!(!stage.join(super::SECURE_ENCLAVE_NAME).exists());
            assert!(!stage.join(super::SECRETS_NAME).exists());
            Ok(framed_sidecar())
        };
        super::initialize_store_with(&data, "DUMMY", b"literal disposable value", passphrase(), wrap).unwrap();
        let root = fixture.path().join(STORE_NAME);
        let secrets = root.join(super::SECRETS_NAME);
        let secret = secrets.join("44554d4d59.age");
        let paths = [root.clone(), secrets.clone(), root.join(super::IDENTITY_NAME), root.join(super::RECIPIENT_NAME), root.join(SECURE_ENCLAVE_NAME), secret.clone()];
        for (index, path) in paths.iter().enumerate() {
            let metadata = fs::metadata(path).unwrap();
            assert_eq!(metadata.permissions().mode() & 0o7777, if index < 2 { 0o700 } else { 0o600 });
            assert_eq!(metadata.is_dir(), index < 2);
        }
        let mut names: Vec<_> = fs::read_dir(&root).unwrap().map(|e| e.unwrap().file_name()).collect();
        names.sort();
        assert_eq!(names, ["identity.age", "identity.se", "recipient", "secrets"].map(OsString::from));
        let names: Vec<_> = fs::read_dir(&secrets).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, [OsString::from("44554d4d59.age")]);
        let recovery = fs::read(root.join(super::IDENTITY_NAME)).unwrap();
        let ciphertext = fs::read(&secret).unwrap();
        assert!(recovery.starts_with(b"age-encryption.org/v1\n"));
        assert!(ciphertext.starts_with(b"age-encryption.org/v1\n"));
        assert_eq!(fs::read(root.join(SECURE_ENCLAVE_NAME)).unwrap(), framed_sidecar());
        assert!(super::decrypt_identity(&recovery, SecretString::from("wrong".to_owned())).is_err());
        let identity = super::decrypt_identity(&recovery, passphrase()).unwrap();
        assert_eq!(fs::read_to_string(root.join(super::RECIPIENT_NAME)).unwrap(), format!("{}\n", identity.to_public()));
        assert_eq!(super::decrypt_secret(&identity, &ciphertext).unwrap().as_str(), "literal disposable value");
        let before: Vec<_> = paths[2..].iter().map(|p| fs::read(p).unwrap()).collect();
        let private_key = identity.to_string();
        for bytes in &before {
            assert!(!bytes.windows(b"literal disposable value".len()).any(|window| window == b"literal disposable value"));
            assert!(!bytes.windows(private_key.expose_secret().len()).any(|window| window == private_key.expose_secret().as_bytes()));
        }
        let error = super::initialize_store_with(&data, "DUMMY", b"replacement", passphrase(), wrap).unwrap_err();
        assert!(error.contains("publish initialized macOS store"), "{error}");
        assert_eq!(before, paths[2..].iter().map(|p| fs::read(p).unwrap()).collect::<Vec<_>>());
        assert_eq!(fs::read_dir(fixture.path()).unwrap().count(), 1);
    }

    #[test]
    fn bootstrap_domain_wrap_failure_cleans_stage_and_preserves_error() {
        let fixture = TestDir::new();
        let data = open_data_home(fixture.path(), true).unwrap().unwrap();
        let error = super::initialize_store_with(&data, "DUMMY", b"value", SecretString::from("passphrase".to_owned()), |_, _| {
            Err(super::SecureEnclaveError::Unavailable("fixture refusal".to_owned()))
        }).unwrap_err();
        assert_eq!(error, "vault: Secure Enclave is unavailable: fixture refusal");
        assert_eq!(fs::read_dir(fixture.path()).unwrap().count(), 0);
        let file_path = fixture.path().join("file");
        let file = fs::File::create(file_path).unwrap();
        assert!(initialize_store(&file, "DUMMY", b"value", SecretString::from("passphrase".to_owned())).unwrap_err().contains("create initialization directory"));
    }

    #[test]
    fn new_store_rejects_empty_recovery_passphrase_before_confirmation() {
        let test_dir = TestDir::new();
        let mut calls = 0;
        let error = set_secret_at(test_dir.path(), "TOKEN", b"value", |prompt| {
            assert!(matches!(prompt, super::RecoveryPrompt::Create));
            calls += 1;
            Ok(SecretString::from(String::new()))
        }).unwrap_err();
        assert_eq!(error, "vault: recovery passphrase must not be empty");
        assert_eq!(calls, 1);
        assert!(!test_dir.path().join("vault").exists());
    }

    #[test]
    fn application_support_path_uses_xdg_or_macos_default() {
        let cases = [
            (
                "absolute XDG path",
                Some(OsString::from("/custom/data")),
                Some(OsString::from("/home/user")),
                Ok(PathBuf::from("/custom/data")),
            ),
            (
                "relative XDG falls back",
                Some(OsString::from("relative")),
                Some(OsString::from("/home/user")),
                Ok(PathBuf::from("/home/user/Library/Application Support")),
            ),
            (
                "absent XDG falls back",
                None,
                Some(OsString::from("/home/user")),
                Ok(PathBuf::from("/home/user/Library/Application Support")),
            ),
            (
                "empty XDG falls back",
                Some(OsString::new()),
                Some(OsString::from("/home/user")),
                Ok(PathBuf::from("/home/user/Library/Application Support")),
            ),
            (
                "missing HOME errors when XDG is absent",
                None,
                None,
                Err("vault: HOME is not set and XDG_DATA_HOME is not absolute".to_owned()),
            ),
            (
                "missing HOME errors when XDG is relative",
                Some(OsString::from("relative")),
                None,
                Err("vault: HOME is not set and XDG_DATA_HOME is not absolute".to_owned()),
            ),
            (
                "relative HOME keeps existing error",
                None,
                Some(OsString::from("relative-home")),
                Err("vault: HOME must be an absolute path".to_owned()),
            ),
        ];
        for (label, xdg, home, expected) in cases {
            assert_eq!(data_home_from(xdg, home), expected, "{label}");
        }

        use std::os::unix::ffi::OsStringExt;
        let xdg = OsString::from_vec(b"/custom/\xffdata".to_vec());
        assert_eq!(
            data_home_from(Some(xdg.clone()), Some(OsString::from("/home/user"))),
            Ok(PathBuf::from(xdg))
        );
    }

    #[test]
    fn secret_name_filename_encoding_is_canonical_and_path_safe() {
        for (name, filename) in [
            ("TOKEN", "544f4b454e.age"),
            ("one.two", "6f6e652e74776f.age"),
            ("slash/name", "736c6173682f6e616d65.age"),
            ("é", "c3a9.age"),
            ("~", "7e.age"),
        ] {
            assert_eq!(secret_filename(name).unwrap(), filename, "encode {name:?}");
            assert_eq!(decode_secret_filename(filename).as_deref(), Some(name), "decode {filename:?}");
        }
        for filename in [".age", "0.age", "00.age", "ff.age", "c3.age", "gg.age", "4G.age", "4f.AGE", "4f.agex", "4F.age", "4f", "4f.age.age"] {
            assert_eq!(decode_secret_filename(filename), None, "reject {filename:?}");
        }
        for name in ["", "a\0b"] {
            assert!(validate_store_name(name).is_err(), "reject {name:?}");
            assert!(secret_filename(name).is_err(), "reject {name:?}");
        }
        let limit = "é".repeat(62) + "x";
        let over = "é".repeat(63);
        let encoded_limit = "c3a9".repeat(62) + "78.age";
        let encoded_over = "c3a9".repeat(63) + ".age";
        assert!(validate_store_name(&limit).is_ok());
        assert!(validate_store_name(&over).is_err());
        assert_eq!(secret_filename(&limit).unwrap(), encoded_limit);
        assert!(secret_filename(&over).is_err());
        assert_eq!(decode_secret_filename(&encoded_limit).as_deref(), Some(limit.as_str()));
        assert_eq!(decode_secret_filename(&encoded_over), None);
    }

    #[test]
    fn failed_initialization_cleanup_preserves_unrelated_prefixed_directories() {
        let test_dir = TestDir::new();
        let data = open_data_home(test_dir.path(), false).unwrap().unwrap();
        let unrelated = test_dir.path().join(".vault-init-unrelated");
        fs::create_dir(&unrelated).unwrap();
        fs::write(unrelated.join("sentinel"), b"preserve").unwrap();
        let (stage_name, stage) = create_staging_directory(&data).unwrap();
        drop(stage);

        assert_eq!(cleanup_failure(&data, &stage_name, "failed operation".to_owned()), "failed operation");
        assert_eq!(fs::read(unrelated.join("sentinel")).unwrap(), b"preserve");
    }

    #[test]
    fn application_support_rejects_symlink_components_and_writable_directories() {
        let test_dir = TestDir::new();
        let target = test_dir.path().join("target");
        fs::create_dir(&target).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(PRIVATE_DIRECTORY_MODE)).unwrap();
        let link = test_dir.path().join("linked");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(open_data_home(&link, false).is_err());

        fs::set_permissions(test_dir.path(), fs::Permissions::from_mode(0o777)).unwrap();
        assert!(open_data_home(test_dir.path(), false).is_err());
    }

    #[test]
    #[ignore = "requires Secure Enclave hardware and interactive device-owner authentication"]
    fn secure_enclave_store_roundtrips_age_secret_from_private_files() {
        let test_dir = TestDir::new();
        let sidecar_path = test_dir.path().join(STORE_NAME).join(SECURE_ENCLAVE_NAME);
        let data = open_data_home(test_dir.path(), true).unwrap().unwrap();
        initialize_store(
            &data,
            "DUMMY",
            b"disposable file-backed Secure Enclave value",
            SecretString::from("disposable recovery passphrase".to_owned()),
        )
        .unwrap();
        drop(data);
        let old_sidecar = fs::read(&sidecar_path).unwrap();
        assert!(recover_at(test_dir.path(), |_| {
            Ok(SecretString::from("incorrect recovery passphrase".to_owned()))
        })
        .is_err());
        assert_eq!(fs::read(&sidecar_path).unwrap(), old_sidecar);
        recover_at(test_dir.path(), |_| {
            Ok(SecretString::from("disposable recovery passphrase".to_owned()))
        })
        .unwrap();
        let new_sidecar = fs::read(&sidecar_path).unwrap();
        assert_ne!(new_sidecar, old_sidecar);
        let data = open_data_home(test_dir.path(), false).unwrap().unwrap();
        let store = open_store(&data).unwrap().unwrap();
        let values = read_age_values(&store, &["DUMMY"], None, &mut |_| Ok(())).unwrap();
        assert_eq!(values[0].as_str(), "disposable file-backed Secure Enclave value");
    }

    #[test]
    fn recovery_identity_must_exist_and_have_a_valid_age_header() {
        let test_dir = TestDir::new();
        let data = open_data_home(test_dir.path(), false).unwrap().unwrap();
        assert!(validate_recovery_identity(&data).is_err());

        fs::write(test_dir.path().join("identity.age"), b"invalid").unwrap();
        assert!(validate_recovery_identity(&data).is_err());
    }

    #[test]
    fn set_refuses_to_write_when_recovery_identity_is_missing_or_malformed() {
        for recovery_identity in [None, Some(&b"invalid"[..])] {
            let test_dir = TestDir::new();
            let store = test_dir.path().join(STORE_NAME);
            let secrets = store.join("secrets");
            fs::create_dir(&store).unwrap();
            fs::create_dir(&secrets).unwrap();
            let recipient = age::x25519::Identity::generate().to_public();
            fs::write(store.join("recipient"), format!("{recipient}\n")).unwrap();
            if let Some(identity) = recovery_identity {
                fs::write(store.join("identity.age"), identity).unwrap();
            }

            let error = set_secret_at(test_dir.path(), "NEW", b"value", |_| {
                panic!("an existing store never prompts to replace its recovery identity")
            })
            .unwrap_err();
            assert!(error.contains("recovery identity") || error.contains("encrypted identity is malformed"));
            assert!(!secrets.join(secret_filename("NEW").unwrap()).exists());
        }
    }

    fn framed_sidecar() -> Vec<u8> {
        let key_len: u32 = 1;
        let ephemeral_len: u32 = 65;
        let sealed_len: u32 = 28;
        let mut sidecar = b"VLTSE\x01".to_vec();
        for length in [key_len, ephemeral_len, sealed_len] {
            sidecar.extend(length.to_be_bytes());
        }
        sidecar.resize(sidecar.len() + (key_len + ephemeral_len + sealed_len) as usize, 0);
        sidecar
    }

    #[test]
    fn set_secret_uses_a_matching_cache_without_secure_enclave_unwrap() {
        let test_dir = TestDir::new();
        let socket = cache_socket_path(test_dir.path()).expect("test store cache socket path must fit");
        let store = test_dir.path().join(STORE_NAME);
        let secrets = store.join("secrets");
        fs::create_dir(&store).unwrap();
        fs::create_dir(&secrets).unwrap();
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public();
        let private_key = identity.to_string();
        let private_key_text = private_key.expose_secret().to_owned();
        let mut recovery_bytes = private_key.expose_secret().as_bytes().to_vec();
        recovery_bytes.push(b'\n');
        let encrypted_identity = crate::store::encrypt_identity(
            &recovery_bytes,
            SecretString::from("disposable recovery passphrase".to_owned()),
        )
        .unwrap();
        let sidecar = framed_sidecar();
        super::validate_sidecar(&sidecar).unwrap();
        fs::write(store.join("recipient"), format!("{recipient}\n")).unwrap();
        fs::write(store.join("identity.age"), encrypted_identity).unwrap();
        fs::write(store.join(SECURE_ENCLAVE_NAME), sidecar).unwrap();

        let recipient_text = recipient.to_string();
        let connect = socket.clone();
        std::thread::spawn(move || {
            serve_cache(
                &connect,
                recipient_text,
                identity,
                std::time::Duration::from_secs(30),
            )
            .unwrap();
        });
        wait_for_daemon(&socket);
        assert!(fetch_cached_identity(&socket, &recipient).unwrap().is_some());

        let write = set_secret_at(test_dir.path(), "TOKEN", b"from-cache", |_| {
            panic!("a warm matching cache does not ask for the recovery passphrase")
        });
        let _ = clear_identity_cache_at(&socket);
        write.unwrap();

        let ciphertext = fs::read(secrets.join(secret_filename("TOKEN").unwrap())).unwrap();
        let restored = age::x25519::Identity::from_str(&private_key_text).unwrap();
        assert_eq!(age::decrypt(&restored, &ciphertext).unwrap(), b"from-cache");
    }

    #[test]
    fn set_secret_does_not_publish_a_planted_recipient() {
        let test_dir = TestDir::new();
        let store = test_dir.path().join(STORE_NAME);
        let secrets = store.join("secrets");
        fs::create_dir(&store).unwrap();
        fs::create_dir(&secrets).unwrap();
        let planted = age::x25519::Identity::generate();
        let recipient_text = format!("{}\n", planted.to_public());
        let sidecar = framed_sidecar();
        super::validate_sidecar(&sidecar).unwrap();
        let encrypted_identity = crate::store::encrypt_identity(
            b"not-the-planted-identity\n",
            SecretString::from("disposable recovery passphrase".to_owned()),
        )
        .unwrap();
        fs::write(store.join("recipient"), &recipient_text).unwrap();
        fs::write(store.join("identity.age"), encrypted_identity).unwrap();
        fs::write(store.join(SECURE_ENCLAVE_NAME), sidecar).unwrap();
        let previous = secrets.join(secret_filename("TOKEN").unwrap());
        fs::write(&previous, b"previous").unwrap();

        let error = set_secret_at(test_dir.path(), "NEW", b"value", |_| {
            panic!("an existing store does not ask for a recovery passphrase")
        })
        .unwrap_err();
        assert!(error.contains("Secure Enclave"));
        assert!(!secrets.join(secret_filename("NEW").unwrap()).exists());
        assert_eq!(fs::read(&previous).unwrap(), b"previous");
        assert_eq!(fs::read(store.join("recipient")).unwrap(), recipient_text.as_bytes());
    }

    fn wait_for_daemon(socket: &std::path::Path) {
        for _ in 0..200 {
            if std::os::unix::net::UnixStream::connect(socket).is_ok() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("identity cache daemon did not bind {}", socket.display());
    }

    #[test]
    fn identity_cache_serves_matching_recipients_until_lock() {
        let test_dir = TestDir::new();
        let socket = test_dir.path().join("cache.sock");
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public();
        let recipient_text = recipient.to_string();
        let connect = socket.clone();
        std::thread::spawn(move || {
            serve_cache(&connect, recipient_text, identity, std::time::Duration::from_secs(10)).unwrap();
        });
        wait_for_daemon(&socket);

        let hit = fetch_cached_identity(&socket, &recipient).unwrap();
        assert!(hit.is_some());

        let other = age::x25519::Identity::generate().to_public();
        assert!(fetch_cached_identity(&socket, &other).unwrap().is_none());

        let replacement = age::x25519::Identity::generate();
        let replacement_recipient = replacement.to_public();
        store_cached_identity(&socket, &replacement_recipient, &replacement).unwrap();
        assert!(fetch_cached_identity(&socket, &recipient).unwrap().is_none());
        let hit = fetch_cached_identity(&socket, &replacement_recipient).unwrap().unwrap();
        assert_eq!(hit.to_public().to_string(), replacement_recipient.to_string());

        assert!(matches!(
            clear_identity_cache_at(&socket).unwrap(),
            CacheClearResult::Cleared
        ));
        assert!(!socket.exists());
        assert!(matches!(
            clear_identity_cache_at(&socket).unwrap(),
            CacheClearResult::AlreadyClear
        ));
    }

    #[test]
    fn identity_cache_expires_after_inactivity() {
        let test_dir = TestDir::new();
        let socket = test_dir.path().join("cache.sock");
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public();
        let recipient_text = recipient.to_string();
        let connect = socket.clone();
        std::thread::spawn(move || {
            serve_cache(
                &connect,
                recipient_text,
                identity,
                std::time::Duration::from_millis(100),
            )
            .unwrap();
        });
        wait_for_daemon(&socket);
        assert!(fetch_cached_identity(&socket, &recipient).unwrap().is_some());

        for _ in 0..200 {
            if !socket.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(!socket.exists());
        assert!(fetch_cached_identity(&socket, &recipient).unwrap().is_none());
    }

    #[test]
    fn stale_cache_socket_is_removed_without_prompting() {
        let test_dir = TestDir::new();
        let socket = test_dir.path().join("cache.sock");
        let recipient = age::x25519::Identity::generate().to_public();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("macos::tests::create_stale_cache_socket")
            .env("VAULT_TEST_STALE_CACHE_SOCKET", &socket)
            .status()
            .unwrap();
        assert!(status.success());
        assert!(socket.exists());
        assert!(fetch_cached_identity(&socket, &recipient).unwrap().is_none());
        assert!(!socket.exists());
        assert!(matches!(
            clear_identity_cache_at(&socket).unwrap(),
            CacheClearResult::AlreadyClear
        ));
    }

    #[test]
    fn create_stale_cache_socket() {
        if let Some(socket) = std::env::var_os("VAULT_TEST_STALE_CACHE_SOCKET") {
            let _listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
        }
    }

    struct TestCacheDaemon<T> {
        socket: PathBuf,
        thread: Option<std::thread::JoinHandle<T>>,
    }

    impl<T> TestCacheDaemon<T> {
        fn finish(mut self) -> T {
            self.thread.take().unwrap().join().unwrap()
        }
    }

    impl<T> Drop for TestCacheDaemon<T> {
        fn drop(&mut self) {
            let Some(thread) = self.thread.take() else {
                return;
            };
            let _ = clear_identity_cache_at(&self.socket);
            let joined = thread.join();
            if !std::thread::panicking() {
                assert!(joined.is_ok(), "test identity cache daemon at {} panicked", self.socket.display());
            }
        }
    }

    fn serve_test_cache(
        socket: &std::path::Path,
        identity: &age::x25519::Identity,
        ttl: std::time::Duration,
    ) -> TestCacheDaemon<()> {
        let connect = socket.to_path_buf();
        let recipient_text = identity.to_public().to_string();
        let identity = age::x25519::Identity::from_str(identity.to_string().expose_secret()).unwrap();
        let thread = std::thread::spawn(move || {
            serve_cache(&connect, recipient_text, identity, ttl).unwrap();
        });
        let daemon = TestCacheDaemon { socket: socket.to_path_buf(), thread: Some(thread) };
        wait_for_daemon(socket);
        daemon
    }

    fn wait_until_socket_is_removed(socket: &std::path::Path, limit: std::time::Duration) {
        let started = std::time::Instant::now();
        while socket.exists() {
            assert!(started.elapsed() < limit, "identity cache daemon kept {} past {limit:?}", socket.display());
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
    }

    #[test]
    fn cache_policy_expiry_follows_the_idle_ttl_or_the_lease_deadline() {
        use std::time::{Duration, Instant};
        let ttl = Duration::from_secs(15 * 60);
        let start = Instant::now();
        let wall = UtcTime::from_unix_seconds(1_797_271_200);

        let idle = CachePolicy::Idle { last_use: start };
        assert!(!idle.expired(ttl, start + ttl - Duration::from_millis(1), Some(wall)));
        assert!(idle.expired(ttl, start + ttl, Some(wall)));
        assert!(!idle.after_use(start + ttl - Duration::from_millis(1)).expired(ttl, start + ttl, Some(wall)));
        assert_eq!(
            idle.expiry(ttl, start + Duration::from_secs(5 * 60), wall),
            CacheExpiry::Idle { expires_at: wall.plus(Duration::from_secs(10 * 60)) }
        );

        let deadline = wall.lease_deadline(LeaseDuration::parse("8h").unwrap());
        let lease = CachePolicy::Lease { deadline };
        let long_after_idle_ttl = start + Duration::from_secs(8 * 60 * 60);
        let before_deadline = UtcTime::from_unix_seconds(deadline.unix_seconds() - 1);
        assert!(!lease.expired(ttl, long_after_idle_ttl, Some(before_deadline)));
        assert!(lease.expired(ttl, start, Some(deadline)));
        assert!(lease.expired(ttl, start, None), "an unreadable clock must end a lease");
        assert_eq!(lease.after_use(long_after_idle_ttl), lease);
        assert_eq!(lease.expiry(ttl, long_after_idle_ttl, wall), CacheExpiry::Lease { deadline });
    }

    #[test]
    fn cache_requests_parse_only_the_versioned_protocol_and_lock() {
        assert_eq!(parse_cache_request(b"lock"), CacheRequest::Lock);
        assert_eq!(parse_cache_request(b"v2 get age1r"), CacheRequest::Get { recipient: b"age1r" });
        assert_eq!(
            parse_cache_request(b"v2 put age1r AGE-SECRET"),
            CacheRequest::Put { recipient: b"age1r", identity: b"AGE-SECRET" }
        );
        assert_eq!(
            parse_cache_request(b"v2 lease 3600 age1r AGE-SECRET"),
            CacheRequest::Lease { seconds: b"3600", recipient: b"age1r", identity: b"AGE-SECRET" }
        );
        assert_eq!(parse_cache_request(b"v2 status age1r"), CacheRequest::Status { recipient: b"age1r" });
        for line in [b"get age1r".as_slice(), b"put age1r AGE-SECRET", b"v3 get age1r", b"v2get age1r", b"", b"LOCK", b"lock now"] {
            assert_eq!(parse_cache_request(line), CacheRequest::Unknown, "{:?}", String::from_utf8_lossy(line));
        }
        for line in [b"v2 get".as_slice(), b"v2 get a b", b"v2 lease 60 age1r", b"v2 status", b"v2 ", b"v2 unlock age1r"] {
            assert_eq!(parse_cache_request(line), CacheRequest::Malformed, "{:?}", String::from_utf8_lossy(line));
        }
    }

    #[test]
    fn cache_daemon_rejects_out_of_range_leases_and_mismatched_identities_without_changing_its_policy() {
        use std::io::Write;
        let test_dir = TestDir::new();
        let socket = test_dir.path().join("cache.sock");
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public();
        let secret = identity.to_string();
        let _daemon = serve_test_cache(&socket, &identity, std::time::Duration::from_secs(30));
        let send = |line: String| {
            let mut stream = std::os::unix::net::UnixStream::connect(&socket).unwrap();
            stream.write_all(format!("{line}\n").as_bytes()).unwrap();
            read_cache_line(&mut stream).unwrap().to_vec()
        };
        let over_maximum = (crate::cache::MAX_LEASE.as_secs() + 1).to_string();
        for seconds in ["0", over_maximum.as_str(), "18446744073709551616", "1h", "+60", "-1", ""] {
            let reply = send(format!("v2 lease {seconds} {recipient} {}", secret.expose_secret()));
            assert_eq!(reply, b"err invalid lease", "{seconds:?}");
        }
        let other = age::x25519::Identity::generate();
        let reply = send(format!("v2 lease 3600 {recipient} {}", other.to_string().expose_secret()));
        assert_eq!(reply, b"err invalid identity");
        assert!(
            matches!(query_cache_state(&socket, &recipient).unwrap(), CacheState::Unlocked(CacheExpiry::Idle { .. })),
            "a rejected lease must leave the idle cache in place"
        );
        let maximum = crate::cache::MAX_LEASE.as_secs();
        assert!(send(format!("v2 lease {maximum} {recipient} {}", secret.expose_secret())).starts_with(b"ok "));
        assert!(matches!(query_cache_state(&socket, &recipient).unwrap(), CacheState::Unlocked(CacheExpiry::Lease { .. })));
    }

    #[test]
    fn identity_cache_lease_outlives_idle_expiry_and_ends_at_its_deadline() {
        let test_dir = TestDir::new();
        let socket = test_dir.path().join("cache.sock");
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public();
        let idle_ttl = std::time::Duration::from_millis(200);
        let _daemon = serve_test_cache(&socket, &identity, idle_ttl);

        let deadline = request_lease(&socket, &recipient, &identity, LeaseDuration::from_secs(3).unwrap())
            .unwrap()
            .expect("a running daemon accepts a lease");
        let leased = CacheState::Unlocked(CacheExpiry::Lease { deadline });
        assert_eq!(query_cache_state(&socket, &recipient).unwrap(), leased);

        std::thread::sleep(idle_ttl * 3);
        assert!(fetch_cached_identity(&socket, &recipient).unwrap().is_some(), "a lease must survive the idle TTL");
        assert_eq!(query_cache_state(&socket, &recipient).unwrap(), leased, "a read must not move the deadline");

        wait_until_socket_is_removed(&socket, std::time::Duration::from_secs(10));
        assert!(UtcTime::now().unwrap() >= deadline, "the lease ended before its deadline");
        assert!(fetch_cached_identity(&socket, &recipient).unwrap().is_none());
        assert_eq!(query_cache_state(&socket, &recipient).unwrap(), CacheState::Locked);
    }

    #[test]
    fn unlock_replaces_the_lease_deadline_and_lock_revokes_it() {
        let test_dir = TestDir::new();
        let socket = test_dir.path().join("cache.sock");
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public();
        let _daemon = serve_test_cache(&socket, &identity, std::time::Duration::from_secs(30));
        let lease = |text: &str| {
            request_lease(&socket, &recipient, &identity, LeaseDuration::parse(text).unwrap())
                .unwrap()
                .expect("a running daemon accepts a lease")
        };

        let before = UtcTime::now().unwrap().unix_seconds();
        let one_hour = lease("1h");
        assert!((before + 3_600..=before + 3_601).contains(&one_hour.unix_seconds()), "{one_hour}");
        let two_hours = lease("2h");
        assert!(two_hours > one_hour);
        assert_eq!(query_cache_state(&socket, &recipient).unwrap(), CacheState::Unlocked(CacheExpiry::Lease { deadline: two_hours }));
        let half_hour = lease("30m");
        assert!(half_hour < one_hour);
        let shortened = CacheState::Unlocked(CacheExpiry::Lease { deadline: half_hour });
        assert_eq!(query_cache_state(&socket, &recipient).unwrap(), shortened);

        store_cached_identity(&socket, &recipient, &identity).unwrap();
        assert_eq!(query_cache_state(&socket, &recipient).unwrap(), shortened, "storing after a read keeps the lease");

        assert_eq!(clear_identity_cache_at(&socket).unwrap(), CacheClearResult::Cleared);
        assert!(!socket.exists());
        assert_eq!(query_cache_state(&socket, &recipient).unwrap(), CacheState::Locked);
        assert!(fetch_cached_identity(&socket, &recipient).unwrap().is_none());
    }

    #[test]
    fn cache_status_reports_each_state_and_does_not_extend_idle_expiry() {
        let test_dir = TestDir::new();
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public();

        let absent = test_dir.path().join("absent.sock");
        assert_eq!(query_cache_state(&absent, &recipient).unwrap(), CacheState::Locked);
        assert!(!absent.exists(), "status must not start a daemon");

        let long_lived = test_dir.path().join("idle.sock");
        let ttl = std::time::Duration::from_secs(15 * 60);
        let _long_lived_daemon = serve_test_cache(&long_lived, &identity, ttl);
        let before = UtcTime::now().unwrap();
        match query_cache_state(&long_lived, &recipient).unwrap() {
            CacheState::Unlocked(CacheExpiry::Idle { expires_at }) => {
                assert!(expires_at <= before.plus(ttl) && expires_at >= before.plus(ttl - std::time::Duration::from_secs(5)), "{expires_at}");
            }
            other => panic!("expected an idle cache, got {other}"),
        }
        let other = age::x25519::Identity::generate().to_public();
        assert_eq!(query_cache_state(&long_lived, &other).unwrap(), CacheState::Locked);
        assert_eq!(clear_identity_cache_at(&long_lived).unwrap(), CacheClearResult::Cleared);

        let short_lived = test_dir.path().join("short.sock");
        let _short_lived_daemon = serve_test_cache(&short_lived, &identity, std::time::Duration::from_millis(300));
        let started = std::time::Instant::now();
        while query_cache_state(&short_lived, &recipient).unwrap() != CacheState::Locked {
            assert!(started.elapsed() < std::time::Duration::from_secs(5), "status queries kept an idle cache alive");
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        wait_until_socket_is_removed(&short_lived, std::time::Duration::from_secs(5));
    }

    fn serve_legacy_cache(
        socket: &std::path::Path,
        identity: &age::x25519::Identity,
    ) -> TestCacheDaemon<Vec<Vec<u8>>> {
        use std::io::Write;
        let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
        let owner = socket.to_path_buf();
        let socket = socket.to_path_buf();
        let recipient = identity.to_public().to_string();
        let secret = identity.to_string().expose_secret().to_owned();
        let thread = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let line = read_cache_line(&mut stream).unwrap();
                requests.push(line.to_vec());
                if line.as_slice() == b"lock" {
                    fs::remove_file(&socket).unwrap();
                    stream.write_all(b"ok\n").unwrap();
                    return requests;
                }
                let reply = match line.strip_prefix(b"get ") {
                    Some(want) if want == recipient.as_bytes() => format!("ok {secret}\n").into_bytes(),
                    Some(_) => b"miss\n".to_vec(),
                    None if line.starts_with(b"put ") => b"ok\n".to_vec(),
                    None => b"err unknown request\n".to_vec(),
                };
                stream.write_all(&reply).unwrap();
            }
            requests
        });
        TestCacheDaemon { socket: owner, thread: Some(thread) }
    }

    #[test]
    fn daemon_without_protocol_v2_is_stopped_instead_of_misread() {
        use std::io::Write;
        assert_eq!(UNKNOWN_REQUEST_REPLY, b"err unknown request");
        let test_dir = TestDir::new();
        let socket = test_dir.path().join("cache.sock");
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public();
        let lease = LeaseDuration::parse("8h").unwrap();

        let legacy = serve_legacy_cache(&socket, &identity);
        assert_eq!(query_cache_state(&socket, &recipient).unwrap(), CacheState::Locked);
        assert_eq!(legacy.finish(), [format!("v2 status {recipient}").into_bytes(), b"lock".to_vec()]);
        assert!(!socket.exists());

        let legacy = serve_legacy_cache(&socket, &identity);
        assert!(fetch_cached_identity(&socket, &recipient).unwrap().is_none());
        assert_eq!(legacy.finish().last().unwrap(), b"lock");

        let legacy = serve_legacy_cache(&socket, &identity);
        assert_eq!(request_lease(&socket, &recipient, &identity, lease).unwrap(), None);
        assert_eq!(legacy.finish().last().unwrap(), b"lock");

        let legacy = serve_legacy_cache(&socket, &identity);
        assert!(matches!(put_cached_identity(&socket, &recipient, &identity).unwrap(), PutOutcome::NoDaemon));
        assert_eq!(legacy.finish().last().unwrap(), b"lock");

        let legacy = serve_legacy_cache(&socket, &identity);
        assert_eq!(clear_identity_cache_at(&socket).unwrap(), CacheClearResult::Cleared);
        assert_eq!(legacy.finish(), [b"lock".to_vec()]);

        let _daemon = serve_test_cache(&socket, &identity, std::time::Duration::from_secs(30));
        let mut legacy_client = std::os::unix::net::UnixStream::connect(&socket).unwrap();
        legacy_client.write_all(format!("get {recipient}\n").as_bytes()).unwrap();
        assert_eq!(read_cache_line(&mut legacy_client).unwrap().as_slice(), UNKNOWN_REQUEST_REPLY);
        assert!(fetch_cached_identity(&socket, &recipient).unwrap().is_some(), "an unknown request must not stop a v2 daemon");
        assert_eq!(clear_identity_cache_at(&socket).unwrap(), CacheClearResult::Cleared);
    }

    #[test]
    fn cache_socket_path_rejects_overlong_store_paths() {
        assert!(cache_socket_path(std::path::Path::new("/tmp")).is_some());
        let long = PathBuf::from("/tmp").join("x".repeat(200));
        assert!(cache_socket_path(&long).is_none());
    }

}

