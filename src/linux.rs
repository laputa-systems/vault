use age::secrecy::{ExposeSecret, SecretString};
use crate::lease_cache;
use crate::cache::{CacheExpiry, CacheState, LeaseDuration, UtcTime};
use crate::store::{
    MAX_IDENTITY_CIPHERTEXT, MAX_IDENTITY_PLAINTEXT, MAX_RECIPIENT_BYTES,
    MAX_SECRET_CIPHERTEXT, MAX_SECRET_BYTES,
    decrypt_identity, decrypt_secret, encrypt_identity, encrypt_secret, parse_recipient,
    validate_identity_recipient, validate_name,
};
use rustix::fs::{
    AtFlags, CWD, Dir, FileType, FlockOperation, Mode, OFlags, RenameFlags, fchmod, flock,
    fsync, fstat, mkdirat, openat, renameat_with, statat, unlinkat,
};
use rustix::io::Errno;
use std::ffi::{CString, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use zeroize::Zeroizing;

const STORE_NAME: &str = "vault";
const SECRETS_NAME: &str = "secrets";
const IDENTITY_NAME: &str = "identity.age";
const RECIPIENT_NAME: &str = "recipient";
const INIT_PREFIX: &str = ".vault-init-";
const TEMP_PREFIX: &str = ".tmp-";
const PRIVATE_FILE_MODE: u32 = 0o600;
const PRIVATE_DIRECTORY_MODE: u32 = 0o700;
const IDENTITY_CACHE_TTL: Duration = Duration::from_secs(15 * 60);
const IDLE_CACHE_KEY: &std::ffi::CStr = c"identity";
const LEASE_CACHE_KEY: &std::ffi::CStr = c"lease";
const USER_SESSION_KEYRING: libc::c_int = -5;
const KEYCTL_SETPERM: libc::c_long = 5;
const KEYCTL_UNLINK: libc::c_long = 9;
const KEYCTL_SEARCH: libc::c_long = 10;
const KEYCTL_READ: libc::c_long = 11;
const KEYCTL_SET_TIMEOUT: libc::c_long = 15;
#[cfg(test)]
const KEYCTL_DESCRIBE: libc::c_long = 6;
const KEY_POS_READ: libc::c_uint = 0x0200_0000;
const KEY_POS_VIEW: libc::c_uint = 0x0100_0000;
const KEY_POS_WRITE: libc::c_uint = 0x0400_0000;
const KEY_POS_SEARCH: libc::c_uint = 0x0800_0000;
const KEY_POS_SETATTR: libc::c_uint = 0x2000_0000;
const CACHE_KEY_POSSESSOR_PERMISSIONS: libc::c_uint =
    KEY_POS_VIEW | KEY_POS_READ | KEY_POS_WRITE | KEY_POS_SEARCH | KEY_POS_SETATTR;
const CACHE_KEYRING_POSSESSOR_PERMISSIONS: libc::c_uint =
    KEY_POS_VIEW | KEY_POS_WRITE | KEY_POS_SEARCH | KEY_POS_SETATTR;

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

pub(crate) enum PassphrasePrompt {
    Create,
    Confirm,
    Unlock,
}

impl PassphrasePrompt {
    pub(crate) fn prompt(&self) -> &'static str {
        match self {
            Self::Create => "Create master passphrase: ",
            Self::Confirm => "Confirm master passphrase: ",
            Self::Unlock => "Master passphrase: ",
        }
    }
}

struct Store {
    root: File,
    secrets: File,
}

pub(crate) enum CacheClearResult {
    Cleared,
    AlreadyClear,
}

pub(crate) fn set_secret(
    name: &str,
    value: &[u8],
    mut prompt: impl FnMut(PassphrasePrompt) -> Result<SecretString, String>,
) -> Result<(), String> {
    let data_home = data_home()?;
    set_secret_at(&data_home, name, value, &mut prompt)
}

pub(crate) fn get_secret(
    name: &str,
    prompt: impl FnOnce(PassphrasePrompt) -> Result<SecretString, String>,
    cache_warning: impl FnMut(&str) -> io::Result<()>,
) -> Result<String, String> {
    let mut values = get_secrets(&[name], prompt, cache_warning)?;
    Ok(values.remove(0))
}

pub(crate) fn get_secrets(
    names: &[&str],
    prompt: impl FnOnce(PassphrasePrompt) -> Result<SecretString, String>,
    cache_warning: impl FnMut(&str) -> io::Result<()>,
) -> Result<Vec<String>, String> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    for name in names {
        validate_name(name)?;
    }
    let data_home = data_home()?;
    get_secrets_at_with_warning(&data_home, names, prompt, cache_warning)
}

pub(crate) fn delete_secret(name: &str) -> Result<(), String> {
    validate_name(name)?;
    let data_home = data_home()?;
    delete_secret_at(&data_home, name)
}

pub(crate) fn list_secrets() -> Result<Vec<String>, String> {
    let data_home = data_home()?;
    list_secrets_at(&data_home)
}

pub(crate) fn purge_secrets() -> Result<usize, String> {
    let data_home = data_home()?;
    purge_secrets_at(&data_home)
}

pub(crate) fn unlock_for(
    lease: LeaseDuration,
    prompt: impl FnOnce(PassphrasePrompt) -> Result<SecretString, String>,
) -> Result<UtcTime, String> {
    let data_home = data_home()?;
    unlock_at(&data_home, lease, prompt)
}

pub(crate) fn identity_cache_state() -> Result<CacheState, String> {
    let data_home = data_home()?;
    identity_cache_state_at(&data_home)
}

pub(crate) fn clear_identity_cache() -> Result<CacheClearResult, String> {
    let data_home = data_home()?;
    let data = open_data_home(&data_home, false)?
        .ok_or_else(|| "vault: Linux store is not initialized".to_owned())?;
    let store = open_store(&data)?
        .ok_or_else(|| "vault: Linux store is not initialized".to_owned())?;
    drop(store);
    remove_cached_identity(&data)
        .map_err(|source| io_error("clear Linux identity cache", source))
}

fn data_home() -> Result<PathBuf, String> {
    data_home_from(std::env::var_os("XDG_DATA_HOME"), std::env::var_os("HOME"))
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
    Ok(home.join(".local/share"))
}

fn set_secret_at(
    data_home: &Path,
    name: &str,
    value: &[u8],
    prompt: &mut impl FnMut(PassphrasePrompt) -> Result<SecretString, String>,
) -> Result<(), String> {
    validate_name(name)?;
    if value.len() > MAX_SECRET_BYTES {
        return Err(format!("vault: {name}: secret exceeds the {} MiB limit", MAX_SECRET_BYTES / (1024 * 1024)));
    }
    let data = open_data_home(data_home, true)?.expect("data home was created");
    flock(&data, FlockOperation::LockExclusive)
        .map_err(|source| io_error("lock Linux store", source))?;

    if let Some(store) = open_store(&data)? {
        let recipient = validate_store_for_write(&store)?;
        let identity = identity_for_existing_write(&data, &store, &recipient, prompt)?;
        let public_key = identity.to_public();
        let ciphertext = encrypt_secret(&public_key, value)
            .map_err(|_| format!("vault: {name}: encryption failed"))?;
        if ciphertext.len() > MAX_SECRET_CIPHERTEXT {
            return Err(format!("vault: {name}: encrypted secret exceeds the storage limit"));
        }
        lease_cache::lock(&lease_cache::socket(data_home), &[name])?;
        return atomic_write(&store.secrets, &secret_filename(name), &ciphertext);
    }

    let passphrase = prompt(PassphrasePrompt::Create)?;
    if passphrase.expose_secret().is_empty() {
        return Err("vault: master passphrase must not be empty".to_owned());
    }
    let confirmation = prompt(PassphrasePrompt::Confirm)?;
    if passphrase.expose_secret() != confirmation.expose_secret() {
        return Err("vault: master passphrases do not match".to_owned());
    }
    initialize_store(&data, name, value, passphrase)
}

#[cfg(test)]
fn get_secrets_at(
    data_home: &Path,
    names: &[&str],
    prompt: impl FnOnce(PassphrasePrompt) -> Result<SecretString, String>,
) -> Result<Vec<String>, String> {
    get_secrets_at_with_warning(data_home, names, prompt, |_| Ok(()))
}

fn get_secrets_at_with_warning(
    data_home: &Path,
    names: &[&str],
    prompt: impl FnOnce(PassphrasePrompt) -> Result<SecretString, String>,
    mut cache_warning: impl FnMut(&str) -> io::Result<()>,
) -> Result<Vec<String>, String> {
    let data = open_data_home(data_home, false)?
        .ok_or_else(|| "vault: Linux store is not initialized; run vault set NAME".to_owned())?;
    flock(&data, FlockOperation::LockShared)
        .map_err(|source| io_error("lock Linux store", source))?;
    let store = open_store(&data)?
        .ok_or_else(|| "vault: Linux store is not initialized; run vault set NAME".to_owned())?;
    let ciphertexts = names.iter()
        .map(|name| read_private_file(&store.secrets, &secret_filename(name), MAX_SECRET_CIPHERTEXT))
        .collect::<Result<Vec<_>, _>>()?;
    // An old keyring is never read. If revocation cannot be verified, do not use
    // unattended leases; an authenticated one-shot operation can still proceed.
    let legacy_cleared = match remove_cached_identity(&data) {
        Ok(_) => true,
        Err(e) => {
            report_cache_warning(&mut cache_warning, e);
            false
        }
    };
    let values = if legacy_cleared {
        lease_cache::get(&lease_cache::socket(data_home), names)?
    } else { None };
    let values = match values {
        Some(values) => values,
        None => decrypt_named(&store, names, ciphertexts, prompt)?,
    };
    Ok(values.into_iter().map(|mut value| std::mem::take(&mut *value)).collect())
}

fn decrypt_named(
    store: &Store,
    names: &[&str],
    ciphertexts: Vec<Vec<u8>>,
    prompt: impl FnOnce(PassphrasePrompt) -> Result<SecretString, String>,
) -> Result<Vec<Zeroizing<String>>, String> {
    let encrypted_identity = read_private_file(&store.root, IDENTITY_NAME, MAX_IDENTITY_CIPHERTEXT)
        .map_err(|error| format!("vault: cannot read encrypted identity: {error}"))?;
    let recipient = read_recipient(&store.root)?;
    let identity = decrypt_identity(&encrypted_identity, prompt(PassphrasePrompt::Unlock)?)?;
    validate_identity_recipient(&identity, &recipient)?;
    names.iter().zip(ciphertexts).map(|(name, ciphertext)| {
        decrypt_secret(&identity, &ciphertext).map_err(|error|
            format!("vault: {name}: encrypted secret is damaged or cannot be decrypted: {error}"))
    }).collect()
}

pub(crate) fn unlock_named(
    names: &[&str], lease: LeaseDuration,
    prompt: impl FnOnce(PassphrasePrompt) -> Result<SecretString, String>,
) -> Result<UtcTime, String> {
    if names.is_empty() { return Err("vault: explicit names required".to_owned()); }
    for name in names { validate_name(name)?; }
    let data_home = data_home()?;
    let data = open_data_home(&data_home, false)?
        .ok_or_else(|| "vault: Linux store is not initialized; run vault set NAME".to_owned())?;
    flock(&data, FlockOperation::LockExclusive)
        .map_err(|source| io_error("lock Linux store", source))?;
    let store = open_store(&data)?
        .ok_or_else(|| "vault: Linux store is not initialized; run vault set NAME".to_owned())?;
    remove_cached_identity(&data).map_err(|e| io_error("clear legacy Linux identity cache", e))?;
    let ciphertexts = names.iter()
        .map(|name| read_private_file(&store.secrets, &secret_filename(name), MAX_SECRET_CIPHERTEXT))
        .collect::<Result<Vec<_>, _>>()?;
    let values = decrypt_named(&store, names, ciphertexts, prompt)?;
    lease_cache::put(&lease_cache::socket(&data_home), names, &values, lease)
}

pub(crate) fn lock_named(names: &[&str]) -> Result<(), String> {
    for name in names { validate_name(name)?; }
    let home = data_home()?;
    let Some(data) = open_data_home(&home, false)? else { return Ok(()); };
    flock(&data, FlockOperation::LockExclusive)
        .map_err(|e| io_error("lock Linux store", e))?;
    if open_store(&data)?.is_none() { return Ok(()); }
    lease_cache::lock(&lease_cache::socket(&home), names)?;
    remove_cached_identity(&data).map_err(|e| io_error("clear legacy Linux identity cache", e))?;
    Ok(())
}

pub(crate) fn named_status(names: &[&str]) -> Result<Vec<(String, UtcTime)>, String> {
    for name in names { validate_name(name)?; }
    let home = data_home()?;
    let Some(data) = open_data_home(&home, false)? else { return Ok(Vec::new()); };
    flock(&data, FlockOperation::LockShared)
        .map_err(|e| io_error("lock Linux store", e))?;
    if open_store(&data)?.is_none() { return Ok(Vec::new()); }
    lease_cache::status(&lease_cache::socket(&home), names)
}

fn unlock_at(
    data_home: &Path,
    lease: LeaseDuration,
    prompt: impl FnOnce(PassphrasePrompt) -> Result<SecretString, String>,
) -> Result<UtcTime, String> {
    let data = open_data_home(data_home, false)?
        .ok_or_else(|| "vault: Linux store is not initialized; run vault set NAME".to_owned())?;
    let store = open_store(&data)?
        .ok_or_else(|| "vault: Linux store is not initialized; run vault set NAME".to_owned())?;
    let recipient = read_recipient(&store.root)?;
    let cached = read_cached_identity(&data, &recipient)
        .map_err(|source| io_error("read Linux identity cache", source))?;
    let identity = match cached {
        Some(cached) => cached.identity,
        None => {
            let encrypted_identity = read_private_file(&store.root, IDENTITY_NAME, MAX_IDENTITY_CIPHERTEXT)
                .map_err(|error| format!("vault: cannot read encrypted identity: {error}"))?;
            decrypt_identity(&encrypted_identity, prompt(PassphrasePrompt::Unlock)?)?
        }
    };
    validate_identity_recipient(&identity, &recipient)?;
    lease_identity(&data, &identity, lease)
}

fn identity_cache_state_at(data_home: &Path) -> Result<CacheState, String> {
    let Some(data) = open_data_home(data_home, false)? else {
        return Ok(CacheState::Locked);
    };
    let Some(store) = open_store(&data)? else {
        return Ok(CacheState::Locked);
    };
    let recipient = read_recipient(&store.root)?;
    let cached = read_cached_identity(&data, &recipient)
        .map_err(|source| io_error("read Linux identity cache", source))?;
    Ok(cached.map_or(CacheState::Locked, |cached| CacheState::Unlocked(cached.expiry)))
}

fn delete_secret_at(data_home: &Path, name: &str) -> Result<(), String> {
    let Some(data) = open_data_home(data_home, false)? else {
        return Err(format!("vault: {name}: not found"));
    };
    flock(&data, FlockOperation::LockExclusive)
        .map_err(|source| io_error("lock Linux store", source))?;
    let Some(store) = open_store(&data)? else {
        return Err(format!("vault: {name}: not found"));
    };
    lease_cache::lock(&lease_cache::socket(data_home), &[name])?;
    let filename = secret_filename(name);
    match unlinkat(&store.secrets, filename.as_str(), AtFlags::empty()) {
        Ok(()) => fsync(&store.secrets).map_err(|source| io_error("sync secrets directory", source)),
        Err(Errno::NOENT) => Err(format!("vault: {name}: not found")),
        Err(source) => Err(io_error(&format!("remove secret {name}"), source)),
    }
}

fn list_secrets_at(data_home: &Path) -> Result<Vec<String>, String> {
    let Some(data) = open_data_home(data_home, false)? else {
        return Ok(Vec::new());
    };
    let Some(store) = open_store(&data)? else {
        return Ok(Vec::new());
    };
    managed_names(&store.secrets, false)
}

fn purge_secrets_at(data_home: &Path) -> Result<usize, String> {
    let Some(data) = open_data_home(data_home, false)? else {
        return Ok(0);
    };
    flock(&data, FlockOperation::LockExclusive)
        .map_err(|source| io_error("lock Linux store", source))?;
    let Some(store) = open_store(&data)? else {
        return Ok(0);
    };
    lease_cache::lock(&lease_cache::socket(data_home), &[])?;
    let names = managed_names(&store.secrets, true)?;
    let mut removed = 0;
    for name in names {
        match unlinkat(&store.secrets, secret_filename(&name).as_str(), AtFlags::empty()) {
            Ok(()) => removed += 1,
            Err(Errno::NOENT) => {}
            Err(source) => return Err(io_error(&format!("remove secret {name}"), source)),
        }
    }
    fsync(&store.secrets).map_err(|source| io_error("sync secrets directory", source))?;
    Ok(removed)
}

fn open_data_home(path: &Path, create: bool) -> Result<Option<File>, String> {
    if !path.is_absolute() {
        return Err("vault: XDG data directory must be absolute".to_owned());
    }
    let mut dir = File::from(
        openat(
            CWD,
            "/",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|source| io_error("open filesystem root", source))?,
    );
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => components.push(name),
            Component::ParentDir | Component::Prefix(_) => {
                return Err("vault: XDG data directory contains an unsafe path component".to_owned());
            }
        }
    }
    for (index, name) in components.iter().enumerate() {
        let name = *name;
        validate_path_parent(&dir)?;
        let (next, created) = match openat(
            &dir,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => (File::from(fd), false),
            Err(Errno::NOENT) if !create => return Ok(None),
            Err(Errno::NOENT) => {
                let created = match mkdirat(&dir, name, mode(PRIVATE_DIRECTORY_MODE)) {
                    Ok(()) => true,
                    Err(Errno::EXIST) => false,
                    Err(source) => return Err(io_error("create XDG data directory", source)),
                };
                let fd = openat(
                    &dir,
                    name,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|source| io_error("open XDG data directory component", source))?;
                (File::from(fd), created)
            }
            Err(source) => return Err(io_error("open XDG data directory component", source)),
        };
        if created {
            set_directory_mode(&next, PRIVATE_DIRECTORY_MODE, "XDG data directory component")?;
        }
        if index + 1 == components.len() {
            verify_directory_owner(&next, "XDG data directory")?;
            let metadata = fstat(&next).map_err(|source| io_error("inspect XDG data directory", source))?;
            if metadata.st_mode & 0o022 != 0 {
                return Err("vault: XDG data directory must not be group or world writable".to_owned());
            }
        }
        dir = next;
    }
    verify_directory_owner(&dir, "XDG data directory")?;
    let metadata = fstat(&dir).map_err(|source| io_error("inspect XDG data directory", source))?;
    if metadata.st_mode & 0o022 != 0 {
        return Err("vault: XDG data directory must not be group or world writable".to_owned());
    }
    Ok(Some(dir))
}

fn validate_path_parent(dir: &File) -> Result<(), String> {
    let metadata = fstat(dir).map_err(|source| io_error("inspect XDG data path parent", source))?;
    if !FileType::from_raw_mode(metadata.st_mode).is_dir() {
        return Err("vault: XDG data path parent is not a directory".to_owned());
    }
    let owner = effective_uid();
    if metadata.st_uid != owner && metadata.st_uid != 0 {
        return Err("vault: XDG data path parent has an unexpected owner".to_owned());
    }
    if metadata.st_mode & 0o022 != 0
        && !(metadata.st_uid == 0 && metadata.st_mode & 0o1000 != 0)
    {
        return Err("vault: XDG data path parent is writable by another user".to_owned());
    }
    Ok(())
}

fn effective_uid() -> libc::uid_t {
    // SAFETY: geteuid has no pointer arguments and reads only the calling process credentials.
    unsafe { libc::geteuid() }
}

fn open_store(data: &File) -> Result<Option<Store>, String> {
    let stat = match statat(data, STORE_NAME, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => stat,
        Err(Errno::NOENT) => return Ok(None),
        Err(source) => return Err(io_error("inspect Linux store directory", source)),
    };
    if !FileType::from_raw_mode(stat.st_mode).is_dir() {
        return Err("vault: Linux store path is not a directory".to_owned());
    }
    let root = open_directory_at(data, STORE_NAME, "Linux store directory")?;
    verify_directory_mode(&root, PRIVATE_DIRECTORY_MODE, "Linux store directory")?;
    let secrets = open_directory_at(&root, SECRETS_NAME, "secrets directory")
        .map_err(|error| format!("vault: Linux store is incomplete: {error}"))?;
    verify_directory_mode(&secrets, PRIVATE_DIRECTORY_MODE, "secrets directory")?;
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
    Ok(dir)
}

fn set_directory_mode(dir: &File, expected: u32, label: &str) -> Result<(), String> {
    verify_directory_owner(dir, label)?;
    fchmod(dir, mode(expected)).map_err(|source| io_error(&format!("set permissions on {label}"), source))?;
    verify_directory_mode(dir, expected, label)
}

fn verify_directory_owner(dir: &File, label: &str) -> Result<(), String> {
    let metadata = fstat(dir).map_err(|source| io_error(&format!("inspect {label}"), source))?;
    if !FileType::from_raw_mode(metadata.st_mode).is_dir() {
        return Err(format!("vault: {label} is not a directory"));
    }
    if metadata.st_uid != effective_uid() {
        return Err(format!("vault: {label} has an unexpected owner"));
    }
    Ok(())
}

fn verify_directory_mode(dir: &File, expected: u32, label: &str) -> Result<(), String> {
    verify_directory_owner(dir, label)?;
    let metadata = fstat(dir).map_err(|source| io_error(&format!("inspect {label}"), source))?;
    if metadata.st_mode & 0o7777 != expected {
        return Err(format!("vault: {label} permissions must be {expected:04o}"));
    }
    Ok(())
}

fn ensure_regular_file(file: &File, label: &str) -> Result<(), String> {
    let metadata = fstat(file).map_err(|source| io_error(&format!("inspect {label}"), source))?;
    if !FileType::from_raw_mode(metadata.st_mode).is_file() {
        return Err(format!("vault: {label} is not a regular file"));
    }
    if metadata.st_nlink != 1 {
        return Err(format!("vault: {label} has an unexpected hard link"));
    }
    if metadata.st_uid != effective_uid() {
        return Err(format!("vault: {label} has an unexpected owner"));
    }
    Ok(())
}

fn set_file_mode(file: &File, expected: u32, label: &str) -> Result<(), String> {
    ensure_regular_file(file, label)?;
    fchmod(file, mode(expected)).map_err(|source| io_error(&format!("set permissions on {label}"), source))?;
    verify_file_mode(file, expected, label)
}

fn verify_file_mode(file: &File, expected: u32, label: &str) -> Result<(), String> {
    ensure_regular_file(file, label)?;
    let metadata = fstat(file).map_err(|source| io_error(&format!("inspect {label}"), source))?;
    if metadata.st_mode & 0o7777 != expected {
        return Err(format!("vault: {label} permissions must be {expected:04o}"));
    }
    Ok(())
}

fn identity_for_existing_write(
    _data: &File,
    store: &Store,
    recipient: &age::x25519::Recipient,
    prompt: &mut impl FnMut(PassphrasePrompt) -> Result<SecretString, String>,
) -> Result<age::x25519::Identity, String> {
    let encrypted_identity = read_private_file(&store.root, IDENTITY_NAME, MAX_IDENTITY_CIPHERTEXT)
        .map_err(|error| format!("vault: cannot read encrypted identity: {error}"))?;
    let identity = decrypt_identity(&encrypted_identity, prompt(PassphrasePrompt::Unlock)?)?;
    validate_identity_recipient(&identity, recipient)?;
    Ok(identity)
}

fn validate_store_for_write(store: &Store) -> Result<age::x25519::Recipient, String> {
    let identity_file = read_private_file(&store.root, IDENTITY_NAME, MAX_IDENTITY_CIPHERTEXT)
        .map_err(|error| format!("vault: Linux store is incomplete or damaged: {error}"))?;
    crate::store::validate_encrypted_identity(&identity_file)?;
    read_recipient(&store.root)
}

fn read_recipient(root: &File) -> Result<age::x25519::Recipient, String> {
    let bytes = read_private_file(root, RECIPIENT_NAME, MAX_RECIPIENT_BYTES)
        .map_err(|error| format!("vault: cannot read public recipient: {error}"))?;
    parse_recipient(&bytes)
}

fn report_cache_warning(
    cache_warning: &mut impl FnMut(&str) -> io::Result<()>,
    warning: impl std::fmt::Display,
) {
    let _ = cache_warning(&format!("Linux identity cache unavailable: {warning}"));
}

struct CachedIdentity {
    identity: age::x25519::Identity,
    expiry: CacheExpiry,
}

fn read_cached_identity(
    data_home: &File,
    recipient: &age::x25519::Recipient,
) -> Result<Option<CachedIdentity>, io::Error> {
    read_cached_identity_at(data_home, recipient, cache_clock()?)
}

fn read_cached_identity_at(
    data_home: &File,
    recipient: &age::x25519::Recipient,
    now: UtcTime,
) -> Result<Option<CachedIdentity>, io::Error> {
    let Some(keyring) = identity_cache_keyring(data_home, false)? else {
        return Ok(None);
    };
    let idle = read_cache_entry(keyring, IDLE_CACHE_KEY, recipient, now)?;
    if let Some((identity, deadline)) = read_cache_entry(keyring, LEASE_CACHE_KEY, recipient, now)? {
        return Ok(Some(CachedIdentity { identity, expiry: CacheExpiry::Lease { deadline } }));
    }
    Ok(idle.map(|(identity, expires_at)| CachedIdentity {
        identity,
        expiry: CacheExpiry::Idle { expires_at },
    }))
}

fn cache_clock() -> Result<UtcTime, io::Error> {
    UtcTime::now().ok_or_else(|| io::Error::other("system clock is set before 1970"))
}

fn read_cache_entry(
    keyring: libc::c_int,
    description: &std::ffi::CStr,
    recipient: &age::x25519::Recipient,
    now: UtcTime,
) -> Result<Option<(age::x25519::Identity, UtcTime)>, io::Error> {
    let Some(key) = search_keyring(keyring, c"user", description)? else {
        return Ok(None);
    };

    let mut payload = Zeroizing::new(vec![0u8; MAX_IDENTITY_PLAINTEXT]);
    // SAFETY: The key ID is returned by KEYCTL_SEARCH and the buffer is writable for its declared length.
    let result = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            KEYCTL_READ,
            key,
            payload.as_mut_ptr(),
            payload.len(),
            0 as libc::c_long,
        )
    };
    let length = match keyring_syscall_result(result) {
        Ok(length) => usize::try_from(length)
            .map_err(|_| io::Error::other("kernel returned an invalid identity cache length"))?,
        Err(source) if cache_key_missing(&source) => return Ok(None),
        Err(source) => return Err(source),
    };
    if length > payload.len() {
        return Ok(None);
    }
    payload.truncate(length);
    Ok(parse_cache_payload(&payload, recipient).filter(|(_, expires_at)| now < *expires_at))
}

fn parse_cache_payload(
    payload: &[u8],
    recipient: &age::x25519::Recipient,
) -> Option<(age::x25519::Identity, UtcTime)> {
    let text = std::str::from_utf8(payload).ok()?;
    let (expires_at, identity_text) = text.split_once(' ')?;
    if expires_at.is_empty() || !expires_at.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let expires_at = UtcTime::from_unix_seconds(expires_at.parse().ok()?);
    let identity = age::x25519::Identity::from_str(identity_text).ok()?;
    if identity.to_public().to_string() != recipient.to_string() {
        return None;
    }
    if identity.to_string().expose_secret() != identity_text {
        return None;
    }
    Some((identity, expires_at))
}

fn cache_idle_identity(
    data_home: &File,
    identity: &age::x25519::Identity,
) -> Result<(), String> {
    let now = cache_clock().map_err(|source| io_error("read the clock for the identity cache", source))?;
    let keyring = open_cache_keyring(data_home)?;
    write_cache_entry(keyring, IDLE_CACHE_KEY, identity, now.plus(IDENTITY_CACHE_TTL), now)?;
    retire_idle_entry_superseded_by_lease(keyring, &identity.to_public(), now)
        .map_err(|source| io_error("remove the idle identity cache superseded by a lease", source))
}

fn lease_identity(
    data_home: &File,
    identity: &age::x25519::Identity,
    lease: LeaseDuration,
) -> Result<UtcTime, String> {
    let now = cache_clock().map_err(|source| io_error("read the clock for the identity cache", source))?;
    let deadline = now.lease_deadline(lease);
    let keyring = open_cache_keyring(data_home)?;
    write_cache_entry(keyring, LEASE_CACHE_KEY, identity, deadline, now)?;
    unlink_cache_entry(keyring, IDLE_CACHE_KEY)
        .map_err(|source| io_error("remove the idle identity cache replaced by a lease", source))?;
    Ok(deadline)
}

fn retire_idle_entry_superseded_by_lease(
    keyring: libc::c_int,
    recipient: &age::x25519::Recipient,
    now: UtcTime,
) -> Result<(), io::Error> {
    if read_cache_entry(keyring, LEASE_CACHE_KEY, recipient, now)?.is_none() {
        return Ok(());
    }
    unlink_cache_entry(keyring, IDLE_CACHE_KEY)
}

fn unlink_cache_entry(keyring: libc::c_int, description: &std::ffi::CStr) -> Result<(), io::Error> {
    let Some(key) = search_keyring(keyring, c"user", description)? else {
        return Ok(());
    };
    match keyring_unlink(key, keyring) {
        Err(source) if cache_key_missing(&source) => Ok(()),
        result => result,
    }
}

fn open_cache_keyring(data_home: &File) -> Result<libc::c_int, String> {
    let keyring = identity_cache_keyring(data_home, true)
        .map_err(|source| io_error("open identity cache keyring", source))?
        .expect("cache keyring was created");
    if let Err(source) = set_cache_permissions(keyring, CACHE_KEYRING_POSSESSOR_PERMISSIONS) {
        return Err(cleanup_identity_cache_keyring(
            keyring,
            io_error("restrict identity cache keyring permissions", source),
        ));
    }
    Ok(keyring)
}

fn write_cache_entry(
    keyring: libc::c_int,
    description: &std::ffi::CStr,
    identity: &age::x25519::Identity,
    expires_at: UtcTime,
    now: UtcTime,
) -> Result<(), String> {
    let timeout = expires_at
        .unix_seconds()
        .checked_sub(now.unix_seconds())
        .filter(|seconds| *seconds > 0)
        .map(Duration::from_secs)
        .ok_or_else(|| "vault: identity cache expiry is not in the future".to_owned())?;
    let secret = identity.to_string();
    let payload = Zeroizing::new(format!("{} {}", expires_at.unix_seconds(), secret.expose_secret()));
    // SAFETY: The description is NUL-terminated and the payload slice remains live until the syscall copies it.
    let result = unsafe {
        libc::syscall(
            libc::SYS_add_key,
            c"user".as_ptr(),
            description.as_ptr(),
            payload.as_ptr(),
            payload.len(),
            keyring,
        )
    };
    let key = keyring_syscall_result(result)
        .map_err(|source| io_error("cache unlocked identity in kernel", source))?;
    let key = libc::c_int::try_from(key)
        .map_err(|_| "vault: kernel returned an invalid identity cache key".to_owned())?;
    if let Err(source) = set_cache_permissions(key, CACHE_KEY_POSSESSOR_PERMISSIONS) {
        return Err(cleanup_identity_cache_key(
            key,
            keyring,
            io_error("restrict identity cache permissions", source),
        ));
    }
    if let Err(source) = set_key_timeout(key, timeout) {
        return Err(cleanup_identity_cache_key(
            key,
            keyring,
            io_error("set identity cache expiry", source),
        ));
    }
    Ok(())
}

fn identity_cache_description(
    data_home: &File,
) -> Result<std::ffi::CString, io::Error> {
    let metadata = fstat(data_home).map_err(io::Error::from)?;
    std::ffi::CString::new(format!(
        "vault:age:{}:{}:{}",
        effective_uid(),
        metadata.st_dev,
        metadata.st_ino
    ))
    .map_err(|_| io::Error::other("XDG data directory produced an invalid cache description"))
}

fn identity_cache_keyring(
    data_home: &File,
    create: bool,
) -> Result<Option<libc::c_int>, io::Error> {
    let description = identity_cache_description(data_home)?;
    if let Some(keyring) = search_keyring(USER_SESSION_KEYRING, c"keyring", &description)? {
        return Ok(Some(keyring));
    }
    if !create {
        return Ok(None);
    }

    // SAFETY: The description is NUL-terminated; a keyring key requires a null payload of length zero.
    let result = unsafe {
        libc::syscall(
            libc::SYS_add_key,
            c"keyring".as_ptr(),
            description.as_ptr(),
            std::ptr::null::<libc::c_void>(),
            0usize,
            USER_SESSION_KEYRING,
        )
    };
    let keyring = keyring_syscall_result(result)?;
    libc::c_int::try_from(keyring)
        .map(Some)
        .map_err(|_| io::Error::other("kernel returned an invalid identity cache keyring"))
}

fn search_keyring(
    keyring: libc::c_int,
    key_type: &std::ffi::CStr,
    description: &std::ffi::CStr,
) -> Result<Option<libc::c_int>, io::Error> {
    // SAFETY: The type and description strings stay live for the syscall, and a zero destination prevents SEARCH from linking the result.
    let result = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            KEYCTL_SEARCH,
            keyring,
            key_type.as_ptr(),
            description.as_ptr(),
            0 as libc::c_long,
        )
    };
    let key = match keyring_syscall_result(result) {
        Ok(key) => key,
        Err(source) if cache_key_missing(&source) => return Ok(None),
        Err(source) => return Err(source),
    };
    libc::c_int::try_from(key)
        .map(Some)
        .map_err(|_| io::Error::other("kernel returned an invalid identity cache key"))
}

fn set_cache_permissions(key: libc::c_int, permissions: libc::c_uint) -> Result<(), io::Error> {
    // SAFETY: SETPERM receives scalar key and permission values; its unused arguments are zero.
    let result = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            KEYCTL_SETPERM,
            key,
            permissions,
            0 as libc::c_long,
            0 as libc::c_long,
        )
    };
    keyring_syscall_result(result).map(|_| ())
}

fn set_key_timeout(key: libc::c_int, duration: Duration) -> Result<(), io::Error> {
    let timeout = libc::c_uint::try_from(duration.as_secs())
        .map_err(|_| io::Error::other("identity cache timeout exceeds the kernel limit"))?;
    // SAFETY: SET_TIMEOUT receives a scalar key and bounded timeout; its unused arguments are zero.
    let result = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            KEYCTL_SET_TIMEOUT,
            key,
            timeout,
            0 as libc::c_long,
            0 as libc::c_long,
        )
    };
    keyring_syscall_result(result).map(|_| ())
}

#[cfg(test)]
fn identity_cache_timeout(key: libc::c_int) -> Result<Duration, io::Error> {
    let serial = format!("{key:08x}");
    let keys = std::fs::read_to_string("/proc/keys")?;
    let timeout = keys
        .lines()
        .find_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            (fields.first().copied() == Some(serial.as_str()))
                .then(|| fields.get(3).copied())
                .flatten()
        })
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "cache key is not visible in /proc/keys"))?;
    parse_key_timeout(timeout)
}

#[cfg(test)]
fn parse_key_timeout(timeout: &str) -> Result<Duration, io::Error> {
    let mut total = 0u64;
    let mut value = 0u64;
    for byte in timeout.bytes() {
        if byte.is_ascii_digit() {
            value = value
                .checked_mul(10)
                .and_then(|number| number.checked_add(u64::from(byte - b'0')))
                .ok_or_else(|| io::Error::other("key timeout exceeds the supported range"))?;
            continue;
        }
        let multiplier = match byte {
            b's' => 1,
            b'm' => 60,
            b'h' => 60 * 60,
            b'd' => 24 * 60 * 60,
            b'w' => 7 * 24 * 60 * 60,
            _ => return Err(io::Error::other("kernel returned an unknown key timeout unit")),
        };
        total = total
            .checked_add(value.checked_mul(multiplier).ok_or_else(|| {
                io::Error::other("key timeout exceeds the supported range")
            })?)
            .ok_or_else(|| io::Error::other("key timeout exceeds the supported range"))?;
        value = 0;
    }
    if value != 0 || total == 0 {
        return Err(io::Error::other("kernel returned an invalid key timeout"));
    }
    Ok(Duration::from_secs(total))
}

fn cleanup_identity_cache_keyring(keyring: libc::c_int, primary: String) -> String {
    match keyring_unlink(keyring, USER_SESSION_KEYRING) {
        Ok(()) => primary,
        Err(cleanup) => format!("{primary}; identity cache cleanup failed: {cleanup}"),
    }
}

fn cleanup_identity_cache_key(
    key: libc::c_int,
    keyring: libc::c_int,
    primary: String,
) -> String {
    match keyring_unlink(key, keyring) {
        Ok(()) => primary,
        Err(cleanup) => format!("{primary}; identity cache cleanup failed: {cleanup}"),
    }
}

fn keyring_unlink(key: libc::c_int, keyring: libc::c_int) -> Result<(), io::Error> {
    // SAFETY: UNLINK receives scalar key IDs; its unused arguments are zero.
    let result = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            KEYCTL_UNLINK,
            key,
            keyring,
            0 as libc::c_long,
            0 as libc::c_long,
        )
    };
    keyring_syscall_result(result).map(|_| ())
}

fn remove_cached_identity(
    data_home: &File,
) -> Result<CacheClearResult, io::Error> {
    let Some(keyring) = identity_cache_keyring(data_home, false)? else {
        return Ok(CacheClearResult::AlreadyClear);
    };
    keyring_unlink(keyring, USER_SESSION_KEYRING)?;
    Ok(CacheClearResult::Cleared)
}

fn keyring_syscall_result(result: libc::c_long) -> Result<libc::c_long, io::Error> {
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

fn cache_key_missing(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::ENOKEY) | Some(libc::ENOENT) | Some(libc::EKEYEXPIRED)
    )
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
    verify_file_mode(&file, PRIVATE_FILE_MODE, name)?;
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

fn initialize_store(
    data: &File,
    name: &str,
    value: &[u8],
    passphrase: SecretString,
) -> Result<(), String> {
    let (stage_name, stage) = create_staging_directory(data)?;
    let result = populate_staging_directory(&stage, name, value, passphrase);
    if let Err(primary) = result {
        drop(stage);
        return Err(cleanup_failure(data, &stage_name, primary));
    }
    if let Err(source) = renameat_with(data, &stage_name, data, STORE_NAME, RenameFlags::NOREPLACE) {
        drop(stage);
        return Err(cleanup_failure(
            data,
            &stage_name,
            io_error("publish initialized Linux store", source),
        ));
    }
    fsync(data).map_err(|source| io_error("sync XDG data directory", source))?;
    drop(stage);
    Ok(())
}

fn populate_staging_directory(
    stage: &File,
    name: &str,
    value: &[u8],
    passphrase: SecretString,
) -> Result<(), String> {
    let identity = age::x25519::Identity::generate();
    let private_key = identity.to_string();
    let mut identity_plaintext = Zeroizing::new(private_key.expose_secret().as_bytes().to_vec());
    identity_plaintext.push(b'\n');
    let encrypted_identity = encrypt_identity(identity_plaintext.as_slice(), passphrase)?;
    atomic_write(stage, IDENTITY_NAME, &encrypted_identity)?;
    let recipient = identity.to_public();
    let recipient_text = format!("{recipient}\n");
    atomic_write(stage, RECIPIENT_NAME, recipient_text.as_bytes())?;

    mkdirat(stage, SECRETS_NAME, mode(PRIVATE_DIRECTORY_MODE))
        .map_err(|source| io_error("create secrets directory", source))?;
    let secrets = open_directory_at(stage, SECRETS_NAME, "secrets directory")?;
    set_directory_mode(&secrets, PRIVATE_DIRECTORY_MODE, "secrets directory")?;
    let ciphertext = encrypt_secret(&recipient, value)
        .map_err(|_| format!("vault: {name}: encryption failed"))?;
    atomic_write(&secrets, &secret_filename(name), &ciphertext)?;
    fsync(&secrets).map_err(|source| io_error("sync secrets directory", source))?;
    fsync(stage).map_err(|source| io_error("sync initialized store", source))
}

fn create_staging_directory(data: &File) -> Result<(String, File), String> {
    for _ in 0..32 {
        let name = next_temp_name(INIT_PREFIX);
        match mkdirat(data, name.as_str(), mode(PRIVATE_DIRECTORY_MODE)) {
            Ok(()) => {
                let result = open_directory_at(data, &name, "initialization directory")
                    .and_then(|dir| {
                        set_directory_mode(&dir, PRIVATE_DIRECTORY_MODE, "initialization directory")?;
                        Ok(dir)
                    });
                return match result {
                    Ok(dir) => Ok((name, dir)),
                    Err(primary) => Err(cleanup_failure(data, &name, primary)),
                };
            }
            Err(Errno::EXIST) => continue,
            Err(source) => return Err(io_error("create initialization directory", source)),
        }
    }
    Err("vault: could not allocate an initialization directory".to_owned())
}

fn cleanup_failure(data: &File, name: &str, primary: String) -> String {
    match remove_staging_directory(data, name) {
        Ok(()) => primary,
        Err(cleanup) => format!("{primary}; initialization cleanup failed: {cleanup}"),
    }
}

fn remove_staging_directory(data: &File, name: &str) -> Result<(), String> {
    match statat(data, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) if FileType::from_raw_mode(stat.st_mode).is_dir() => {}
        Ok(_) => return Err("vault: initialization path is not a directory".to_owned()),
        Err(Errno::NOENT) => return Ok(()),
        Err(source) => return Err(io_error("inspect initialization directory", source)),
    }
    let stage = open_directory_at(data, name, "abandoned initialization directory")?;
    let secrets = match statat(&stage, SECRETS_NAME, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) if FileType::from_raw_mode(stat.st_mode).is_dir() => {
            Some(open_directory_at(&stage, SECRETS_NAME, "staged secrets directory")?)
        }
        Ok(_) => {
            unlinkat(&stage, SECRETS_NAME, AtFlags::empty())
                .map_err(|source| io_error("remove staged secrets entry", source))?;
            None
        }
        Err(Errno::NOENT) => None,
        Err(source) => return Err(io_error("inspect staged secrets entry", source)),
    };
    if let Some(secrets) = secrets {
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
    let names = directory_names(dir)?;
    for name in names {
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
        Ok(stat) if stat.st_uid != effective_uid() => {
            return Err(format!("vault: {destination} has an unexpected owner"));
        }
        Ok(stat) if stat.st_mode & 0o7777 != PRIVATE_FILE_MODE => {
            return Err(format!("vault: {destination} permissions must be {PRIVATE_FILE_MODE:04o}"));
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
    if let Err(primary) = write_result {
        return Err(cleanup_temporary_file(dir, &temporary, &file, primary));
    }
    if let Err(source) = renameat_with(dir, temporary.as_str(), dir, destination, RenameFlags::empty()) {
        return Err(cleanup_temporary_file(
            dir,
            &temporary,
            &file,
            io_error(&format!("replace {destination}"), source),
        ));
    }
    drop(file);
    fsync(dir).map_err(|source| io_error("sync containing directory", source))
}

fn create_temporary_file(dir: &File) -> Result<(String, File), String> {
    for _ in 0..32 {
        let name = next_temp_name(TEMP_PREFIX);
        match openat(
            dir,
            name.as_str(),
            OFlags::WRONLY
                | OFlags::CREATE
                | OFlags::EXCL
                | OFlags::NOFOLLOW
                | OFlags::CLOEXEC,
            mode(PRIVATE_FILE_MODE),
        ) {
            Ok(fd) => return Ok((name, File::from(fd))),
            Err(Errno::EXIST) => continue,
            Err(source) => return Err(io_error("create temporary encrypted file", source)),
        }
    }
    Err("vault: could not allocate a temporary encrypted file".to_owned())
}

fn cleanup_temporary_file(dir: &File, name: &str, file: &File, primary: String) -> String {
    let opened = match fstat(file) {
        Ok(stat) => stat,
        Err(cleanup) => return format!("{primary}; temporary file cleanup failed: {cleanup}"),
    };
    let entry = match statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(entry) => entry,
        Err(Errno::NOENT) => return primary,
        Err(cleanup) => return format!("{primary}; temporary file cleanup failed: {cleanup}"),
    };
    if !FileType::from_raw_mode(entry.st_mode).is_file()
        || entry.st_dev != opened.st_dev
        || entry.st_ino != opened.st_ino
        || entry.st_nlink != 1
        || entry.st_uid != effective_uid()
    {
        return format!("{primary}; temporary file cleanup skipped because the entry changed");
    }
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
        let Some(name) = filename.strip_suffix(".age") else {
            continue;
        };
        if validate_name(name).is_err() {
            continue;
        }
        let stat = match statat(dir, &entry, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::NOENT) => continue,
            Err(source) => return Err(io_error("inspect secrets directory entry", source)),
        };
        let kind = FileType::from_raw_mode(stat.st_mode);
        if kind.is_file() || (include_symlinks && kind.is_symlink()) {
            names.push(name.to_owned());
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

fn secret_filename(name: &str) -> String {
    format!("{name}.age")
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
    include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/prerequisite.rs"));
    use super::*;
    use age::Decryptor;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::sync::{Arc, Barrier};
    use std::thread;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "vault-test-{}-{}",
                std::process::id(),
                NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(PRIVATE_DIRECTORY_MODE)).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            if let Ok(Some(data)) = open_data_home(&self.0, false) {
                let _ = remove_cached_identity(&data);
            }
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn passphrase(value: &str) -> SecretString {
        SecretString::from(value.to_owned())
    }

    fn initialize(dir: &Path) {
        let mut prompted = Vec::new();
        set_secret_at(dir, "TOKEN", b"first", &mut |kind| {
            prompted.push(kind.prompt());
            Ok(passphrase("a passphrase with spaces"))
        })
        .unwrap();
        assert_eq!(prompted, ["Create master passphrase: ", "Confirm master passphrase: "]);
    }

    fn key_permissions(key: libc::c_int) -> Result<libc::c_uint, io::Error> {
        let mut description = vec![0u8; 1024];
        // SAFETY: The key ID is a kernel-issued ID and the output buffer is writable for its declared length.
        let result = unsafe {
            libc::syscall(
                libc::SYS_keyctl,
                KEYCTL_DESCRIBE,
                key,
                description.as_mut_ptr(),
                description.len(),
                0 as libc::c_long,
            )
        };
        let length = usize::try_from(keyring_syscall_result(result)?)
            .map_err(|_| io::Error::other("kernel returned an invalid key description length"))?;
        description.truncate(length);
        let description = std::str::from_utf8(&description)
            .map_err(|_| io::Error::other("kernel returned a non-UTF-8 key description"))?;
        let permissions = description
            .split(';')
            .nth(3)
            .ok_or_else(|| io::Error::other("kernel returned an incomplete key description"))?;
        u32::from_str_radix(permissions, 16)
            .map_err(|_| io::Error::other("kernel returned invalid key permissions"))
    }

    fn unlock(value: &'static str) -> impl FnOnce(PassphrasePrompt) -> Result<SecretString, String> {
        move |kind| {
            assert!(matches!(kind, PassphrasePrompt::Unlock));
            Ok(passphrase(value))
        }
    }

    fn unlock_master(value: &'static str) -> impl FnMut(PassphrasePrompt) -> Result<SecretString, String> {
        move |kind| {
            assert!(matches!(kind, PassphrasePrompt::Unlock));
            Ok(passphrase(value))
        }
    }

    #[test]
    fn data_home_uses_absolute_xdg_and_ignores_relative_values() {
        assert_eq!(
            data_home_from(Some(OsString::from("/data/vault")), Some(OsString::from("/home/u")))
                .unwrap(),
            PathBuf::from("/data/vault")
        );
        assert_eq!(
            data_home_from(Some(OsString::from("relative")), Some(OsString::from("/home/u")))
                .unwrap(),
            PathBuf::from("/home/u/.local/share")
        );
        assert_eq!(
            data_home_from(None, Some(OsString::from("/home/u"))).unwrap(),
            PathBuf::from("/home/u/.local/share")
        );
        assert!(data_home_from(None, Some(OsString::from("relative"))).is_err());
    }

    #[test]
    fn xdg_path_walk_rejects_symlinks_and_untrusted_modes_without_changing_them() {
        let temp = TestDir::new();
        let outside = TestDir::new();
        let link = temp.path().join("linked");
        symlink(outside.path(), &link).unwrap();
        assert!(open_data_home(&link.join("vault-data"), true).is_err());
        assert!(!outside.path().join("vault-data").exists());

        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o777)).unwrap();
        assert!(open_data_home(temp.path(), false).is_err());
        assert_eq!(fs::metadata(temp.path()).unwrap().permissions().mode() & 0o777, 0o777);
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(PRIVATE_DIRECTORY_MODE)).unwrap();

        let public_data_home = temp.path().join("public-data");
        fs::create_dir(&public_data_home).unwrap();
        fs::set_permissions(&public_data_home, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(open_data_home(&public_data_home, false).unwrap().is_some());
        assert_eq!(fs::metadata(public_data_home).unwrap().permissions().mode() & 0o777, 0o755);
    }

    #[test]
    fn set_preserves_unrelated_initialization_and_temporary_paths() {
        let temp = TestDir::new();
        let unrelated_stage = temp.path().join(".vault-init-user-data");
        fs::create_dir(&unrelated_stage).unwrap();
        fs::write(unrelated_stage.join("keep"), b"keep me").unwrap();
        initialize(temp.path());

        let secrets = temp.path().join(STORE_NAME).join(SECRETS_NAME);
        let unrelated_temp = secrets.join(".tmp-user-data");
        fs::write(&unrelated_temp, b"keep this too").unwrap();
        set_secret_at(temp.path(), "SECOND", b"second", &mut unlock_master("a passphrase with spaces"))
            .unwrap();

        assert_eq!(fs::read(unrelated_stage.join("keep")).unwrap(), b"keep me");
        assert_eq!(fs::read(unrelated_temp).unwrap(), b"keep this too");
    }

    #[test]
    fn existing_vault_permissions_are_rejected_without_chmod() {
        let temp = TestDir::new();
        initialize(temp.path());
        let root = temp.path().join(STORE_NAME);
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(list_secrets_at(temp.path()).is_err());
        assert_eq!(fs::metadata(&root).unwrap().permissions().mode() & 0o777, 0o755);
        fs::set_permissions(&root, fs::Permissions::from_mode(PRIVATE_DIRECTORY_MODE)).unwrap();

        let identity = root.join(IDENTITY_NAME);
        fs::set_permissions(&identity, fs::Permissions::from_mode(0o644)).unwrap();
        let data = open_data_home(temp.path(), false).unwrap().unwrap();
        let store = open_store(&data).unwrap().unwrap();
        assert!(read_private_file(&store.root, IDENTITY_NAME, MAX_IDENTITY_CIPHERTEXT).is_err());
        assert_eq!(fs::metadata(&identity).unwrap().permissions().mode() & 0o777, 0o644);
        fs::set_permissions(&identity, fs::Permissions::from_mode(PRIVATE_FILE_MODE)).unwrap();
    }

    #[test]
    fn planted_lock_file_is_ignored_without_chmod_or_truncation() {
        let temp = TestDir::new();
        let lock = temp.path().join(".vault.lock");
        fs::write(&lock, b"unrelated data").unwrap();
        fs::set_permissions(&lock, fs::Permissions::from_mode(0o644)).unwrap();

        initialize(temp.path());

        assert_eq!(fs::read(&lock).unwrap(), b"unrelated data");
        assert_eq!(fs::metadata(lock).unwrap().permissions().mode() & 0o777, 0o644);
    }

    #[test]
    fn first_set_encrypts_standard_age_files_and_a_cold_cache_prompts() {
        let temp = TestDir::new();
        initialize(temp.path());
        let mut prompted = false;
        set_secret_at(temp.path(), "TOKEN", b"second", &mut |kind| {
            assert!(matches!(kind, PassphrasePrompt::Unlock));
            prompted = true;
            Ok(passphrase("a passphrase with spaces"))
        })
        .unwrap();
        assert!(prompted);
        set_secret_at(
            temp.path(),
            "DATABASE_URL",
            b"postgres://user:secret@db",
            &mut unlock_master("a passphrase with spaces"),
        )
        .unwrap();

        let store = open_store(&open_data_home(temp.path(), false).unwrap().unwrap())
            .unwrap()
            .unwrap();
        let token = read_private_file(&store.secrets, "TOKEN.age", MAX_SECRET_CIPHERTEXT).unwrap();
        assert!(Decryptor::new_buffered(&token[..]).is_ok());
        let recipient = read_recipient(&store.root).unwrap();
        let encrypted_identity = read_private_file(&store.root, IDENTITY_NAME, MAX_IDENTITY_CIPHERTEXT).unwrap();
        let identity = decrypt_identity(&encrypted_identity, passphrase("a passphrase with spaces")).unwrap();
        assert_eq!(age::decrypt(&identity, &token).unwrap(), b"second");
        assert!(recipient.to_string().starts_with("age1"));
        assert_eq!(get_secrets_at(temp.path(), &["TOKEN", "DATABASE_URL"], unlock("a passphrase with spaces")).unwrap(), ["second", "postgres://user:secret@db"]);
    }

    #[test]
    fn identity_cache_permissions_expiry_refresh_and_revocation_are_enforced() {
        let temp = TestDir::new();
        initialize(temp.path());
        let data = open_data_home(temp.path(), false).unwrap().unwrap();
        let store = open_store(&data).unwrap().unwrap();
        let recipient = read_recipient(&store.root).unwrap();

        assert_eq!(
            get_secrets_at_with_warning(
                temp.path(),
                &["TOKEN"],
                unlock("a passphrase with spaces"),
                |_| Ok(()),
            )
            .unwrap(),
            ["first"]
        );

        let keyring = match identity_cache_keyring(&data, false) {
            Ok(Some(keyring)) => keyring,
            Ok(None) => {
                missing_prerequisite("Linux session keyring identity cache is unavailable");
                return;
            }
            Err(error) => {
                missing_prerequisite(&format!("Linux session keyring is unavailable: {error}"));
                return;
            }
        };
        let key = match search_keyring(keyring, c"user", c"identity") {
            Ok(Some(key)) => key,
            Ok(None) => {
                missing_prerequisite("Linux session keyring cached identity is unavailable");
                return;
            }
            Err(error) => {
                missing_prerequisite(&format!("Linux session keyring is unavailable: {error}"));
                return;
            }
        };
        assert_eq!(key_permissions(keyring).unwrap(), CACHE_KEYRING_POSSESSOR_PERMISSIONS);
        assert_eq!(key_permissions(key).unwrap(), CACHE_KEY_POSSESSOR_PERMISSIONS);
        let timeout = match identity_cache_timeout(key) {
            Ok(timeout) => timeout,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                ) =>
            {
                missing_prerequisite(&format!("Linux session keyring timeout query is unavailable: {error}"));
                return;
            }
            Err(error) => panic!("cannot inspect identity cache timeout: {error}"),
        };
        assert!(!timeout.is_zero() && timeout <= IDENTITY_CACHE_TTL);
        assert!(read_cached_identity(&data, &recipient).unwrap().is_some());
        set_secret_at(temp.path(), "CACHED", b"cached", &mut |_| {
            panic!("a warm cache whose recipient matches does not prompt")
        })
        .unwrap();

        let encrypted_identity =
            read_private_file(&store.root, IDENTITY_NAME, MAX_IDENTITY_CIPHERTEXT).unwrap();
        atomic_write(&store.root, IDENTITY_NAME, b"replacement identity ciphertext").unwrap();
        assert_eq!(
            get_secrets_at(temp.path(), &["TOKEN"], |_| {
                panic!("replacing identity.age does not revoke the cached identity")
            })
            .unwrap(),
            ["first"]
        );
        atomic_write(&store.root, IDENTITY_NAME, &encrypted_identity).unwrap();

        set_key_timeout(key, Duration::from_secs(1)).unwrap();
        let mut prompted = false;
        assert_eq!(
            get_secrets_at(temp.path(), &["TOKEN"], |_| {
                prompted = true;
                panic!("a cached identity must not prompt")
            })
            .unwrap(),
            ["first"]
        );
        assert!(!prompted);
        assert!(identity_cache_timeout(key).unwrap() > Duration::from_secs(800));

        set_key_timeout(key, Duration::from_secs(1)).unwrap();
        thread::sleep(Duration::from_secs(2));
        assert!(read_cached_identity(&data, &recipient).unwrap().is_none());
        let mut prompted = false;
        assert_eq!(
            get_secrets_at(temp.path(), &["TOKEN"], |_| {
                prompted = true;
                Ok(passphrase("a passphrase with spaces"))
            })
            .unwrap(),
            ["first"]
        );
        assert!(prompted);

        assert!(matches!(
            remove_cached_identity(&data).unwrap(),
            CacheClearResult::Cleared
        ));
        assert!(read_cached_identity(&data, &recipient).unwrap().is_none());
        assert!(matches!(
            remove_cached_identity(&data).unwrap(),
            CacheClearResult::AlreadyClear
        ));
    }

    #[test]
    fn identity_cache_payload_requires_an_expiry_and_the_canonical_recipient_identity() {
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public();
        let secret = identity.to_string();
        let text = secret.expose_secret();
        let payload = format!("1797271200 {text}");
        let (parsed, expires_at) = parse_cache_payload(payload.as_bytes(), &recipient).unwrap();
        assert_eq!(parsed.to_public().to_string(), recipient.to_string());
        assert_eq!(expires_at, UtcTime::from_unix_seconds(1_797_271_200));
        let other = age::x25519::Identity::generate().to_public();
        assert!(parse_cache_payload(payload.as_bytes(), &other).is_none());
        for invalid in [
            text.to_owned(),
            format!(" {text}"),
            format!("soon {text}"),
            format!("-1 {text}"),
            format!("1797271200  {text}"),
            format!("1797271200 {}", text.to_lowercase()),
            format!("1797271200 {text} "),
            format!("1797271200\n{text}"),
        ] {
            assert!(parse_cache_payload(invalid.as_bytes(), &recipient).is_none(), "{invalid:?}");
        }
    }

    #[test]
    fn identity_cache_lease_outlives_reads_replaces_its_deadline_and_ends_without_an_idle_copy() {
        let lease = |text: &str| LeaseDuration::parse(text).unwrap();
        let temp = TestDir::new();
        initialize(temp.path());
        assert_eq!(get_secrets_at(temp.path(), &["TOKEN"], unlock("a passphrase with spaces")).unwrap(), ["first"]);
        let data = open_data_home(temp.path(), false).unwrap().unwrap();
        let store = open_store(&data).unwrap().unwrap();
        let recipient = read_recipient(&store.root).unwrap();
        let keyring = match identity_cache_keyring(&data, false) {
            Ok(Some(keyring)) => keyring,
            unavailable => {
                assert!(
                    unlock_at(temp.path(), lease("1h"), unlock("a passphrase with spaces")).is_err(),
                    "an unlock without a usable keyring must fail"
                );
                assert!(!matches!(identity_cache_state_at(temp.path()), Ok(CacheState::Unlocked(_))));
                std::io::Write::write_all(
                    &mut std::io::stderr().lock(),
                    format!("skipped Linux session keyring lease assertions: {unavailable:?}\n").as_bytes(),
                )
                .unwrap();
                return;
            }
        };

        let now = UtcTime::now().unwrap();
        match identity_cache_state_at(temp.path()).unwrap() {
            CacheState::Unlocked(CacheExpiry::Idle { expires_at }) => {
                assert!(expires_at > now && expires_at <= now.plus(IDENTITY_CACHE_TTL + Duration::from_secs(1)), "{expires_at}");
            }
            other => panic!("expected an idle cache after a read, got {other}"),
        }

        let deadline = unlock_at(temp.path(), lease("1h"), |_| panic!("a cached identity must not prompt")).unwrap();
        assert!((now.unix_seconds() + 3_600..=now.unix_seconds() + 3_602).contains(&deadline.unix_seconds()), "{deadline}");
        assert_eq!(search_keyring(keyring, c"user", IDLE_CACHE_KEY).unwrap(), None, "a lease replaces the idle cache");
        let lease_key = search_keyring(keyring, c"user", LEASE_CACHE_KEY).unwrap().expect("the lease is cached");
        assert_eq!(key_permissions(lease_key).unwrap(), CACHE_KEY_POSSESSOR_PERMISSIONS);
        match identity_cache_timeout(lease_key) {
            Ok(timeout) => assert!(timeout > IDENTITY_CACHE_TTL && timeout <= Duration::from_secs(3_600), "{timeout:?}"),
            Err(error) => std::io::Write::write_all(
                &mut std::io::stderr().lock(),
                format!("skipped Linux lease key timeout assertion: {error}\n").as_bytes(),
            )
            .unwrap(),
        }
        let leased = CacheState::Unlocked(CacheExpiry::Lease { deadline });
        assert_eq!(identity_cache_state_at(temp.path()).unwrap(), leased);

        assert_eq!(get_secrets_at(temp.path(), &["TOKEN"], |_| panic!("a leased identity must not prompt")).unwrap(), ["first"]);
        set_secret_at(temp.path(), "LEASED", b"leased", &mut |_| panic!("a leased identity must not prompt a write")).unwrap();
        assert_eq!(identity_cache_state_at(temp.path()).unwrap(), leased, "reads must not move the deadline");
        assert_eq!(search_keyring(keyring, c"user", IDLE_CACHE_KEY).unwrap(), None, "a read during a lease adds no idle copy");

        assert!(read_cached_identity_at(&data, &recipient, deadline).unwrap().is_none(), "the lease ends at its deadline");
        let before_deadline = UtcTime::from_unix_seconds(deadline.unix_seconds() - 1);
        assert!(matches!(
            read_cached_identity_at(&data, &recipient, before_deadline).unwrap(),
            Some(CachedIdentity { expiry: CacheExpiry::Lease { .. }, .. })
        ));

        let longer = unlock_at(temp.path(), lease("2h"), |_| panic!("a cached identity must not prompt")).unwrap();
        assert!(longer > deadline);
        assert_eq!(identity_cache_state_at(temp.path()).unwrap(), CacheState::Unlocked(CacheExpiry::Lease { deadline: longer }));
        let shorter = unlock_at(temp.path(), lease("30m"), |_| panic!("a cached identity must not prompt")).unwrap();
        assert!(shorter < deadline);
        assert_eq!(identity_cache_state_at(temp.path()).unwrap(), CacheState::Unlocked(CacheExpiry::Lease { deadline: shorter }));

        let brief = unlock_at(temp.path(), LeaseDuration::from_secs(2).unwrap(), |_| panic!("a cached identity must not prompt")).unwrap();
        while UtcTime::now().unwrap() <= brief.plus(Duration::from_secs(1)) {
            thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(identity_cache_state_at(temp.path()).unwrap(), CacheState::Locked, "an expired lease is not downgraded to the idle cache");
        let mut prompted = false;
        assert_eq!(
            get_secrets_at(temp.path(), &["TOKEN"], |_| {
                prompted = true;
                Ok(passphrase("a passphrase with spaces"))
            })
            .unwrap(),
            ["first"]
        );
        assert!(prompted);

        unlock_at(temp.path(), lease("1h"), |_| panic!("a cached identity must not prompt")).unwrap();
        assert!(matches!(remove_cached_identity(&data).unwrap(), CacheClearResult::Cleared));
        assert_eq!(identity_cache_state_at(temp.path()).unwrap(), CacheState::Locked);
        let mut prompted = false;
        assert_eq!(
            get_secrets_at(temp.path(), &["TOKEN"], |_| {
                prompted = true;
                Ok(passphrase("a passphrase with spaces"))
            })
            .unwrap(),
            ["first"]
        );
        assert!(prompted, "lock must revoke a lease");
    }

    #[test]
    fn failed_cache_warning_output_does_not_change_the_read_result() {
        let mut warning_called = false;
        report_cache_warning(
            &mut |_| {
                warning_called = true;
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed stderr"))
            },
            "keyring unavailable",
        );
        assert!(warning_called);
    }

    #[test]
    fn cache_clear_is_store_scoped_and_recipient_replacement_does_not_hide_stale_cache() {
        let first = TestDir::new();
        let second = TestDir::new();
        initialize(first.path());
        initialize(second.path());
        assert_eq!(
            get_secrets_at(first.path(), &["TOKEN"], unlock("a passphrase with spaces")).unwrap(),
            ["first"]
        );
        assert_eq!(
            get_secrets_at(second.path(), &["TOKEN"], unlock("a passphrase with spaces")).unwrap(),
            ["first"]
        );

        let first_store = open_store(&open_data_home(first.path(), false).unwrap().unwrap())
            .unwrap()
            .unwrap();
        let original_recipient = read_recipient(&first_store.root).unwrap();
        let replacement_identity = age::x25519::Identity::generate();
        let replacement_recipient = replacement_identity.to_public();
        let recipient_text = format!("{replacement_recipient}\n");
        atomic_write(&first_store.root, RECIPIENT_NAME, recipient_text.as_bytes()).unwrap();

        let first_data = open_data_home(first.path(), false).unwrap().unwrap();
        let second_data = open_data_home(second.path(), false).unwrap().unwrap();
        let cache_available = matches!(identity_cache_keyring(&first_data, false), Ok(Some(_)))
            && matches!(identity_cache_keyring(&second_data, false), Ok(Some(_)));
        if cache_available {
            assert!(read_cached_identity(&first_data, &original_recipient).unwrap().is_some());
            assert!(read_cached_identity(&first_data, &replacement_recipient).unwrap().is_none());
        }
        let token_before = fs::read(first.path().join(STORE_NAME).join(SECRETS_NAME).join("TOKEN.age")).unwrap();
        let mut prompted = false;
        let error = set_secret_at(first.path(), "REDIRECTED", b"redirected value", &mut |kind| {
            assert!(matches!(kind, PassphrasePrompt::Unlock));
            prompted = true;
            Ok(passphrase("a passphrase with spaces"))
        })
        .unwrap_err();
        assert!(prompted);
        assert!(error.contains("does not match the encrypted identity"));
        assert!(!first.path().join(STORE_NAME).join(SECRETS_NAME).join("REDIRECTED.age").exists());
        assert_eq!(fs::read(first.path().join(STORE_NAME).join(SECRETS_NAME).join("TOKEN.age")).unwrap(), token_before);
        assert_eq!(
            fs::read(first.path().join(STORE_NAME).join(RECIPIENT_NAME)).unwrap(),
            recipient_text.as_bytes()
        );
        assert!(age::decrypt(&replacement_identity, &token_before).is_err());

        if cache_available {
            assert!(read_cached_identity(&first_data, &original_recipient).unwrap().is_some());
            assert!(matches!(
                remove_cached_identity(&first_data).unwrap(),
                CacheClearResult::Cleared
            ));
            assert!(read_cached_identity(&first_data, &original_recipient).unwrap().is_none());

            let second_store = open_store(&open_data_home(second.path(), false).unwrap().unwrap())
                .unwrap()
                .unwrap();
            let second_recipient = read_recipient(&second_store.root).unwrap();
            assert!(read_cached_identity(&second_data, &second_recipient).unwrap().is_some());
        } else {
            std::io::Write::write_all(
                &mut std::io::stderr().lock(),
                b"skipped Linux session keyring cache scope assertions: kernel identity cache is unavailable\n",
            )
            .unwrap();
        }
    }

    #[test]
    fn planted_recipient_rejects_the_write_and_keeps_the_previous_secret() {
        let temp = TestDir::new();
        initialize(temp.path());
        let data = open_data_home(temp.path(), false).unwrap().unwrap();
        let store = open_store(&data).unwrap().unwrap();
        let secret_path = temp.path().join(STORE_NAME).join(SECRETS_NAME).join("TOKEN.age");
        let token_before = fs::read(&secret_path).unwrap();
        let planted = age::x25519::Identity::generate();
        let recipient_text = format!("{}\n", planted.to_public());
        atomic_write(&store.root, RECIPIENT_NAME, recipient_text.as_bytes()).unwrap();

        let mut prompted = false;
        let error = set_secret_at(temp.path(), "REDIRECTED", b"redirected value", &mut |kind| {
            assert!(matches!(kind, PassphrasePrompt::Unlock));
            prompted = true;
            Ok(passphrase("a passphrase with spaces"))
        })
        .unwrap_err();
        assert!(prompted);
        assert!(error.contains("does not match the encrypted identity"));
        assert!(!temp.path().join(STORE_NAME).join(SECRETS_NAME).join("REDIRECTED.age").exists());
        assert_eq!(fs::read(&secret_path).unwrap(), token_before);
        assert_eq!(fs::read(temp.path().join(STORE_NAME).join(RECIPIENT_NAME)).unwrap(), recipient_text.as_bytes());
        let encrypted_identity = read_private_file(&store.root, IDENTITY_NAME, MAX_IDENTITY_CIPHERTEXT).unwrap();
        let identity = decrypt_identity(&encrypted_identity, passphrase("a passphrase with spaces")).unwrap();
        assert_eq!(age::decrypt(&identity, &token_before).unwrap(), b"first");
        assert!(age::decrypt(&planted, &token_before).is_err());
        assert_eq!(list_secrets_at(temp.path()).unwrap(), ["TOKEN"]);
    }

    #[test]
    fn documented_identity_cache_timeout_matches_linux_policy() {
        let documented = include_str!("../README.md")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let minutes = IDENTITY_CACHE_TTL.as_secs() / 60;
        assert!(
            documented.contains(&format!("expires after {minutes} minutes of inactivity")),
            "README must document the Linux identity cache timeout"
        );
    }

    #[test]
    fn empty_multiline_and_unicode_secrets_round_trip() {
        let temp = TestDir::new();
        initialize(temp.path());
        for (name, value) in [
            ("EMPTY", ""),
            ("MULTILINE", "first line\nsecond line"),
            ("UNICODE", "café 🔐"),
        ] {
            set_secret_at(temp.path(), name, value.as_bytes(), &mut unlock_master("a passphrase with spaces"))
                .unwrap();
        }

        assert_eq!(
            get_secrets_at(
                temp.path(),
                &["EMPTY", "MULTILINE", "UNICODE"],
                unlock("a passphrase with spaces"),
            )
            .unwrap(),
            ["", "first line\nsecond line", "café 🔐"]
        );
    }

    #[test]
    fn wrong_passphrase_fails_without_reinitializing() {
        let temp = TestDir::new();
        initialize(temp.path());
        let error = get_secrets_at(temp.path(), &["TOKEN"], unlock("wrong")).unwrap_err();
        assert!(error.contains("incorrect or the encrypted identity is damaged"));
        let secret_path = temp.path().join(STORE_NAME).join(SECRETS_NAME).join("TOKEN.age");
        let original = fs::read(&secret_path).unwrap();
        let error = set_secret_at(temp.path(), "TOKEN", b"replacement", &mut |kind| {
            assert!(matches!(kind, PassphrasePrompt::Unlock));
            Ok(passphrase("wrong"))
        })
        .unwrap_err();
        assert!(error.contains("incorrect or the encrypted identity is damaged"));
        assert_eq!(fs::read(secret_path).unwrap(), original);
    }

    #[test]
    fn identity_and_recipient_mismatch_fails_authenticated_reads() {
        let first = TestDir::new();
        let second = TestDir::new();
        initialize(first.path());
        initialize(second.path());
        let first_data = open_data_home(first.path(), false).unwrap().unwrap();
        let second_data = open_data_home(second.path(), false).unwrap().unwrap();
        let first_store = open_store(&first_data).unwrap().unwrap();
        let second_store = open_store(&second_data).unwrap().unwrap();
        let other_recipient = read_private_file(&second_store.root, RECIPIENT_NAME, MAX_RECIPIENT_BYTES).unwrap();
        atomic_write(&first_store.root, RECIPIENT_NAME, &other_recipient).unwrap();
        let error = get_secrets_at(first.path(), &["TOKEN"], unlock("a passphrase with spaces")).unwrap_err();
        assert!(error.contains("does not match the encrypted identity"));
    }

    #[test]
    fn corrupt_and_missing_files_fail_without_reinitializing() {
        let temp = TestDir::new();
        initialize(temp.path());
        let data = open_data_home(temp.path(), false).unwrap().unwrap();
        let store = open_store(&data).unwrap().unwrap();
        atomic_write(&store.root, IDENTITY_NAME, b"damaged identity").unwrap();
        let error = set_secret_at(temp.path(), "OTHER", b"value", &mut |_| {
            panic!("damaged stores do not prompt for a replacement identity")
        })
        .unwrap_err();
        assert!(error.contains("encrypted identity is malformed"));
        assert!(get_secrets_at(temp.path(), &["TOKEN"], unlock("a passphrase with spaces")).is_err());
    }

    #[test]
    fn missing_identity_recipient_and_secret_fail_before_prompting() {
        let temp = TestDir::new();
        initialize(temp.path());
        let data = open_data_home(temp.path(), false).unwrap().unwrap();
        let store = open_store(&data).unwrap().unwrap();
        for (directory, filename, max_size) in [
            (&store.secrets, "TOKEN.age", MAX_SECRET_CIPHERTEXT),
            (&store.root, IDENTITY_NAME, MAX_IDENTITY_CIPHERTEXT),
            (&store.root, RECIPIENT_NAME, MAX_RECIPIENT_BYTES),
        ] {
            let contents = read_private_file(directory, filename, max_size).unwrap();
            unlinkat(directory, filename, AtFlags::empty()).unwrap();
            let error = get_secrets_at(temp.path(), &["TOKEN"], |_| {
                panic!("missing store files must fail before prompting")
            })
            .unwrap_err();
            assert!(error.contains("not found"), "{filename}: {error}");
            atomic_write(directory, filename, &contents).unwrap();
        }
    }

    #[test]
    fn ciphertext_file_limits_accept_exact_bounds_and_reject_one_more() {
        let temp = TestDir::new();
        let directory = File::open(temp.path()).unwrap();
        for (name, bound, configured_limit) in [
            ("secret.age", 17 * 1024 * 1024, MAX_SECRET_CIPHERTEXT),
            ("identity.age", 1024 * 1024, MAX_IDENTITY_CIPHERTEXT),
        ] {
            let path = temp.path().join(name);
            let file = fs::File::create(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(PRIVATE_FILE_MODE)).unwrap();
            file.set_len(bound).unwrap();
            assert_eq!(read_private_file(&directory, name, configured_limit).unwrap().len() as u64, bound);
            file.set_len(bound + 1).unwrap();
            assert_eq!(read_private_file(&directory, name, configured_limit).unwrap_err(),
                format!("vault: {name} exceeds the maximum file size"));
        }
    }

    #[test]
    fn damaged_secret_does_not_leak_contents_and_listing_does_not_decrypt() {
        let temp = TestDir::new();
        initialize(temp.path());
        let data = open_data_home(temp.path(), false).unwrap().unwrap();
        let store = open_store(&data).unwrap().unwrap();
        atomic_write(&store.secrets, "TOKEN.age", b"not age ciphertext").unwrap();
        atomic_write(&store.secrets, "unrelated", b"secret plaintext").unwrap();
        atomic_write(&store.secrets, ".tmp-abandoned", b"ciphertext").unwrap();
        atomic_write(&store.secrets, "INVALID-NAME.age", b"ciphertext").unwrap();
        assert_eq!(list_secrets_at(temp.path()).unwrap(), ["TOKEN"]);
        let error = get_secrets_at(temp.path(), &["TOKEN"], unlock("a passphrase with spaces")).unwrap_err();
        assert!(error.contains("damaged or cannot be decrypted"));
        assert!(!error.contains("secret plaintext"));
    }

    #[test]
    fn failed_set_preserves_existing_ciphertext() {
        let temp = TestDir::new();
        initialize(temp.path());
        let secret_path = temp.path().join(STORE_NAME).join(SECRETS_NAME).join("TOKEN.age");
        let original = fs::read(&secret_path).unwrap();
        fs::hard_link(&secret_path, temp.path().join("TOKEN-hardlink")).unwrap();
        let error = set_secret_at(temp.path(), "TOKEN", b"replacement", &mut unlock_master("a passphrase with spaces"))
            .unwrap_err();
        assert!(error.contains("unexpected hard link"));
        assert_eq!(fs::read(secret_path).unwrap(), original);
    }

    #[test]
    fn permissions_are_private_for_every_managed_directory_and_file() {
        let temp = TestDir::new();
        initialize(temp.path());
        let root = temp.path().join(STORE_NAME);
        let secrets = root.join(SECRETS_NAME);
        for directory in [&root, &secrets] {
            assert_eq!(fs::metadata(directory).unwrap().permissions().mode() & 0o777, PRIVATE_DIRECTORY_MODE);
        }
        for file in [
            root.join(IDENTITY_NAME),
            root.join(RECIPIENT_NAME),
            secrets.join("TOKEN.age"),
        ] {
            assert_eq!(fs::metadata(file).unwrap().permissions().mode() & 0o777, PRIVATE_FILE_MODE);
        }
    }

    #[test]
    fn symlink_secret_is_not_read_or_followed_and_rm_unlinks_only_the_link() {
        let temp = TestDir::new();
        initialize(temp.path());
        let outside = temp.path().join("outside");
        fs::write(&outside, b"outside data").unwrap();
        let secret = temp.path().join(STORE_NAME).join(SECRETS_NAME).join("LINK.age");
        symlink(&outside, &secret).unwrap();
        let error = get_secrets_at(temp.path(), &["LINK"], unlock("a passphrase with spaces")).unwrap_err();
        assert!(error.contains("open LINK.age"));
        delete_secret_at(temp.path(), "LINK").unwrap();
        assert_eq!(fs::read(outside).unwrap(), b"outside data");
    }

    #[test]
    fn symlink_store_directory_is_rejected() {
        let temp = TestDir::new();
        let outside = TestDir::new();
        symlink(outside.path(), temp.path().join(STORE_NAME)).unwrap();
        assert!(list_secrets_at(temp.path()).is_err());
    }

    #[test]
    fn invalid_names_are_rejected_before_filesystem_operations() {
        let temp = TestDir::new();
        for name in ["", "../TOKEN", "A/B", "A-B", "A.B", "1TOKEN", "A\0B"] {
            assert!(validate_name(name).is_err(), "{name:?}");
        }
        assert!(set_secret_at(temp.path(), "../TOKEN", b"x", &mut |_| {
            panic!("invalid names are rejected before prompting")
        })
        .is_err());
        assert!(!temp.path().join("TOKEN.age").exists());
    }

    #[test]
    fn incomplete_store_is_never_initialized_over() {
        let temp = TestDir::new();
        fs::create_dir(temp.path().join(STORE_NAME)).unwrap();
        fs::set_permissions(
            temp.path().join(STORE_NAME),
            fs::Permissions::from_mode(PRIVATE_DIRECTORY_MODE),
        )
        .unwrap();
        let error = set_secret_at(temp.path(), "TOKEN", b"x", &mut |_| {
            panic!("incomplete stores do not prompt for new identity material")
        })
        .unwrap_err();
        assert!(error.contains("incomplete"));
        assert!(!temp.path().join(STORE_NAME).join(IDENTITY_NAME).exists());
    }

    #[test]
    fn concurrent_initialization_publishes_one_consistent_store() {
        let temp = TestDir::new();
        let barrier = Arc::new(Barrier::new(2));
        let create_count = Arc::new(AtomicU64::new(0));
        let confirm_count = Arc::new(AtomicU64::new(0));
        let unlock_count = Arc::new(AtomicU64::new(0));
        thread::scope(|scope| {
            for name in ["FIRST", "SECOND"] {
                let barrier = Arc::clone(&barrier);
                let create_count = Arc::clone(&create_count);
                let confirm_count = Arc::clone(&confirm_count);
                let unlock_count = Arc::clone(&unlock_count);
                let path = temp.path().to_owned();
                scope.spawn(move || {
                    barrier.wait();
                    set_secret_at(&path, name, name.as_bytes(), &mut |kind| {
                        match kind {
                            PassphrasePrompt::Create => create_count.fetch_add(1, Ordering::SeqCst),
                            PassphrasePrompt::Confirm => confirm_count.fetch_add(1, Ordering::SeqCst),
                            PassphrasePrompt::Unlock => unlock_count.fetch_add(1, Ordering::SeqCst),
                        };
                        Ok(passphrase("concurrent passphrase"))
                    })
                    .unwrap();
                });
            }
        });
        assert_eq!(create_count.load(Ordering::SeqCst), 1);
        assert_eq!(confirm_count.load(Ordering::SeqCst), 1);
        assert_eq!(unlock_count.load(Ordering::SeqCst), 1);
        assert_eq!(
            get_secrets_at(temp.path(), &["FIRST", "SECOND"], unlock("concurrent passphrase")).unwrap(),
            ["FIRST", "SECOND"]
        );
    }

    #[test]
    fn purge_removes_valid_secrets_but_keeps_identity() {
        let temp = TestDir::new();
        initialize(temp.path());
        set_secret_at(temp.path(), "SECOND", b"two", &mut unlock_master("a passphrase with spaces")).unwrap();
        assert_eq!(purge_secrets_at(temp.path()).unwrap(), 2);
        assert!(list_secrets_at(temp.path()).unwrap().is_empty());
        assert!(temp.path().join(STORE_NAME).join(IDENTITY_NAME).is_file());
        assert_eq!(purge_secrets_at(temp.path()).unwrap(), 0);
    }

    #[test]
    fn mismatched_confirmation_and_empty_passphrase_do_not_publish_store() {
        let temp = TestDir::new();
        let mut count = 0;
        let error = set_secret_at(temp.path(), "TOKEN", b"x", &mut |kind| {
            count += 1;
            Ok(match kind {
                PassphrasePrompt::Create => passphrase("first"),
                PassphrasePrompt::Confirm => passphrase("second"),
                PassphrasePrompt::Unlock => unreachable!(),
            })
        })
        .unwrap_err();
        assert!(error.contains("do not match"));
        assert_eq!(count, 2);
        assert!(!temp.path().join(STORE_NAME).exists());

        let error = set_secret_at(temp.path(), "TOKEN", b"x", &mut |_| Ok(passphrase(""))).unwrap_err();
        assert!(error.contains("must not be empty"));
        assert!(!temp.path().join(STORE_NAME).exists());
    }
}
