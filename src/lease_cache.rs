//! Volatile named-secret leases. No age identity or passphrase crosses this boundary.
use crate::cache::{LeaseDuration, UtcTime};
use crate::store::MAX_SECRET_BYTES;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

pub(crate) const DAEMON_ARG: &str = "__named-lease-daemon";
const SOCKET_NAME: &str = "leases.sock";
const MAX_NAMES: usize = 128;
const MAX_NAME: usize = 4096;
const MAX_TOTAL: usize = 64 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(5);
const START_GRACE: Duration = Duration::from_secs(3);
const GET: u8 = 1;
const PUT: u8 = 2;
const LOCK: u8 = 3;
const STATUS: u8 = 4;
const OK: u8 = 0;
const MISS: u8 = 1;
const REJECT: u8 = 2;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid named-lease request or reply")
}

fn error(e: io::Error) -> String {
    format!("vault: named lease cache: {e}")
}

pub(crate) fn socket(data_home: &Path) -> PathBuf {
    data_home.join("vault").join(SOCKET_NAME)
}

fn clock() -> io::Result<UtcTime> {
    UtcTime::now().ok_or_else(|| io::Error::other("clock unavailable"))
}

fn timeouts(stream: &UnixStream) -> io::Result<()> {
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))
}

fn connect(path: &Path) -> io::Result<Option<UnixStream>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket()
            && meta.uid() == rustix::process::geteuid().as_raw()
            && meta.mode() & 0o077 == 0 => {}
        Ok(_) => return Err(io::Error::other("untrusted named-lease socket")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    }
    match UnixStream::connect(path) {
        Ok(stream) => {
            timeouts(&stream)?;
            Ok(Some(stream))
        }
        Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused) => Ok(None),
        Err(e) => Err(e),
    }
}

// Caller holds the store's exclusive lock for startup and lease publication.
fn connect_or_start(path: &Path) -> io::Result<UnixStream> {
    if let Some(stream) = connect(path)? {
        return Ok(stream);
    }
    // connect() has rejected non-sockets and untrusted ownership/permissions.
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut child = Command::new(std::env::current_exe()?)
        .arg(DAEMON_ARG)
        .arg(path)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let started = Instant::now();
    while started.elapsed() < START_GRACE {
        // The socket can exist briefly before chmod; wait for the child to finish startup.
        if let Ok(Some(stream)) = connect(path) {
            return Ok(stream);
        }
        if child.try_wait()?.is_some() {
            return Err(io::Error::other("named-lease daemon exited during startup"));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = child.kill();
    let _ = child.wait();
    Err(io::Error::other("named-lease daemon startup timed out"))
}

fn read_u8(stream: &mut UnixStream) -> io::Result<u8> {
    let mut bytes = [0; 1];
    stream.read_exact(&mut bytes)?;
    Ok(bytes[0])
}
fn read_u32(stream: &mut UnixStream) -> io::Result<usize> {
    let mut bytes = [0; 4];
    stream.read_exact(&mut bytes)?;
    Ok(u32::from_be_bytes(bytes) as usize)
}
fn read_u64(stream: &mut UnixStream) -> io::Result<u64> {
    let mut bytes = [0; 8];
    stream.read_exact(&mut bytes)?;
    Ok(u64::from_be_bytes(bytes))
}
fn write_u32(stream: &mut UnixStream, value: usize) -> io::Result<()> {
    stream.write_all(&u32::try_from(value).map_err(|_| invalid())?.to_be_bytes())
}
fn write_blob(stream: &mut UnixStream, value: &[u8]) -> io::Result<()> {
    write_u32(stream, value.len())?;
    stream.write_all(value)
}
fn read_text(stream: &mut UnixStream, limit: usize) -> io::Result<Zeroizing<String>> {
    let size = read_u32(stream)?;
    if size > limit {
        return Err(invalid());
    }
    let mut bytes = Zeroizing::new(vec![0; size]);
    stream.read_exact(&mut bytes)?;
    match String::from_utf8(std::mem::take(&mut *bytes)) {
        Ok(value) => Ok(Zeroizing::new(value)),
        Err(e) => {
            let mut bytes = e.into_bytes();
            bytes.zeroize();
            Err(invalid())
        }
    }
}
fn read_names(stream: &mut UnixStream) -> io::Result<Vec<String>> {
    let count = read_u32(stream)?;
    if count > MAX_NAMES {
        return Err(invalid());
    }
    (0..count).map(|_| {
        let mut name = read_text(stream, MAX_NAME)?;
        if name.is_empty() {
            return Err(invalid());
        }
        Ok(std::mem::take(&mut *name))
    }).collect()
}
fn request(stream: &mut UnixStream, op: u8, names: &[&str]) -> io::Result<()> {
    if names.len() > MAX_NAMES || names.iter().any(|n| n.is_empty() || n.len() > MAX_NAME) {
        return Err(invalid());
    }
    stream.write_all(&[op])?;
    write_u32(stream, names.len())?;
    for name in names {
        write_blob(stream, name.as_bytes())?;
    }
    Ok(())
}
fn expect_ok(stream: &mut UnixStream) -> io::Result<()> {
    if read_u8(stream)? == OK { Ok(()) } else { Err(invalid()) }
}

pub(crate) fn get(path: &Path, names: &[&str]) -> Result<Option<Vec<Zeroizing<String>>>, String> {
    let result = (|| -> io::Result<_> {
        let Some(mut stream) = connect(path)? else { return Ok(None) };
        request(&mut stream, GET, names)?;
        match read_u8(&mut stream)? {
            MISS => Ok(None),
            OK => {
                let mut total = 0usize;
                let mut values = Vec::with_capacity(names.len());
                for _ in names {
                    let value = read_text(&mut stream, MAX_SECRET_BYTES)?;
                    total += value.len();
                    if total > MAX_TOTAL {
                        return Err(invalid());
                    }
                    values.push(value);
                }
                Ok(Some(values))
            }
            _ => Err(invalid()),
        }
    })();
    result.map_err(error)
}

pub(crate) fn put(
    path: &Path, names: &[&str], values: &[Zeroizing<String>], lease: LeaseDuration,
) -> Result<UtcTime, String> {
    let result = (|| -> io::Result<_> {
        if names.is_empty() || names.len() != values.len() ||
            names.iter().collect::<BTreeSet<_>>().len() != names.len() ||
            values.iter().any(|v| v.len() > MAX_SECRET_BYTES) ||
            values.iter().map(|v| v.len()).sum::<usize>() > MAX_TOTAL {
            return Err(invalid());
        }
        let mut stream = connect_or_start(path)?;
        request(&mut stream, PUT, names)?;
        stream.write_all(&lease.as_secs().to_be_bytes())?;
        for value in values {
            write_blob(&mut stream, value.as_bytes())?;
        }
        expect_ok(&mut stream)?;
        Ok(UtcTime::from_unix_seconds(read_u64(&mut stream)?))
    })();
    result.map_err(error)
}

pub(crate) fn lock(path: &Path, names: &[&str]) -> Result<(), String> {
    let result = (|| -> io::Result<_> {
        let Some(mut stream) = connect(path)? else { return Ok(()) };
        request(&mut stream, LOCK, names)?;
        expect_ok(&mut stream)
    })();
    result.map_err(error)
}

pub(crate) fn status(path: &Path, names: &[&str]) -> Result<Vec<(String, UtcTime)>, String> {
    let result = (|| -> io::Result<_> {
        let Some(mut stream) = connect(path)? else { return Ok(Vec::new()) };
        request(&mut stream, STATUS, names)?;
        expect_ok(&mut stream)?;
        let count = read_u32(&mut stream)?;
        if count > MAX_NAMES {
            return Err(invalid());
        }
        (0..count).map(|_| {
            let mut name = read_text(&mut stream, MAX_NAME)?;
            let deadline = UtcTime::from_unix_seconds(read_u64(&mut stream)?);
            Ok((std::mem::take(&mut *name), deadline))
        }).collect()
    })();
    result.map_err(error)
}

struct Entry {
    value: Zeroizing<String>,
    deadline: UtcTime,
    monotonic: Instant,
}
type Entries = BTreeMap<String, Entry>;

fn expire(entries: &mut Entries) -> io::Result<()> {
    let now = clock()?;
    let monotonic = Instant::now();
    entries.retain(|_, entry| now < entry.deadline && monotonic < entry.monotonic);
    Ok(())
}

fn handle(stream: &mut UnixStream, entries: &mut Entries) -> io::Result<()> {
    timeouts(stream)?;
    let op = read_u8(stream)?;
    let names = read_names(stream)?;
    expire(entries)?;
    match op {
        GET if !names.is_empty() => {
            if names.iter().any(|name| !entries.contains_key(name)) {
                return stream.write_all(&[MISS]);
            }
            stream.write_all(&[OK])?;
            for name in names {
                write_blob(stream, entries[&name].value.as_bytes())?;
            }
        }
        PUT if !names.is_empty() => {
            let unique = names.iter().collect::<BTreeSet<_>>();
            if unique.len() != names.len() {
                return stream.write_all(&[REJECT]);
            }
            let lease = LeaseDuration::from_secs(read_u64(stream)?).map_err(|_| invalid())?;
            let mut total: usize = entries.iter().filter(|(name, _)| !unique.contains(name))
                .map(|(_, entry)| entry.value.len()).sum();
            let mut values = Vec::with_capacity(names.len());
            for _ in &names {
                let value = read_text(stream, MAX_SECRET_BYTES)?;
                total += value.len();
                if total > MAX_TOTAL {
                    return stream.write_all(&[REJECT]);
                }
                values.push(value);
            }
            if entries.keys().filter(|name| !unique.contains(name)).count() + names.len() > MAX_NAMES {
                return stream.write_all(&[REJECT]);
            }
            let deadline = clock()?.lease_deadline(lease);
            let monotonic = Instant::now() + Duration::from_secs(lease.as_secs());
            for (name, value) in names.into_iter().zip(values) {
                entries.insert(name, Entry { value, deadline, monotonic });
            }
            stream.write_all(&[OK])?;
            stream.write_all(&deadline.unix_seconds().to_be_bytes())?;
        }
        LOCK => {
            if names.is_empty() {
                entries.clear();
            } else {
                for name in names {
                    entries.remove(&name);
                }
            }
            stream.write_all(&[OK])?;
        }
        STATUS => {
            let selected: Vec<_> = entries.iter().filter(|(name, _)| names.is_empty() || names.contains(name)).collect();
            stream.write_all(&[OK])?;
            write_u32(stream, selected.len())?;
            for (name, entry) in selected {
                write_blob(stream, name.as_bytes())?;
                stream.write_all(&entry.deadline.unix_seconds().to_be_bytes())?;
            }
        }
        _ => return stream.write_all(&[REJECT]),
    }
    Ok(())
}

unsafe extern "C" {
    fn setsid() -> i32;
}

pub(crate) fn run(path: &Path) -> Result<(), String> {
    let result = (|| -> io::Result<()> {
        let parent = path.parent().ok_or_else(invalid)?;
        let meta = fs::symlink_metadata(parent)?;
        if !path.is_absolute() || path.file_name().and_then(|n| n.to_str()) != Some(SOCKET_NAME) ||
            !meta.is_dir() || meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & 0o077 != 0 {
            return Err(invalid());
        }
        // SAFETY: setsid has no pointer arguments; this is a freshly spawned child.
        if unsafe { setsid() } == -1 {
            return Err(io::Error::last_os_error());
        }
        let listener = UnixListener::bind(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        let mut entries = Entries::new();
        let started = Instant::now();
        let mut ever_leased = false;
        loop {
            expire(&mut entries)?;
            if entries.is_empty() && (ever_leased || started.elapsed() >= START_GRACE) {
                // Leave the inert socket for the next exclusive-lock startup to remove.
                return Ok(());
            }
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = handle(&mut stream, &mut entries);
                    ever_leased |= !entries.is_empty();
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(25)),
                Err(e) => return Err(e),
            }
        }
    })();
    result.map_err(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_drops_only_expired_entries() {
        let now = clock().unwrap();
        let mut entries = Entries::new();
        let make = |deadline, monotonic| Entry {
            value: Zeroizing::new("test".to_owned()), deadline, monotonic,
        };
        entries.insert("expired-wall".into(), make(now, Instant::now() + Duration::from_secs(60)));
        entries.insert("expired-monotonic".into(), make(now.plus(Duration::from_secs(60)), Instant::now()));
        entries.insert("live".into(), make(now.plus(Duration::from_secs(60)), Instant::now() + Duration::from_secs(60)));
        expire(&mut entries).unwrap();
        assert_eq!(entries.keys().collect::<Vec<_>>(), vec![&"live".to_owned()]);
    }

    #[test]
    fn protocol_rejects_unnamed_unlock_and_returns_only_named_values() {
        let mut entries = Entries::new();
        let (mut client, mut server) = UnixStream::pair().unwrap();
        request(&mut client, PUT, &[]).unwrap();
        handle(&mut server, &mut entries).unwrap();
        assert_eq!(read_u8(&mut client).unwrap(), REJECT);
        assert!(entries.is_empty());

        request(&mut client, PUT, &["A"]).unwrap();
        client.write_all(&60u64.to_be_bytes()).unwrap();
        write_blob(&mut client, b"only A").unwrap();
        handle(&mut server, &mut entries).unwrap();
        expect_ok(&mut client).unwrap();
        let deadline = read_u64(&mut client).unwrap();
        request(&mut client, GET, &["B"]).unwrap();
        handle(&mut server, &mut entries).unwrap();
        assert_eq!(read_u8(&mut client).unwrap(), MISS);
        request(&mut client, GET, &["A", "B"]).unwrap();
        handle(&mut server, &mut entries).unwrap();
        assert_eq!(read_u8(&mut client).unwrap(), MISS);
        request(&mut client, GET, &["A"]).unwrap();
        handle(&mut server, &mut entries).unwrap();
        expect_ok(&mut client).unwrap();
        assert_eq!(&*read_text(&mut client, MAX_SECRET_BYTES).unwrap(), "only A");
        assert_eq!(entries["A"].deadline.unix_seconds(), deadline);
        request(&mut client, LOCK, &["B"]).unwrap();
        handle(&mut server, &mut entries).unwrap();
        expect_ok(&mut client).unwrap();
        assert!(entries.contains_key("A"));
        request(&mut client, LOCK, &["A"]).unwrap();
        handle(&mut server, &mut entries).unwrap();
        expect_ok(&mut client).unwrap();
        assert!(entries.is_empty());
    }
}
