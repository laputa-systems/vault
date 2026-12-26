//! Volatile named-secret leases. No age identity or passphrase crosses this boundary.
use crate::cache::{LeaseDuration, UtcTime};
use crate::store::MAX_SECRET_BYTES;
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

#[cfg(target_os = "linux")]
fn suspend_elapsed() -> io::Result<Duration> {
    let mut now = std::mem::MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: clock_gettime writes a complete timespec on success.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, now.as_mut_ptr()) } == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: success initialized the result.
    let now = unsafe { now.assume_init() };
    let secs = u64::try_from(now.tv_sec).map_err(|_| invalid())?;
    let nanos = u32::try_from(now.tv_nsec).map_err(|_| invalid())?;
    if nanos >= 1_000_000_000 { return Err(invalid()); }
    Ok(Duration::new(secs, nanos))
}

#[cfg(not(target_os = "linux"))]
fn suspend_elapsed() -> io::Result<Duration> {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    Ok(START.get_or_init(Instant::now).elapsed())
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
    if names.len() > MAX_NAMES {
        // More than a request holds, and more than can be leased. The passphrase can still give them.
        return Ok(None);
    }
    let result = (|| -> io::Result<_> {
        let Some(mut stream) = connect(path)? else { return Ok(None) };
        request(&mut stream, GET, names)?;
        match read_u8(&mut stream)? {
            MISS => Ok(None),
            OK => {
                let mut total = 0usize;
                let mut values = Vec::with_capacity(names.len());
                for _ in names {
                    let value = read_text(&mut stream, MAX_SECRET_BYTES.min(MAX_TOTAL - total))?;
                    total += value.len();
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
            has_duplicates(names) ||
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
    monotonic: Duration,
}
type Entries = Vec<(String, Entry)>;

fn has_duplicates<T: PartialEq>(names: &[T]) -> bool {
    names.iter().enumerate().any(|(i, name)| names[..i].contains(name))
}

fn find_entry<'a>(entries: &'a Entries, name: &str) -> Option<&'a Entry> {
    entries.iter().find(|(key, _)| key == name).map(|(_, entry)| entry)
}

fn expire(entries: &mut Entries) -> io::Result<()> {
    expire_at(entries, clock()?, suspend_elapsed()?);
    Ok(())
}

fn expire_at(entries: &mut Entries, now: UtcTime, monotonic: Duration) {
    entries.retain(|(_, entry)| now < entry.deadline && monotonic < entry.monotonic);
}

/// Whether the client, which has sent all of its request, is still there for the reply.
fn still_waiting(stream: &mut UnixStream) -> io::Result<bool> {
    stream.set_nonblocking(true)?;
    let more = stream.read(&mut [0]);
    stream.set_nonblocking(false)?;
    Ok(more.is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock))
}

fn handle(stream: &mut UnixStream, entries: &mut Entries) -> io::Result<()> {
    timeouts(stream)?;
    let op = read_u8(stream)?;
    let names = read_names(stream)?;
    expire(entries)?;
    match op {
        GET if !names.is_empty() => {
            if names.iter().any(|name| find_entry(entries, name).is_none()) {
                return stream.write_all(&[MISS]);
            }
            stream.write_all(&[OK])?;
            for name in names {
                write_blob(stream, find_entry(entries, &name).ok_or_else(invalid)?.value.as_bytes())?;
            }
        }
        PUT if !names.is_empty() => {
            if has_duplicates(&names) {
                return stream.write_all(&[REJECT]);
            }
            let lease = LeaseDuration::from_secs(read_u64(stream)?).map_err(|_| invalid())?;
            let mut total: usize = entries.iter().filter(|(name, _)| !names.contains(name))
                .map(|(_, entry)| entry.value.len()).sum();
            let mut values = Vec::with_capacity(names.len());
            for _ in &names {
                let value = read_text(stream, MAX_SECRET_BYTES.min(MAX_TOTAL - total))?;
                total += value.len();
                values.push(value);
            }
            if entries.iter().filter(|(name, _)| !names.contains(name)).count() + names.len() > MAX_NAMES {
                return stream.write_all(&[REJECT]);
            }
            // A client that has gone has told its user that the unlock failed.
            if !still_waiting(stream)? {
                return Ok(());
            }
            let deadline = clock()?.lease_deadline(lease);
            let monotonic = suspend_elapsed()?
                .checked_add(Duration::from_secs(lease.as_secs()))
                .ok_or_else(invalid)?;
            entries.retain(|(name, _)| !names.contains(name));
            for (name, value) in names.iter().zip(values) {
                entries.push((name.clone(), Entry { value, deadline, monotonic }));
            }
            entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
            let told = stream.write_all(&[OK]).and_then(|()| stream.write_all(&deadline.unix_seconds().to_be_bytes()));
            if told.is_err() {
                // It went after the check above, and has told its user the same.
                entries.retain(|(name, _)| !names.contains(name));
            }
            return told;
        }
        LOCK => {
            if names.is_empty() {
                entries.clear();
            } else {
                entries.retain(|(name, _)| !names.contains(name));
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

/// The daemon outlives its caller by days, so it keeps none of what that had open or locked, nor its directory. A
/// kernel before 5.9 can't close the files in one call, and then they stay open.
#[cfg(target_os = "linux")]
fn leave_caller() -> io::Result<()> {
    // SAFETY: nothing here owns a descriptor above standard error yet.
    unsafe { libc::syscall(libc::SYS_close_range, 3 as libc::c_uint, libc::c_uint::MAX, 0 as libc::c_uint); }
    std::env::set_current_dir("/")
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
        #[cfg(target_os = "linux")]
        {
            // SAFETY: The daemon holds synthetic or user-authorized secret
            // values; disable core dumps and ordinary same-UID ptrace access.
            if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong, 0 as libc::c_ulong,
                0 as libc::c_ulong, 0 as libc::c_ulong) } == -1 {
                return Err(io::Error::last_os_error());
            }
            leave_caller()?;
            // The socket is private from the start: a client may look at it without the store's lock.
            // SAFETY: umask has no pointer arguments and cannot fail.
            unsafe { libc::umask(0o177); }
        }
        let listener = UnixListener::bind(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        let mut entries = Entries::new();
        let mut idle_since = Instant::now();
        loop {
            expire(&mut entries)?;
            if !entries.is_empty() {
                idle_since = Instant::now();
            }
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = handle(&mut stream, &mut entries);
                    idle_since = Instant::now();
                }
                // Only with nobody waiting, or the client that just connected would lose its answer. The inert
                // socket is left for the next exclusive-lock startup to remove.
                Err(e) if e.kind() == io::ErrorKind::WouldBlock
                    && entries.is_empty() && idle_since.elapsed() >= START_GRACE => return Ok(()),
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
        let now = UtcTime::from_unix_seconds(1000);
        let mono = Duration::from_secs(500);
        let mut entries = Entries::new();
        let make = |deadline, monotonic| Entry {
            value: Zeroizing::new("test".to_owned()), deadline, monotonic,
        };
        entries.push(("expired-wall".into(), make(now, mono + Duration::from_secs(60))));
        entries.push(("expired-monotonic".into(), make(now.plus(Duration::from_secs(60)), mono)));
        entries.push(("live".into(), make(now.plus(Duration::from_secs(60)), mono + Duration::from_secs(60))));
        expire_at(&mut entries, now, mono);
        assert_eq!(entries.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(), ["live"]);
    }

    #[test]
    fn independent_deadlines_are_not_extended_by_clock_rollback() {
        let now = UtcTime::from_unix_seconds(1000);
        let mono = Duration::from_secs(500);
        let entry = |seconds| Entry {
            value: Zeroizing::new("synthetic".to_owned()),
            deadline: UtcTime::from_unix_seconds(1000 + seconds),
            monotonic: mono + Duration::from_secs(seconds),
        };
        let mut entries = vec![("A".to_owned(), entry(2)), ("B".to_owned(), entry(5))];
        expire_at(&mut entries, now, mono + Duration::from_secs(1));
        assert_eq!(entries.len(), 2);
        // Elapsed time can include suspend while wall time moves backward.
        expire_at(&mut entries, UtcTime::from_unix_seconds(999), mono + Duration::from_secs(2));
        assert!(find_entry(&entries, "A").is_none());
        assert!(find_entry(&entries, "B").is_some());
        expire_at(&mut entries, UtcTime::from_unix_seconds(1005), mono + Duration::from_secs(3));
        assert!(entries.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_daemon_keeps_neither_files_nor_directory_of_its_caller() {
        use std::os::fd::AsRawFd;
        let file = fs::File::open("/dev/null").unwrap();
        assert_ne!(std::env::current_dir().unwrap(), Path::new("/"));
        // SAFETY: the child has one thread and makes only system calls before it ends.
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            let left = leave_caller().is_ok();
            let mut directory = [0_u8; 2];
            // SAFETY: the buffer holds "/" and its end, and a longer path is refused.
            unsafe {
                let at_root = !libc::getcwd(directory.as_mut_ptr().cast(), directory.len()).is_null();
                let closed = libc::fcntl(file.as_raw_fd(), libc::F_GETFD) == -1;
                libc::_exit(if left && at_root && closed { 0 } else { 1 });
            }
        }
        let mut status = 0;
        // SAFETY: the child is this test's own.
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert_eq!(status, 0);
    }

    #[test]
    fn protocol_rejects_invalid_bounds_before_reading_payload() {
        let mut entries = Entries::new();
        let (mut client, mut server) = UnixStream::pair().unwrap();
        client.write_all(&[PUT]).unwrap();
        write_u32(&mut client, MAX_NAMES + 1).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(handle(&mut server, &mut entries).unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert!(entries.is_empty());

        let (mut client, mut server) = UnixStream::pair().unwrap();
        request(&mut client, PUT, &["A"]).unwrap();
        client.write_all(&60u64.to_be_bytes()).unwrap();
        write_u32(&mut client, MAX_SECRET_BYTES + 1).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(handle(&mut server, &mut entries).unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert!(entries.is_empty());
    }

    #[test]
    fn more_names_than_can_be_leased_are_a_miss() {
        let path = std::env::temp_dir().join(format!("vault-lease-names-{}.sock", std::process::id()));
        let _listener = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let result = get(&path, &["A"; MAX_NAMES + 1]);
        fs::remove_file(&path).unwrap();
        assert_eq!(result.unwrap(), None);
    }

    #[test]
    fn an_unlock_whose_client_gave_up_grants_nothing() {
        let mut entries = Entries::new();
        for gone in [false, true] {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            request(&mut client, PUT, &["A"]).unwrap();
            client.write_all(&60u64.to_be_bytes()).unwrap();
            write_blob(&mut client, b"synthetic").unwrap();
            let client = (!gone).then_some(client);
            entries.clear();
            let _ = handle(&mut server, &mut entries);
            assert_eq!(find_entry(&entries, "A").is_none(), gone);
            drop(client);
        }
        // Still there when the daemon looks, but not to be told.
        let (mut client, mut server) = UnixStream::pair().unwrap();
        request(&mut client, PUT, &["A"]).unwrap();
        client.write_all(&60u64.to_be_bytes()).unwrap();
        write_blob(&mut client, b"synthetic").unwrap();
        server.shutdown(std::net::Shutdown::Write).unwrap();
        entries.clear();
        assert!(handle(&mut server, &mut entries).is_err());
        assert!(entries.is_empty());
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
        assert_eq!(find_entry(&entries, "A").unwrap().deadline.unix_seconds(), deadline);
        request(&mut client, LOCK, &["B"]).unwrap();
        handle(&mut server, &mut entries).unwrap();
        expect_ok(&mut client).unwrap();
        assert!(find_entry(&entries, "A").is_some());
        request(&mut client, LOCK, &["A"]).unwrap();
        handle(&mut server, &mut entries).unwrap();
        expect_ok(&mut client).unwrap();
        assert!(entries.is_empty());
    }
}
