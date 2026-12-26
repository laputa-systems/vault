//! Signals while a command runs: vault stays until the command has ended, and hands it what was sent to vault alone.
use std::mem::MaybeUninit;
use std::process::Child;
use std::ptr;
use std::sync::atomic::{AtomicI32, Ordering};

const SIGNALS: [libc::c_int; 4] = [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGTERM];

static COMMAND: AtomicI32 = AtomicI32::new(0);
static EARLY: AtomicI32 = AtomicI32::new(0);

extern "C" fn relay(signal: libc::c_int, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
    let command = COMMAND.load(Ordering::SeqCst);
    if command == 0 {
        EARLY.store(signal, Ordering::SeqCst);
        return;
    }
    // SAFETY: SA_SIGINFO handlers get valid information; kill and errno may be used in a handler.
    unsafe {
        // The terminal sends its keys to the whole foreground group, so the command has got those itself.
        if (*info).si_code == libc::SI_KERNEL && matches!(signal, libc::SIGINT | libc::SIGQUIT) { return; }
        let errno = *libc::__errno_location();
        libc::kill(command, signal);
        *libc::__errno_location() = errno;
    }
}

/// Catches signals from before the command starts, so that none ends vault while the command goes on.
/// Starting a program resets them for it; one that is ignored stays ignored for both.
pub(crate) struct Relay(Vec<(libc::c_int, libc::sigaction)>);

impl Relay {
    pub(crate) fn new() -> Self {
        let mut previous = Vec::new();
        for signal in SIGNALS {
            let mut old = MaybeUninit::<libc::sigaction>::uninit();
            // SAFETY: the first call fills in old. All zeros is a valid action, and the handler has SA_SIGINFO's form.
            unsafe {
                libc::sigaction(signal, ptr::null(), old.as_mut_ptr());
                let old = old.assume_init();
                if old.sa_sigaction == libc::SIG_IGN { continue; }
                let mut new = MaybeUninit::<libc::sigaction>::zeroed().assume_init();
                new.sa_sigaction = relay as *const () as usize;
                new.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART;
                libc::sigaction(signal, &new, ptr::null_mut());
                previous.push((signal, old));
            }
        }
        Self(previous)
    }

    /// Returns when the command has ended. Its process number stays its own until the caller reaps it.
    pub(crate) fn attend(self, child: &Child) {
        let command = child.id() as libc::c_int;
        COMMAND.store(command, Ordering::SeqCst);
        let early = EARLY.swap(0, Ordering::SeqCst);
        let mut ended = MaybeUninit::<libc::siginfo_t>::uninit();
        // SAFETY: the child isn't reaped yet, and ended is valid for the write.
        unsafe {
            if early != 0 { libc::kill(command, early); }
            while libc::waitid(libc::P_PID, child.id(), ended.as_mut_ptr(), libc::WEXITED | libc::WNOWAIT) == -1
                && *libc::__errno_location() == libc::EINTR {}
        }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        for (signal, old) in &self.0 {
            // SAFETY: old was filled in by new.
            unsafe { libc::sigaction(*signal, old, ptr::null_mut()); }
        }
        COMMAND.store(0, Ordering::SeqCst);
    }
}
