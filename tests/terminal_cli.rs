#[cfg(unix)]
#[path = "support/controlling_tty.rs"]
mod controlling_tty;

#[cfg(unix)]
mod unix_pty {
    #[cfg(target_os = "linux")]
    include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/prerequisite.rs"));
    use super::controlling_tty::open_pty;
    use rustix::termios::{LocalModes, tcgetattr};
    use std::ffi::c_int;
    use std::fs::File;
    use std::io::{self, Read, Write};
    #[cfg(target_os = "linux")]
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::ExitStatusExt;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    #[cfg(target_os = "linux")]
    use std::process::Child;
    #[cfg(target_os = "linux")]
    use std::sync::atomic::{AtomicU64, Ordering};
    #[cfg(target_os = "linux")]
    use std::sync::mpsc::{self, Receiver};
    use std::thread;
    use std::time::{Duration, Instant};

    #[cfg(target_os = "linux")]
    static NEXT_DATA_HOME: AtomicU64 = AtomicU64::new(0);

    unsafe extern "C" {
        fn kill(process: c_int, signal: c_int) -> c_int;
        fn signal(signal: c_int, handler: usize) -> usize;
        fn waitpid(process: c_int, status: *mut c_int, options: c_int) -> c_int;
    }

    #[cfg(target_os = "linux")]
    const SIGTSTP: c_int = 20;
    #[cfg(target_os = "macos")]
    const SIGTSTP: c_int = 18;
    #[cfg(target_os = "linux")]
    const SIGCONT: c_int = 18;
    #[cfg(target_os = "macos")]
    const SIGCONT: c_int = 19;
    const WNOHANG: c_int = 1;
    const WUNTRACED: c_int = 2;

    #[cfg(target_os = "linux")]
    struct TestDataHome(std::path::PathBuf);

    #[cfg(target_os = "linux")]
    impl TestDataHome {
        fn new() -> io::Result<Self> {
            let path = std::env::temp_dir().join(format!(
                "vault-cli-test-{}-{}",
                std::process::id(),
                NEXT_DATA_HOME.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path)?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
            Ok(Self(path))
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for TestDataHome {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    // This selector exists only in the integration harness. The selected
    // binary still authenticates through its normal controlling-terminal path.
    #[cfg(target_os = "linux")]
    fn terminal_test_binary() -> std::ffi::OsString {
        std::env::var_os("VAULT_TEST_RELEASE_BINARY")
            .unwrap_or_else(|| env!("CARGO_BIN_EXE_vault").into())
    }

    #[cfg(target_os = "linux")]
    fn launch_with_controlling_tty(
        slave: &File,
        data_home: &std::path::Path,
        args: &[&str],
        stdin: Stdio,
    ) -> io::Result<Child> {
        launch_binary_with_controlling_tty(
            terminal_test_binary().as_os_str(),
            slave,
            data_home,
            args,
            &[],
            stdin,
        )
    }

    #[cfg(target_os = "linux")]
    fn launch_binary_with_controlling_tty(
        executable: &std::ffi::OsStr,
        slave: &File,
        data_home: &std::path::Path,
        args: &[&str],
        environment: &[(&str, &str)],
        stdin: Stdio,
    ) -> io::Result<Child> {
        let mut command = Command::new(executable);
        command.env_clear().env("PATH", std::env::var_os("PATH").unwrap_or_default()).env("HOME", data_home);
        for (name, value) in environment {
            command.env(name, value);
        }
        command
            .args(args)
            .env("XDG_DATA_HOME", data_home)
            .stdin(stdin)
            .stdout(Stdio::piped())
            .stderr(Stdio::from(slave.try_clone()?));
        unsafe {
            // SAFETY: The pre-exec closure only creates a session and attaches the inherited terminal.
            command.pre_exec(|| {
                rustix::process::setsid().map_err(io::Error::from)?;
                rustix::process::ioctl_tiocsctty(rustix::stdio::stderr())
                    .map_err(io::Error::from)
            });
        }
        command.spawn()
    }

    #[cfg(target_os = "linux")]
    fn launch_headless(
        data_home: &std::path::Path,
        args: &[&str],
        stdin: Stdio,
    ) -> io::Result<Child> {
        let executable = terminal_test_binary();
        let mut command = Command::new(executable);
        command.env_clear().env("PATH", std::env::var_os("PATH").unwrap_or_default()).env("HOME", data_home);
        command
            .args(args)
            .env("XDG_DATA_HOME", data_home)
            .stdin(stdin)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        unsafe {
            // SAFETY: The pre-exec closure only starts a session without a controlling terminal.
            command.pre_exec(|| rustix::process::setsid().map(|_| ()).map_err(io::Error::from));
        }
        command.spawn()
    }

    #[cfg(target_os = "linux")]
    fn read_terminal_chunks(mut reader: File, sender: mpsc::Sender<Vec<u8>>) {
        let mut buffer = [0u8; 1024];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => return,
                Ok(read) => {
                    if sender.send(buffer[..read].to_vec()).is_err() {
                        return;
                    }
                }
                Err(error) if error.raw_os_error() == Some(5) => return,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return,
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn wait_for_prompt(
        master: &mut File,
        chunks: &Receiver<Vec<u8>>,
        output: &mut Vec<u8>,
        prompt: &str,
        response: &str,
    ) -> io::Result<()> {
        wait_for_prompt_with_mode(master, chunks, output, prompt, response, true)
    }

    #[cfg(target_os = "linux")]
    fn wait_for_prompt_with_mode(
        master: &mut File,
        chunks: &Receiver<Vec<u8>>,
        output: &mut Vec<u8>,
        prompt: &str,
        response: &str,
        raw: bool,
    ) -> io::Result<()> {
        observe_prompt(master, chunks, output, prompt, raw)?;
        master.write_all(response.as_bytes())?;
        master.write_all(b"\n")
    }

    #[cfg(target_os = "linux")]
    fn observe_prompt(
        master: &File, chunks: &Receiver<Vec<u8>>, output: &mut Vec<u8>, prompt: &str, raw: bool,
    ) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !output
            .windows(prompt.len())
            .any(|window| window == prompt.as_bytes())
        {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("terminal did not show {prompt:?}"),
                ));
            }
            let chunk = chunks
                .recv_timeout(remaining)
                .map_err(|error| io::Error::new(io::ErrorKind::TimedOut, error))?;
            output.extend_from_slice(&chunk);
        }
        let modes = if raw {
            LocalModes::ECHO | LocalModes::ECHONL | LocalModes::ICANON
        } else {
            LocalModes::ECHO
        };
        wait_for_disabled_modes(master, modes)
    }

    #[cfg(target_os = "linux")]
    fn finish_terminal_output(
        chunks: Receiver<Vec<u8>>,
        mut output: Vec<u8>,
    ) -> io::Result<Vec<u8>> {
        loop {
            match chunks.recv_timeout(Duration::from_secs(5)) {
                Ok(chunk) => output.extend_from_slice(&chunk),
                Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(output),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "terminal output did not close",
                    ));
                }
            }
        }
    }

    fn launch_isset(slave: &File) -> io::Result<std::process::Child> {
        let executable = env!("CARGO_BIN_EXE_vault");
        Command::new(executable)
            .args(["isset", "VAULT_TEST_TERMINAL_INPUT"])
            .stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave.try_clone()?))
            .stderr(Stdio::from(slave.try_clone()?))
            .spawn()
    }

    fn launch_isset_with_default_tstp(
        slave: &File,
    ) -> io::Result<std::process::Child> {
        let executable = env!("CARGO_BIN_EXE_vault");
        let mut command = Command::new(executable);
        command
            .args(["isset", "VAULT_TEST_TERMINAL_INPUT"])
            .stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave.try_clone()?))
            .stderr(Stdio::from(slave.try_clone()?))
            .process_group(0);
        unsafe {
            command.pre_exec(|| {
                if signal(SIGTSTP, 0) == usize::MAX {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        command.spawn()
    }

    fn wait_for_hidden_echo(terminal: &File) -> io::Result<()> {
        wait_for_disabled_modes(terminal, LocalModes::ECHO | LocalModes::ECHONL | LocalModes::ICANON)
    }

    fn wait_for_disabled_modes(terminal: &File, modes: LocalModes) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let settings = tcgetattr(terminal).map_err(io::Error::from)?;
            if !settings.local_modes.intersects(modes) {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "terminal echo did not turn off",
                ));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn wait_for_child_event(process: c_int) -> io::Result<Option<c_int>> {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let mut status = 0;
            let result = unsafe { waitpid(process, &mut status, WNOHANG | WUNTRACED) };
            if result == process {
                return Ok(Some(status));
            }
            if result == -1 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            thread::yield_now();
        }
    }

    fn is_stopped(status: c_int) -> bool {
        status & 0xff == 0x7f
    }

    fn read_terminal_output(mut master: File) -> io::Result<Vec<u8>> {
        let mut output = Vec::new();
        let mut buffer = [0u8; 1024];
        loop {
            match master.read(&mut buffer) {
                Ok(0) => return Ok(output),
                Ok(read) => output.extend_from_slice(&buffer[..read]),
                Err(error) if error.raw_os_error() == Some(5) => return Ok(output),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
    }

    #[test]
    fn silent_terminal_input_hides_bytes_and_restores_settings_on_invalid_utf8() {
        let (mut master, slave) = open_pty().unwrap();
        let before = tcgetattr(&slave).unwrap();
        let output_reader = thread::spawn({
            let reader = master.try_clone().unwrap();
            move || read_terminal_output(reader)
        });
        let mut child = launch_isset(&slave).unwrap();
        drop(slave);
        wait_for_hidden_echo(&master).unwrap();
        master.write_all(b"vault-terminal-secret-\xff\n").unwrap();
        let status = child.wait().unwrap();
        assert!(!status.success(), "unexpected success: {status}");
        let after = tcgetattr(&master).unwrap();
        let output = output_reader.join().unwrap().unwrap();
        assert_eq!(
            before.local_modes & !LocalModes::PENDIN,
            after.local_modes & !LocalModes::PENDIN
        );
        assert!(!output
            .windows(b"vault-terminal-secret".len())
            .any(|window| window == b"vault-terminal-secret"));
        assert!(String::from_utf8_lossy(&output).contains("invalid UTF-8"));
    }

    #[test]
    fn terminal_interrupt_restores_settings_without_storing() {
        let (mut master, slave) = open_pty().unwrap();
        let before = tcgetattr(&slave).unwrap();
        let output_reader = thread::spawn({
            let reader = master.try_clone().unwrap();
            move || read_terminal_output(reader)
        });
        let mut child = launch_isset(&slave).unwrap();
        drop(slave);
        wait_for_hidden_echo(&master).unwrap();
        let result = unsafe { kill(child.id() as c_int, 2) };
        assert_eq!(result, 0);
        let deadline = Instant::now() + Duration::from_secs(2);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = master.write_all(b"\xff\n");
                let _ = child.wait();
                panic!("terminal input did not stop after SIGINT");
            }
            thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(status.code(), Some(130));
        let after = tcgetattr(&master).unwrap();
        let _ = output_reader.join().unwrap().unwrap();
        assert_eq!(
            before.local_modes & !LocalModes::PENDIN,
            after.local_modes & !LocalModes::PENDIN
        );
    }

    #[test]
    fn terminal_suspend_restores_settings_until_resume_and_continues_input() {
        let (mut master, slave) = open_pty().unwrap();
        let before = tcgetattr(&slave).unwrap();
        let output_reader = thread::spawn({
            let reader = master.try_clone().unwrap();
            move || read_terminal_output(reader)
        });
        let mut child = launch_isset_with_default_tstp(&slave).unwrap();
        drop(slave);
        wait_for_hidden_echo(&master).unwrap();
        master.write_all(b"vault-suspend-secret").unwrap();
        assert_eq!(unsafe { kill(child.id() as c_int, SIGTSTP) }, 0);

        let event = wait_for_child_event(child.id() as c_int).unwrap();
        let stopped = event.is_some_and(is_stopped);
        let stopped_settings = tcgetattr(&master).ok();
        let (final_status, resumed, resumed_in_silent_mode) =
            if event.is_some_and(|status| !is_stopped(status)) {
                let wait_result = child.wait();
                assert!(wait_result.is_err(), "waitpid already reaped the child");
                (std::process::ExitStatus::from_raw(event.unwrap()), false, false)
            } else {
                let resumed = unsafe { kill(child.id() as c_int, SIGCONT) } == 0;
                let resumed_in_silent_mode = wait_for_hidden_echo(&master).is_ok();
                let _ = master.write_all(b"-after-resume-\xff\n");
                (child.wait().unwrap(), resumed, resumed_in_silent_mode)
            };
        let after = tcgetattr(&master).unwrap();
        let output = output_reader.join().unwrap().unwrap();
        assert!(stopped, "process did not stop for SIGTSTP: {event:?}");
        assert!(resumed, "terminal reader did not resume after SIGCONT");
        assert!(resumed_in_silent_mode, "terminal input did not resume silently");
        let stopped_settings = stopped_settings.unwrap();
        assert_eq!(
            before.local_modes & !LocalModes::PENDIN,
            stopped_settings.local_modes & !LocalModes::PENDIN
        );
        assert!(!final_status.success());
        assert_eq!(
            before.local_modes & !LocalModes::PENDIN,
            after.local_modes & !LocalModes::PENDIN
        );
        assert!(!output
            .windows(b"vault-suspend-secret".len())
            .any(|window| window == b"vault-suspend-secret"));
        assert!(String::from_utf8_lossy(&output).contains("invalid UTF-8"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn controlling_tty_passphrase_is_independent_of_piped_secrets_and_exec_prompts_once() {
        let data_home = TestDataHome::new().unwrap();
        let (mut master, slave) = open_pty().unwrap();
        let (sender, chunks) = mpsc::channel();
        let reader_fd = master.try_clone().unwrap();
        let reader = thread::spawn(move || read_terminal_chunks(reader_fd, sender));
        let mut set = launch_with_controlling_tty(
            &slave,
            data_home.path(),
            &["set", "TOKEN"],
            Stdio::piped(),
        )
        .unwrap();
        drop(slave);
        set.stdin
            .take()
            .unwrap()
            .write_all(b"pipe-secret")
            .unwrap();
        let passphrase = "test master passphrase";
        let mut terminal_output = Vec::new();
        wait_for_prompt(
            &mut master,
            &chunks,
            &mut terminal_output,
            "Create master passphrase: ",
            passphrase,
        )
        .unwrap();
        wait_for_prompt(
            &mut master,
            &chunks,
            &mut terminal_output,
            "Confirm master passphrase: ",
            passphrase,
        )
        .unwrap();
        assert!(set.wait_with_output().unwrap().status.success());
        drop(master);
        let terminal_output = finish_terminal_output(chunks, terminal_output).unwrap();
        reader.join().unwrap();
        assert!(!terminal_output
            .windows(passphrase.len())
            .any(|window| window == passphrase.as_bytes()));
        assert!(!terminal_output
            .windows(b"pipe-secret".len())
            .any(|window| window == b"pipe-secret"));

        let (mut master, slave) = open_pty().unwrap();
        let (sender, chunks) = mpsc::channel();
        let reader_fd = master.try_clone().unwrap();
        let reader = thread::spawn(move || read_terminal_chunks(reader_fd, sender));
        let mut second_set = launch_with_controlling_tty(
            &slave,
            data_home.path(),
            &["isset", "DATABASE_URL"],
            Stdio::piped(),
        )
        .unwrap();
        drop(slave);
        second_set
            .stdin
            .take()
            .unwrap()
            .write_all(b"database-secret")
            .unwrap();
        let mut second_set_terminal_output = Vec::new();
        wait_for_prompt(
            &mut master,
            &chunks,
            &mut second_set_terminal_output,
            "Master passphrase: ",
            passphrase,
        )
        .unwrap();
        assert!(second_set.wait_with_output().unwrap().status.success());
        drop(master);
        finish_terminal_output(chunks, second_set_terminal_output).unwrap();
        reader.join().unwrap();

        let headless_get = launch_headless(
            data_home.path(),
            &["get", "TOKEN"],
            Stdio::null(),
        )
        .unwrap()
        .wait_with_output()
        .unwrap();
        assert!(!headless_get.status.success());
        assert!(headless_get.stdout.is_empty());
        assert!(String::from_utf8_lossy(&headless_get.stderr)
            .contains("controlling terminal is required"));

        let (mut master, slave) = open_pty().unwrap();
        let (sender, chunks) = mpsc::channel();
        let reader_fd = master.try_clone().unwrap();
        let reader = thread::spawn(move || read_terminal_chunks(reader_fd, sender));
        let exec = launch_with_controlling_tty(
            &slave,
            data_home.path(),
            &[
                "TOKEN",
                "DATABASE_URL",
                "--",
                "sh",
                "-c",
                "printf '%s:%s' \"$TOKEN\" \"$DATABASE_URL\"",
            ],
            Stdio::null(),
        )
        .unwrap();
        drop(slave);
        let mut exec_terminal_output = Vec::new();
        wait_for_prompt(
            &mut master,
            &chunks,
            &mut exec_terminal_output,
            "Master passphrase: ",
            passphrase,
        )
        .unwrap();
        let exec_output = exec.wait_with_output().unwrap();
        assert!(exec_output.status.success());
        assert_eq!(exec_output.stdout, b"pipe-secret:database-secret");
        drop(master);
        let exec_terminal_output = finish_terminal_output(chunks, exec_terminal_output).unwrap();
        reader.join().unwrap();
        assert_eq!(
            String::from_utf8_lossy(&exec_terminal_output)
                .matches("Master passphrase: ")
                .count(),
            1
        );
        assert!(!exec_terminal_output
            .windows(passphrase.len())
            .any(|window| window == passphrase.as_bytes()));

        let cached_get = launch_headless(
            data_home.path(),
            &["get", "TOKEN"],
            Stdio::null(),
        )
        .unwrap()
        .wait_with_output()
        .unwrap();
        assert!(!cached_get.status.success(), "ordinary read must not create a lease");
        assert!(cached_get.stdout.is_empty());
        assert!(String::from_utf8_lossy(&cached_get.stderr)
            .contains("controlling terminal is required"));

        let listed = launch_headless(data_home.path(), &["ls"], Stdio::null())
            .unwrap()
            .wait_with_output()
            .unwrap();
        assert!(listed.status.success());
        assert_eq!(listed.stdout, b"DATABASE_URL\nTOKEN\n");

        let removed = launch_headless(
            data_home.path(),
            &["rm", "DATABASE_URL"],
            Stdio::null(),
        )
        .unwrap()
        .wait_with_output()
        .unwrap();
        assert!(removed.status.success());
    }

    #[cfg(target_os = "linux")]
    struct TestChild(Option<Child>);

    #[cfg(target_os = "linux")]
    impl TestChild {
        fn finish(mut self) -> std::process::Output {
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                let child = self.0.as_mut().unwrap();
                if let Some(status) = child.try_wait().unwrap() {
                    return std::process::Output {
                        status,
                        stdout: child.stdout.take().map_or_else(Vec::new, |pipe| drain_child_pipe(pipe, deadline)),
                        stderr: child.stderr.take().map_or_else(Vec::new, |pipe| drain_child_pipe(pipe, deadline)),
                    };
                }
                assert!(Instant::now() < deadline, "vault child timed out");
                thread::sleep(Duration::from_millis(10));
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn drain_child_pipe(mut pipe: impl Read + std::os::fd::AsFd, deadline: Instant) -> Vec<u8> {
        use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
        fcntl_setfl(&pipe, fcntl_getfl(&pipe).unwrap() | OFlags::NONBLOCK).unwrap();
        let mut output = Vec::new();
        let mut chunk = [0; 1024];
        loop {
            assert!(Instant::now() < deadline, "vault child output did not close");
            match pipe.read(&mut chunk) {
                Ok(0) => return output,
                Ok(n) => {
                    output.extend_from_slice(&chunk[..n]);
                    assert!(output.len() <= 4096, "unexpectedly large synthetic test output");
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => panic!("read vault child output: {error}"),
            }
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for TestChild {
        fn drop(&mut self) {
            if let Some(child) = self.0.as_mut() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    // Real authentication with the option to start another process while one
    // command is waiting at a normal prompt. No auth or daemon test mode.
    #[cfg(target_os = "linux")]
    struct PendingAuth {
        child: TestChild,
        master: File,
        chunks: Receiver<Vec<u8>>,
        reader: thread::JoinHandle<()>,
        transcript: Vec<u8>,
    }

    #[cfg(target_os = "linux")]
    impl PendingAuth {
        fn start(home: &TestDataHome, args: &[&str], input: Option<&[u8]>, pty: (File, File)) -> Self {
            let (master, slave) = pty;
            let (sender, chunks) = mpsc::channel();
            let reader_fd = master.try_clone().unwrap();
            let stdin = if input.is_some() { Stdio::piped() } else { Stdio::null() };
            let mut child = TestChild(Some(launch_with_controlling_tty(&slave, home.path(), args, stdin).unwrap()));
            let reader = thread::spawn(move || read_terminal_chunks(reader_fd, sender));
            drop(slave);
            if let Some(bytes) = input {
                child.0.as_mut().unwrap().stdin.take().unwrap().write_all(bytes).unwrap();
            }
            Self { child, master, chunks, reader, transcript: Vec::new() }
        }

        fn observe(&mut self, prompt: &str) {
            observe_prompt(&self.master, &self.chunks, &mut self.transcript, prompt, true).unwrap();
        }

        fn answer(&mut self, response: &str) {
            self.master.write_all(response.as_bytes()).unwrap();
            self.master.write_all(b"\n").unwrap();
        }

        fn finish(self, prompts: &[(&str, &str)]) -> std::process::Output {
            let Self { child, master, chunks, reader, transcript } = self;
            let mut result = child.finish();
            drop(master);
            let transcript = finish_terminal_output(chunks, transcript).unwrap();
            reader.join().unwrap();
            for (_, response) in prompts {
                assert!(!transcript.windows(response.len()).any(|w| w == response.as_bytes()), "passphrase echoed");
            }
            if !result.status.success() {
                result.stderr.extend_from_slice(&transcript);
            }
            result
        }
    }

    #[cfg(target_os = "linux")]
    fn authenticated(
        home: &TestDataHome, args: &[&str], input: Option<&[u8]>, prompts: &[(&str, &str)],
    ) -> std::process::Output {
        let mut pending = PendingAuth::start(home, args, input, open_pty().unwrap());
        for (prompt, response) in prompts {
            pending.observe(prompt);
            pending.answer(response);
        }
        pending.finish(prompts)
    }

    #[cfg(target_os = "linux")]
    fn overlapping_auth(
        home: &TestDataHome,
        first: (&[&str], Option<&[u8]>),
        second: (&[&str], Option<&[u8]>),
        passphrase: &str,
    ) -> (std::process::Output, std::process::Output) {
        let login = "Master passphrase: ";
        let prompts = [(login, passphrase)];
        let first_pty = open_pty().unwrap();
        let second_pty = open_pty().unwrap();
        let mut first = PendingAuth::start(home, first.0, first.1, first_pty);
        // The first command holds the store lock at its prompt.
        first.observe(login);
        let mut second = PendingAuth::start(home, second.0, second.1, second_pty);
        assert!(second.child.0.as_mut().unwrap().try_wait().unwrap().is_none());
        first.answer(passphrase);
        let first = first.finish(&prompts);
        second.observe(login);
        second.answer(passphrase);
        (first, second.finish(&prompts))
    }

    #[cfg(target_os = "linux")]
    fn overlapping_read_and_change(
        home: &TestDataHome, change: &[&str],
    ) -> (std::process::Output, std::process::Output) {
        use rustix::fs::{FlockOperation, flock};
        let gate = File::open(home.path()).unwrap();
        flock(&gate, FlockOperation::LockExclusive).unwrap();
        let mut read = TestChild(Some(launch_headless(home.path(), &["get", "A"], Stdio::null()).unwrap()));
        let mut change = TestChild(Some(launch_headless(home.path(), change, Stdio::null()).unwrap()));
        // Both public operations are in flight before the store is available.
        assert!(read.0.as_mut().unwrap().try_wait().unwrap().is_none());
        assert!(change.0.as_mut().unwrap().try_wait().unwrap().is_none());
        drop(gate);
        (read.finish(), change.finish())
    }

    // Cleanup on panic as well as success; no real store or credentials are used.
    #[cfg(target_os = "linux")]
    struct Revoke<'a>(&'a TestDataHome);

    #[cfg(target_os = "linux")]
    impl Drop for Revoke<'_> {
        fn drop(&mut self) {
            if let Ok(mut child) = launch_headless(self.0.path(), &["lock"], Stdio::null()) {
                let deadline = Instant::now() + Duration::from_secs(10);
                while Instant::now() < deadline {
                    if matches!(child.try_wait(), Ok(Some(_))) { return; }
                    thread::sleep(Duration::from_millis(10));
                }
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn headless(home: &TestDataHome, args: &[&str]) -> std::process::Output {
        TestChild(Some(launch_headless(home.path(), args, Stdio::null()).unwrap())).finish()
    }

    // The store the CLI creates costs seconds of scrypt per authentication. Stores
    // that do not test that cost start from an identity sealed with a cheap one.
    #[cfg(target_os = "linux")]
    fn seed_store_with_cheap_passphrase(home: &TestDataHome, passphrase: &str) {
        use age::secrecy::{ExposeSecret, SecretString};
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        let store = home.path().join("vault");
        let mut directory = std::fs::DirBuilder::new();
        directory.recursive(true).mode(0o700).create(store.join("secrets")).unwrap();
        let identity = age::x25519::Identity::generate();
        let mut wrapper = age::scrypt::Recipient::new(SecretString::from(passphrase.to_owned()));
        wrapper.set_work_factor(2);
        let private_key = format!("{}\n", identity.to_string().expose_secret());
        let sealed = age::encrypt(&wrapper, private_key.as_bytes()).unwrap();
        let recipient = format!("{}\n", identity.to_public());
        for (name, contents) in [
            ("identity.age", sealed.as_slice()),
            ("recipient", recipient.as_bytes()),
            (".named-leases-v1", b"named-leases-v1\n"),
        ] {
            let mut options = std::fs::OpenOptions::new();
            let mut file = options.write(true).create_new(true).mode(0o600).open(store.join(name)).unwrap();
            file.write_all(contents).unwrap();
        }
    }

    /// The process that serves this disposable store's leases.
    #[cfg(target_os = "linux")]
    fn lease_daemon(home: &TestDataHome) -> c_int {
        use std::os::fd::AsRawFd;
        let stream = std::os::unix::net::UnixStream::connect(home.path().join("vault/leases.sock")).unwrap();
        let mut peer = libc::ucred { pid: 0, uid: 0, gid: 0 };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: valid writable buffer for this test's own connected socket.
        assert_eq!(unsafe { libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET,
            libc::SO_PEERCRED, (&mut peer as *mut libc::ucred).cast(), &mut len) }, 0);
        assert!(peer.pid > 1 && peer.pid != std::process::id() as libc::pid_t);
        assert_eq!(peer.uid, unsafe { libc::geteuid() });
        peer.pid
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn named_lease_lifecycle_is_fully_headless() {
        let home = TestDataHome::new().unwrap();
        let passphrase = "synthetic test master passphrase";
        let auth = [("Master passphrase: ", passphrase)];
        let run = |args: &[&str]| headless(&home, args);
        let success = |out: std::process::Output| {
            assert!(out.status.success(), "expected success, status {:?}, stderr {:?}", out.status, String::from_utf8_lossy(&out.stderr));
            String::from_utf8(out.stdout).unwrap()
        };
        let denied = |out: std::process::Output| {
            assert!(!out.status.success());
            assert!(out.stdout.is_empty(), "denied request returned data or launched its child");
        };
        let _revoke = Revoke(&home);

        success(authenticated(&home, &["isset", "A"], Some(b"value-a"), &[
            ("Create master passphrase: ", passphrase), ("Confirm master passphrase: ", passphrase)
        ]));
        let sealed = std::fs::read(home.path().join("vault/identity.age")).unwrap();
        let header = String::from_utf8_lossy(&sealed);
        let stanza = header.lines().find(|line| line.starts_with("-> scrypt ")).unwrap();
        let work_factor: u8 = stanza.rsplit(' ').next().unwrap().parse().unwrap();
        assert!(work_factor >= 10, "the CLI sealed its identity with a cheap work factor {work_factor}");
        success(authenticated(&home, &["isset", "B"], Some(b"value-b"), &auth));
        denied(run(&["get", "A"]));
        let mut one_shot = Vec::new();
        for _ in 0..3 {
            let start = Instant::now();
            let out = authenticated(&home, &["get", "A"], None, &auth);
            one_shot.push(start.elapsed());
            assert_eq!(success(out), "value-a\n");
            denied(run(&["get", "A"]));
            assert_eq!(run(&["status"]).status.code(), Some(1));
        }

        denied(authenticated(&home, &["unlock", "A", "--for", "1h"], None, &[("Master passphrase: ", "incorrect test passphrase")]));
        denied(run(&["get", "A"]));
        let start = Instant::now();
        let a = success(authenticated(&home, &["unlock", "A", "--for", "1h"], None, &auth));
        let first_unlock = start.elapsed();
        assert!(a.starts_with("A: unlocked lease "));
        assert_eq!(success(run(&["status", "A"])), a);
        assert_eq!(success(run(&["get", "A"])), "value-a\n");
        denied(run(&["get", "B"]));
        denied(run(&["A", "B", "--", "sh", "-c", "printf SHOULD_NOT_RUN"]));
        assert_eq!(success(run(&["A", "--", "sh", "-c", "printf '%s' \"$A\""])), "value-a");
        assert_eq!(success(run(&["status", "A"])), a);
        denied(run(&["unlock", "A", "MISSING", "--for", "2h"]));
        assert_eq!(success(run(&["status", "A"])), a, "failed multi-key unlock must not mutate an existing lease");
        assert_eq!(run(&["status", "MISSING"]).status.code(), Some(1));

        let b = success(authenticated(&home, &["unlock", "B", "--for", "2h"], None, &auth));
        assert!(b.starts_with("B: unlocked lease "));
        assert_eq!(success(run(&["status", "A"])), a);
        denied(run(&["A", "MISSING", "--", "sh", "-c", "printf SHOULD_NOT_RUN"]));
        let mut warm_get = Vec::new();
        let mut warm_exec = Vec::new();
        for _ in 0..24 {
            let start = Instant::now();
            let out = run(&["get", "A"]);
            warm_get.push(start.elapsed());
            assert_eq!(success(out), "value-a\n");
            let start = Instant::now();
            let out = run(&["A", "B", "--", "sh", "-c", "printf '%s:%s' \"$A\" \"$B\""]);
            warm_exec.push(start.elapsed());
            assert_eq!(success(out), "value-a:value-b");
        }
        assert_eq!(success(run(&["status", "A"])), a);
        assert_eq!(success(run(&["status", "B"])), b);
        let renewed = success(authenticated(&home, &["unlock", "A", "--for", "30m"], None, &auth));
        assert_ne!(renewed, a);
        assert_eq!(success(run(&["status", "B"])), b);
        success(run(&["lock", "A"]));
        denied(run(&["get", "A"]));
        assert_eq!(success(run(&["get", "B"])), "value-b\n");

        success(authenticated(&home, &["isset", "B"], Some(b"replacement"), &auth));
        denied(run(&["get", "B"]));
        success(authenticated(&home, &["unlock", "A", "B", "--for", "1h"], None, &auth));
        assert_eq!(success(run(&["get", "B"])), "replacement\n");
        success(run(&["rm", "A"]));
        denied(run(&["get", "A"]));
        success(authenticated(&home, &["isset", "A"], Some(b"recreated"), &auth));
        denied(run(&["get", "A"]));
        assert_eq!(success(run(&["get", "B"])), "replacement\n");

        // A different store with an identically named key cannot use this store's lease.
        let other = TestDataHome::new().unwrap();
        let _other_revoke = Revoke(&other);
        seed_store_with_cheap_passphrase(&other, passphrase);
        success(authenticated(&other, &["isset", "B"], Some(b"other-store"), &auth));
        denied(headless(&other, &["get", "B"]));
        success(authenticated(&other, &["unlock", "B", "--for", "1h"], None, &auth));
        assert_eq!(success(headless(&other, &["get", "B"])), "other-store\n");
        assert_eq!(success(run(&["get", "B"])), "replacement\n");
        success(headless(&other, &["lock"]));
        assert_eq!(success(run(&["get", "B"])), "replacement\n");

        success(run(&["lock"]));
        denied(run(&["get", "B"]));
        assert_eq!(run(&["status"]).status.code(), Some(1));
        success(authenticated(&home, &["unlock", "A", "--for", "1h"], None, &auth));
        assert_eq!(success(run(&["get", "A"])), "recreated\n");
        // Exercise daemon shutdown and stale socket restart without any real
        // credentials or process outside this disposable store.
        assert_eq!(unsafe { kill(lease_daemon(&home), libc::SIGKILL) }, 0);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if run(&["status"]).status.code() == Some(1) { break; }
            assert!(Instant::now() < deadline, "daemon did not exit");
            thread::sleep(Duration::from_millis(10));
        }
        denied(run(&["get", "A"]));
        let start = Instant::now();
        success(authenticated(&home, &["unlock", "A", "--for", "1h"], None, &auth));
        let restart_unlock = start.elapsed();
        assert_eq!(success(run(&["get", "A"])), "recreated\n");

        success(run(&["purge"]));
        assert_eq!(run(&["status"]).status.code(), Some(1));
        denied(run(&["get", "A"]));

        // Report child process and prompt-handling time, not daemon-only or cold-disk latency.
        if std::env::var_os("VAULT_TEST_RELEASE_BINARY").is_some() {
            fn timing(label: &str, samples: &mut [Duration]) {
                samples.sort_unstable();
                let percentile = |p: usize| samples[(p * samples.len()).div_ceil(100) - 1].as_micros();
                eprintln!(
                    "vault dist PTY timing: {label} n={} p50_us={} p95_us={}",
                    samples.len(), percentile(50), percentile(95),
                );
            }
            timing("authenticated_one_shot", &mut one_shot);
            timing("warm_leased_get", &mut warm_get);
            timing("warm_two_name_exec", &mut warm_exec);
            timing("authenticated_unlock_with_first_daemon", &mut [first_unlock]);
            timing("authenticated_unlock_with_daemon_restart", &mut [restart_unlock]);
        }

        for _ in 0..3 {
            let race = TestDataHome::new().unwrap();
            let _race_revoke = Revoke(&race);
            let run = |args: &[&str]| headless(&race, args);
            seed_store_with_cheap_passphrase(&race, passphrase);
            success(authenticated(&race, &["isset", "A"], Some(b"original"), &auth));
            success(authenticated(&race, &["isset", "B"], Some(b"control"), &auth));
            assert_eq!(run(&["status"]).status.code(), Some(1));
            let unlock_a = (&["unlock", "A", "--for", "1h"][..], None);
            let set_a = (&["isset", "A"][..], Some(b"replacement".as_slice()));
            let (a, b) = overlapping_auth(
                &race, unlock_a, (&["unlock", "B", "--for", "2h"], None), passphrase,
            );
            assert_eq!(success(run(&["status", "A"])), success(a));
            let b = success(b);
            assert_eq!(success(run(&["status", "B"])), b);
            assert_eq!(success(run(&["get", "A"])), "original\n");

            let (a, set) = overlapping_auth(&race, unlock_a, set_a, passphrase);
            success(a);
            success(set);
            denied(run(&["get", "A"]));

            let (set, a) = overlapping_auth(&race, set_a, unlock_a, passphrase);
            success(set);
            assert_eq!(success(run(&["status", "A"])), success(a));
            assert_eq!(success(run(&["get", "A"])), "replacement\n");

            for (change, missing) in [(["lock", "A"], false), (["rm", "A"], true)] {
                success(authenticated(&race, unlock_a.0, None, &auth));
                let (raced, changed) = overlapping_read_and_change(&race, &change);
                success(changed);
                let check_denial = |out: std::process::Output| {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    let expected = if missing { "not found" } else { "controlling terminal is required" };
                    assert!(stderr.contains(expected), "unexpected denial: {stderr}");
                    denied(out);
                };
                if raced.status.success() {
                    assert_eq!(raced.stdout, b"replacement\n");
                } else {
                    check_denial(raced);
                }
                check_denial(run(&["get", "A"]));
                assert_eq!(run(&["status", "A"]).status.code(), Some(1));
                assert_eq!(success(run(&["get", "B"])), "control\n");
                assert_eq!(success(run(&["status", "B"])), b);
            }
            success(authenticated(&race, &["isset", "A"], Some(b"new"), &auth));
            denied(run(&["get", "A"]));
            success(run(&["purge"]));
        }
        eprintln!("vault concurrent named lifecycle: 3 rounds passed");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_command_left_at_its_prompt_stops_neither_lock_nor_leased_reads() {
        let home = TestDataHome::new().unwrap();
        let passphrase = "synthetic test master passphrase";
        let login = "Master passphrase: ";
        let auth = [(login, passphrase)];
        seed_store_with_cheap_passphrase(&home, passphrase);
        for name in ["A", "B"] {
            assert!(authenticated(&home, &["isset", name], Some(b"value"), &auth).status.success());
        }
        let _revoke = Revoke(&home);
        for (args, input) in [
            (&["get", "B"][..], None), (&["isset", "B"], Some(b"value".as_slice())), (&["unlock", "B", "--for", "1h"], None),
        ] {
            assert!(authenticated(&home, &["unlock", "A", "--for", "1h"], None, &auth).status.success());
            let mut waiting = PendingAuth::start(&home, args, input, open_pty().unwrap());
            waiting.observe(login);
            assert_eq!(headless(&home, &["get", "A"]).stdout, b"value\n", "{args:?}");
            assert!(headless(&home, &["status", "A"]).status.success(), "{args:?}");
            let mut lock = launch_headless(home.path(), &["lock"], Stdio::null()).unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            while headless(&home, &["status"]).status.code() != Some(1) {
                assert!(Instant::now() < deadline, "{args:?} kept lock from revoking");
                thread::sleep(Duration::from_millis(10));
            }
            // What the other command grants after that is revoked too, before lock reports success.
            assert!(lock.try_wait().unwrap().is_none());
            waiting.answer(passphrase);
            assert!(waiting.finish(&auth).status.success());
            assert!(lock.wait().unwrap().success());
            assert_eq!(headless(&home, &["status"]).status.code(), Some(1), "{args:?}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_client_that_comes_as_the_idle_daemon_ends_is_answered() {
        let home = TestDataHome::new().unwrap();
        let passphrase = "synthetic test master passphrase";
        let auth = [("Master passphrase: ", passphrase)];
        seed_store_with_cheap_passphrase(&home, passphrase);
        assert!(authenticated(&home, &["isset", "A"], Some(b"value"), &auth).status.success());
        assert!(authenticated(&home, &["unlock", "A", "--for", "1h"], None, &auth).status.success());
        let _revoke = Revoke(&home);
        let daemon = lease_daemon(&home);
        assert!(headless(&home, &["lock"]).status.success());
        // Held still, the daemon wakes to a client that waits and an idle time that has run out.
        assert_eq!(unsafe { kill(daemon, libc::SIGSTOP) }, 0);
        let status = TestChild(Some(launch_headless(home.path(), &["status"], Stdio::null()).unwrap()));
        thread::sleep(Duration::from_millis(3200));
        assert_eq!(unsafe { kill(daemon, libc::SIGCONT) }, 0);
        let status = status.finish();
        assert_eq!((status.status.code(), status.stdout.as_slice()), (Some(1), b"locked\n".as_slice()),
            "{}", String::from_utf8_lossy(&status.stderr));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_lease_daemon_keeps_nothing_that_its_caller_had_open() {
        let home = TestDataHome::new().unwrap();
        let passphrase = "synthetic test master passphrase";
        let auth = [("Master passphrase: ", passphrase)];
        seed_store_with_cheap_passphrase(&home, passphrase);
        assert!(authenticated(&home, &["isset", "A"], Some(b"value"), &auth).status.success());
        let _revoke = Revoke(&home);
        // What a script has with "exec 9>job.lock; flock 9": a locked file that every program it starts inherits.
        let path = home.path().join("job.lock");
        let file = File::create(&path).unwrap();
        rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive).unwrap();
        rustix::io::fcntl_setfd(&file, rustix::io::FdFlags::empty()).unwrap();
        assert!(authenticated(&home, &["unlock", "A", "--for", "1h"], None, &auth).status.success());
        drop(file);
        let next_job = File::open(&path).unwrap();
        // Programs that other tests start just now may have it for a moment, too.
        let deadline = Instant::now() + Duration::from_secs(5);
        while rustix::fs::flock(&next_job, rustix::fs::FlockOperation::NonBlockingLockExclusive).is_err() {
            assert!(Instant::now() < deadline, "the daemon holds its caller's lock");
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(headless(&home, &["get", "A"]).stdout, b"value\n");
        assert_eq!(std::fs::read_link(format!("/proc/{}/cwd", lease_daemon(&home))).unwrap(), std::path::Path::new("/"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_control_key_in_a_typed_value_stores_nothing() {
        let home = TestDataHome::new().unwrap();
        // Ctrl-U to start again, Ctrl-H, Ctrl-D to end, and the left arrow. A tab may belong to a value.
        for (keys, refused) in [
            (&b"wrong\x15right\n"[..], true), (b"ax\x08b\n", true), (b"abc\x04\n", true), (b"ab\x1b[D\n", true),
            (b"a\tb\x7f\n", false),
        ] {
            let (mut master, slave) = open_pty().unwrap();
            let stdin = Stdio::from(slave.try_clone().unwrap());
            let set = TestChild(Some(launch_with_controlling_tty(&slave, home.path(), &["set", "A"], stdin).unwrap()));
            drop(slave);
            let (sender, chunks) = mpsc::channel();
            let reader = thread::spawn({ let master = master.try_clone().unwrap(); move || read_terminal_chunks(master, sender) });
            let mut seen = Vec::new();
            observe_prompt(&master, &chunks, &mut seen, "Enter value for A: ", true).unwrap();
            master.write_all(keys).unwrap();
            if !refused {
                // It goes on to the passphrase, and ends there.
                observe_prompt(&master, &chunks, &mut seen, "Create master passphrase: ", true).unwrap();
                master.write_all(b"\x03").unwrap();
            }
            let status = set.finish().status;
            drop(master);
            let seen = finish_terminal_output(chunks, seen).unwrap();
            reader.join().unwrap();
            assert_eq!(status.code(), Some(1), "{keys:?}");
            assert_eq!(String::from_utf8_lossy(&seen).contains("nothing stored"), refused, "{keys:?}");
            assert!(!home.path().join("vault").exists());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_running_command_gets_the_signals_sent_to_vault_and_vault_waits_for_it() {
        let home = TestDataHome::new().unwrap();
        // A command that ends in its own time, with a status that tells which signal it got.
        let script = "for s in 1 2 3 15; do trap \"sleep 0.2; echo ended; exit $((s + 40))\" $s; done; \
            echo ready; for i in $(seq 100); do sleep 0.05; done; echo not reached";
        for signal in [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGTERM] {
            let mut child = launch_headless(home.path(), &["--", "sh", "-c", script], Stdio::null()).unwrap();
            let mut output = child.stdout.take().unwrap();
            let mut ready = [0; 6];
            output.read_exact(&mut ready).unwrap();
            assert_eq!(unsafe { kill(child.id() as c_int, signal) }, 0);
            let mut rest = String::new();
            let status = child.wait().unwrap();
            output.read_to_string(&mut rest).unwrap();
            assert_eq!((status.code(), rest.as_str()), (Some(40 + signal), "ended\n"));
        }

        // Ctrl-C at the terminal reaches the command once, and vault doesn't leave before it.
        let (mut master, slave) = open_pty().unwrap();
        let script = "trap 'n=$((n + 1))' 2; echo ready; for i in 1 2 3 4 5 6; do sleep 0.05; done; echo $n; exit 9";
        let mut child = launch_with_controlling_tty(&slave, home.path(), &["--", "sh", "-c", script], Stdio::null()).unwrap();
        let mut output = child.stdout.take().unwrap();
        let mut ready = [0; 6];
        output.read_exact(&mut ready).unwrap();
        master.write_all(b"\x03").unwrap();
        let status = child.wait().unwrap();
        let mut rest = String::new();
        output.read_to_string(&mut rest).unwrap();
        assert_eq!((status.code(), rest.as_str()), (Some(9), "1\n"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn invalid_linux_name_fails_before_reading_piped_input() {
        let data_home = TestDataHome::new().unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_vault"))
            .args(["set", "INVALID-NAME"])
            .env("XDG_DATA_HOME", data_home.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let held_stdin = child.stdin.take().unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while child.try_wait().unwrap().is_none() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        let status = child.try_wait().unwrap();
        drop(held_stdin);
        if status.is_none() {
            child.kill().unwrap();
            let _ = child.wait();
            panic!("vault blocked while reading input for an invalid name");
        }
        let output = child.wait_with_output().unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("invalid secret name"));
        assert!(!data_home.path().join("vault").exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn piped_secret_over_the_limit_fails_without_initializing_the_store() {
        let data_home = TestDataHome::new().unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_vault"))
            .args(["isset", "TOKEN"])
            .env("XDG_DATA_HOME", data_home.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let too_large = vec![b'x'; 16 * 1024 * 1024 + 1];
        let _ = input.write_all(&too_large);
        drop(input);
        let output = child.wait_with_output().unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("input exceeds 16 MiB limit"));
        assert!(!data_home.path().join("vault").exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pinned_rage_interoperates_with_vault_age_files() {
        let rage = match std::env::var_os("RAGE") {
            Some(path) => std::path::PathBuf::from(path),
            None => match Command::new("rage").arg("--version").output() {
                Ok(output) if output.status.success() => std::path::PathBuf::from("rage"),
                _ => {
                    missing_prerequisite("rage 0.12.1 is unavailable");
                    return;
                }
            },
        };
        let version = Command::new(&rage).arg("--version").output();
        if !matches!(version, Ok(output) if output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == "rage 0.12.1") {
            missing_prerequisite("rage 0.12.1 is required");
            return;
        }

        let data_home = TestDataHome::new().unwrap();
        let passphrase = "rage interoperability passphrase";
        let (mut master, slave) = open_pty().unwrap();
        let (sender, chunks) = mpsc::channel();
        let reader = thread::spawn({
            let reader = master.try_clone().unwrap();
            move || read_terminal_chunks(reader, sender)
        });
        let mut set = launch_with_controlling_tty(
            &slave,
            data_home.path(),
            &["set", "TOKEN"],
            Stdio::piped(),
        )
        .unwrap();
        drop(slave);
        set.stdin
            .take()
            .unwrap()
            .write_all(b"vault generated value")
            .unwrap();
        let mut terminal_output = Vec::new();
        wait_for_prompt(
            &mut master,
            &chunks,
            &mut terminal_output,
            "Create master passphrase: ",
            passphrase,
        )
        .unwrap();
        wait_for_prompt(
            &mut master,
            &chunks,
            &mut terminal_output,
            "Confirm master passphrase: ",
            passphrase,
        )
        .unwrap();
        assert!(set.wait_with_output().unwrap().status.success());
        drop(master);
        let terminal_output = finish_terminal_output(chunks, terminal_output).unwrap();
        reader.join().unwrap();
        assert!(!terminal_output
            .windows(passphrase.len())
            .any(|window| window == passphrase.as_bytes()));

        let store = data_home.path().join("vault");
        let identity_path = store.join("identity.age");
        let secret_path = store.join("secrets/TOKEN.age");
        let vault_ciphertext = std::fs::read(&secret_path).unwrap();
        assert!(vault_ciphertext.starts_with(b"age-encryption.org/v1\n"));
        assert!(!vault_ciphertext.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----"));

        let (mut master, slave) = open_pty().unwrap();
        let (sender, chunks) = mpsc::channel();
        let reader = thread::spawn({
            let reader = master.try_clone().unwrap();
            move || read_terminal_chunks(reader, sender)
        });
        let identity_arg = identity_path.to_str().unwrap();
        let decrypt_identity = launch_binary_with_controlling_tty(
            rage.as_os_str(),
            &slave,
            data_home.path(),
            &["--decrypt", identity_arg],
            &[("PINENTRY_PROGRAM", "")],
            Stdio::null(),
        )
        .unwrap();
        drop(slave);
        let mut terminal_output = Vec::new();
        wait_for_prompt_with_mode(
            &mut master,
            &chunks,
            &mut terminal_output,
            "Type passphrase",
            passphrase,
            false,
        )
        .unwrap();
        let rage_identity = decrypt_identity.wait_with_output().unwrap();
        assert!(rage_identity.status.success());
        assert!(rage_identity.stdout.starts_with(b"AGE-SECRET-KEY-1"));
        drop(master);
        let terminal_output = finish_terminal_output(chunks, terminal_output).unwrap();
        reader.join().unwrap();
        assert!(!terminal_output
            .windows(passphrase.len())
            .any(|window| window == passphrase.as_bytes()));

        let mut decrypt_vault_secret = Command::new(&rage)
            .args(["--decrypt", "--identity", "-"])
            .arg(&secret_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        decrypt_vault_secret
            .stdin
            .take()
            .unwrap()
            .write_all(&rage_identity.stdout)
            .unwrap();
        let decrypted = decrypt_vault_secret.wait_with_output().unwrap();
        assert!(decrypted.status.success(), "{}", String::from_utf8_lossy(&decrypted.stderr));
        assert_eq!(decrypted.stdout, b"vault generated value");

        let recipient = std::fs::read_to_string(store.join("recipient")).unwrap();
        let mut encrypt_rage_secret = Command::new(&rage)
            .args(["--encrypt", "--recipient", recipient.trim()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        encrypt_rage_secret
            .stdin
            .take()
            .unwrap()
            .write_all(b"rage generated value")
            .unwrap();
        let encrypted = encrypt_rage_secret.wait_with_output().unwrap();
        assert!(encrypted.status.success(), "{}", String::from_utf8_lossy(&encrypted.stderr));
        assert!(encrypted.stdout.starts_with(b"age-encryption.org/v1\n"));
        let rage_ciphertext_path = store.join("secrets/RAGE.age");
        std::fs::write(&rage_ciphertext_path, &encrypted.stdout).unwrap();
        std::fs::set_permissions(
            &rage_ciphertext_path,
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();

        let (mut master, slave) = open_pty().unwrap();
        let (sender, chunks) = mpsc::channel();
        let reader = thread::spawn({
            let reader = master.try_clone().unwrap();
            move || read_terminal_chunks(reader, sender)
        });
        let get = launch_with_controlling_tty(
            &slave,
            data_home.path(),
            &["get", "RAGE"],
            Stdio::null(),
        )
        .unwrap();
        drop(slave);
        let mut terminal_output = Vec::new();
        wait_for_prompt(
            &mut master,
            &chunks,
            &mut terminal_output,
            "Master passphrase: ",
            passphrase,
        )
        .unwrap();
        let output = get.wait_with_output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, b"rage generated value\n");
        drop(master);
        finish_terminal_output(chunks, terminal_output).unwrap();
        reader.join().unwrap();

        let mut damaged = vault_ciphertext;
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        let damaged_path = store.join("secrets/DAMAGED.age");
        std::fs::write(&damaged_path, damaged).unwrap();
        std::fs::set_permissions(&damaged_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut reject_damaged = Command::new(&rage)
            .args(["--decrypt", "--identity", "-"])
            .arg(&damaged_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        reject_damaged
            .stdin
            .take()
            .unwrap()
            .write_all(&rage_identity.stdout)
            .unwrap();
        assert!(!reject_damaged.wait_with_output().unwrap().status.success());
        eprintln!("rage interoperability assertions executed");
    }
}
