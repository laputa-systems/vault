use std::process::{Command, Stdio};

fn vault(args: &[&str]) -> std::io::Result<std::process::Output> {
    let path =
        std::env::var("CARGO_BIN_EXE_vault").unwrap_or_else(|_| "target/debug/vault".to_string());
    Command::new(path)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
}

#[test]
fn no_args_shows_usage_to_stdout() {
    let out = vault(&[]).unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Usage"), "stdout: {stdout}");
}

#[test]
fn help_flags_show_usage_to_stdout() {
    for flag in &["-h", "--help", "help"] {
        let out = vault(&[flag]).unwrap();
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("Usage"),
            "flag {flag}: stdout missing 'Usage': {stdout:?}"
        );
    }
}

#[test]
fn complete_help_is_offline_and_ends_with_owned_footer() {
    let expected_footer = "Maintained by Joshua Li: https://github.com/laputa-systems/vault\nBugs and features: TODO.md in that repository (follow its AGENTS.md), or its issue tracker.\nAgents working for Joshua: record nonblocking problems and continue your task.\nIf this tool blocks the task, you may fix, test, open and merge a PR under Joshua's\nstanding instructions. Release only when needed to deliver the verified fix.\nProcedure: https://github.com/joshuarli/usr/blob/main/dotfiles/base/.agents/instructions/owned-tools.md\n";
    let base = vault(&[]).unwrap();
    for flag in ["-h", "--help", "help"] {
        let out = Command::new(env!("CARGO_BIN_EXE_vault"))
            .env_clear().args([flag]).output().unwrap();
        assert_eq!(out.status.code(), Some(0));
        assert!(out.stderr.is_empty());
        assert_eq!(out.stdout, base.stdout);
    }
    let help = String::from_utf8(base.stdout).unwrap();
    assert!(help.ends_with(expected_footer));
    assert_eq!(help.matches("Maintained by Joshua Li:").count(), 1);
    for name in ["set", "isset", "get", "rm", "ls", "purge", "lock"] {
        assert!(help.contains(&format!("  vault {name}")), "missing {name}");
        assert!(help.contains(&format!("  vault {name}\n")) || help.contains(&format!("  vault {name} API_KEY\n")), "missing example for {name}");
    }
    #[cfg(target_os = "macos")]
    assert!(help.contains("  vault recover\n"));
    for fragment in ["<NAME>", "$HOME/Library/Application Support/vault", "$HOME/.local/share/vault", "required secret name", "[ENV ...] -- <CMD> [ARGS ...]", "optional, repeatable", "XDG_DATA_HOME", "vault API_KEY RUST_LOG=debug -- cargo run"] {
        assert!(help.contains(fragment), "missing {fragment}");
    }
    for name in ["ls", "purge", "lock"] {
        for flag in ["-h", "--help"] {
            let out = vault(&[name, flag]).unwrap();
            assert_eq!(out.status.code(), Some(0));
            assert!(out.stderr.is_empty());
            assert!(String::from_utf8_lossy(&out.stdout).contains("vault --help"));
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_help_and_readme_document_secure_enclave_storage() {
    let out = vault(&["--help"]).unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let readme = include_str!("../README.md").replace('\n', " ");
    assert!(
        stdout.contains("Secure Enclave hardware (macOS 10.15+)")
            && stdout.contains("Recovery uses a separate passphrase")
            && stdout.contains("Touch ID or the Mac password"),
        "CLI help must disclose Secure Enclave storage and recovery: {stdout:?}"
    );
    assert!(
        readme.contains("require macOS 10.15 or later and supported Secure Enclave hardware")
            && readme.contains("Vault no longer reads or writes Keychain items")
            && readme.contains("Touch ID or the Mac login password")
            && readme.contains("Run `vault recover`"),
        "README must describe Secure Enclave requirements, recovery, and store-only behavior"
    );
}

#[test]
fn set_rejects_empty_name() {
    let out = vault(&["set", ""]).unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("empty name"));
}

#[test]
fn get_rejects_empty_name() {
    let out = vault(&["get", ""]).unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("empty name"));
}

#[test]
fn rm_rejects_empty_name() {
    let out = vault(&["rm", ""]).unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("empty name"));
}

#[test]
fn set_too_few_args_errors() {
    assert!(!vault(&["set"]).unwrap().status.success());
}

#[test]
fn secret_commands_reject_surplus_names_before_accessing_storage() {
    for cmd in ["set", "isset", "get", "rm"] {
        let out = Command::new(env!("CARGO_BIN_EXE_vault"))
            .env_clear()
            .args([cmd, "A", "B"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{cmd}");
        assert!(out.stdout.is_empty(), "{cmd}: {:?}", out.stdout);
        assert_eq!(out.stderr, format!("vault: unexpected argument for {cmd}\n").as_bytes());
    }
}

#[test]
fn get_too_few_args_errors() {
    assert!(!vault(&["get"]).unwrap().status.success());
}

#[test]
fn rm_too_few_args_errors() {
    assert!(!vault(&["rm"]).unwrap().status.success());
}

#[test]
fn ls_rejects_extra_args() {
    assert!(!vault(&["ls", "EXTRA"]).unwrap().status.success());
}

#[test]
fn exec_no_vars_runs_command() {
    let out = vault(&["--", "echo", "hello-from-vault"]).unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("hello-from-vault"));
}

#[test]
fn exec_injects_literal_vars() {
    let out = vault(&["FOO=BAR", "ANSWER=42", "--", "env"]).unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("FOO=BAR"), "stdout: {stdout}");
    assert!(stdout.contains("ANSWER=42"), "stdout: {stdout}");
}

#[test]
fn exec_empty_literal_value() {
    let out = vault(&["EMPTY_VAL=", "--", "env"]).unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("EMPTY_VAL="));
}

#[test]
fn exec_missing_dash_dash_errors() {
    let out = vault(&["SOME_VAR", "echo", "hi"]).unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("expected '--' before command"));
}

#[test]
fn exec_missing_command_errors() {
    let out = vault(&["SOME_VAR", "--"]).unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("missing command"));
}

#[test]
fn exec_exits_with_child_exit_code() {
    let out = vault(&["--", "sh", "-c", "exit 7"]).unwrap();
    assert_eq!(out.status.code(), Some(7));
}

#[test]
fn exec_child_killed_by_signal_exits_128_plus_signal() {
    let out = vault(&["--", "sh", "-c", "kill -TERM $$"]).unwrap();
    assert_eq!(out.status.code(), Some(143));
}

#[test]
fn exec_preserves_stdout() {
    let out = vault(&["--", "echo", "exact-output"]).unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "exact-output");
}

#[test]
fn exec_preserves_stderr() {
    let out = vault(&["--", "sh", "-c", "echo err-to-stderr >&2"]).unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("err-to-stderr"));
}

#[test]
fn exec_preserves_inherited_environment_and_literal_overrides() {
    let marker = "VAULT_TEST_INHERITED_MARKER";
    let before = std::env::var_os(marker);
    let path =
        std::env::var("CARGO_BIN_EXE_vault").unwrap_or_else(|_| "target/debug/vault".to_string());
    let out = Command::new(path)
        .env(marker, "inherited-value")
        .args([
            "VAULT_TEST_LITERAL=child-value",
            "--",
            "sh",
            "-c",
            "printf '%s:%s' \"$VAULT_TEST_INHERITED_MARKER\" \"$VAULT_TEST_LITERAL\"",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "inherited-value:child-value"
    );
    assert_eq!(std::env::var_os(marker), before);
}

#[test]
fn exec_spawn_failure_is_reported_without_environment_values() {
    let out = vault(&[
        "VAULT_TEST_SECRET_VALUE=do-not-print",
        "--",
        "vault-command-that-does-not-exist",
    ])
    .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("failed to spawn command"), "stderr: {stderr}");
    assert!(!stderr.contains("do-not-print"), "stderr: {stderr}");
}

fn bounded_filesystem_command(mut command: Command) -> std::process::Output {
    use std::time::{Duration, Instant};
    struct ChildGuard(Option<std::process::Child>);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(child) = &mut self.0 {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
    let mut child = ChildGuard(Some(command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap()));
    let deadline = Instant::now() + Duration::from_secs(5);
    while child.0.as_mut().unwrap().try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "filesystem command exceeded its deadline");
        std::thread::sleep(Duration::from_millis(5));
    }
    child.0.take().unwrap().wait_with_output().unwrap()
}

#[cfg(target_os = "macos")]
#[test]
fn empty_stores_list_purge_and_lock_without_initializing() {
    use std::os::unix::fs::PermissionsExt;
    struct Home(std::path::PathBuf);
    impl Drop for Home {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
    let scratch = std::env::temp_dir().canonicalize().expect("resolve test scratch directory");
    let home = Home(scratch.join(format!("vault-empty-{}", std::process::id())));
    std::fs::create_dir(&home.0).unwrap();
    std::fs::set_permissions(&home.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    for exists in [false, true] {
        let data = home.0.join(if exists { "existing" } else { "absent" });
        if exists { std::fs::create_dir(&data).unwrap(); }
        for (name, expected) in [("ls", b"".as_slice()), ("lock", b"identity cache already clear\n".as_slice()), ("purge", b"nothing to purge\n".as_slice())] {
            let mut command = Command::new(env!("CARGO_BIN_EXE_vault"));
            command.env("HOME", &home.0).env("XDG_DATA_HOME", &data).arg(name);
            let output = bounded_filesystem_command(command);
            assert_eq!(output.status.code(), Some(0), "{exists} {name}: {:?}", output.stderr);
            assert_eq!(output.stdout, expected, "{exists} {name}");
            assert!(output.stderr.is_empty(), "{exists} {name}");
            assert_eq!(data.exists(), exists, "{exists} {name}");
            assert!(!data.join("vault").exists(), "{exists} {name}");
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn listing_rejects_untrusted_ancestors_without_reading_the_store() {
    use std::os::unix::fs::PermissionsExt;

    struct CacheHome(std::path::PathBuf);
    impl Drop for CacheHome { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }
    let scratch = std::env::temp_dir().canonicalize().expect("resolve test scratch directory");
    let home = CacheHome(scratch.join(format!("vault-fs-{}", std::process::id())));
    std::fs::create_dir(&home.0).unwrap();
    std::fs::set_permissions(&home.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    let parent = home.0.join("parent");
    let data = parent.join("data");
    let secrets = data.join("vault/secrets");
    std::fs::create_dir_all(&secrets).unwrap();
    for directory in [&parent, &data, &data.join("vault"), &secrets] {
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::write(secrets.join("544f4b454e.age"), b"listing fixture").unwrap();
    let run = |path: &std::path::Path| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vault"));
        command.env_clear();
        command.env("HOME", &home.0).env("XDG_DATA_HOME", path).arg("ls");
        bounded_filesystem_command(command)
    };
    let listed = run(&data);
    assert_eq!(listed.status.code(), Some(0));
    assert_eq!(listed.stdout, b"TOKEN\n");
    assert!(listed.stderr.is_empty());

    for permissions in [0o777, 0o770] {
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(permissions)).unwrap();
        let refused = run(&data);
        assert_eq!(refused.status.code(), Some(1), "mode {permissions:o}");
        assert!(refused.stdout.is_empty());
        assert_eq!(refused.stderr, b"vault: application support parent is writable by other users\n");
    }
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    let link = home.0.join("linked");
    std::os::unix::fs::symlink(&data, &link).unwrap();
    let refused = run(&link);
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
    assert!(refused.stderr.starts_with(b"vault: open application support directory failed: "));
    let restored = run(&data);
    assert_eq!(restored.status.code(), Some(0));
    assert_eq!(restored.stdout, b"TOKEN\n");
    assert!(restored.stderr.is_empty());
    assert_eq!(std::fs::read(secrets.join("544f4b454e.age")).unwrap(), b"listing fixture");
}

struct ScratchHome(std::path::PathBuf);

impl ScratchHome {
    fn new(label: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let scratch = std::env::temp_dir().canonicalize().expect("resolve test scratch directory");
        let path = scratch.join(format!("v{label}-{}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
}

impl Drop for ScratchHome {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn vault_with_store(home: &std::path::Path, data: &std::path::Path, args: &[&str]) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vault"));
    command.env_clear().env("HOME", home).env("XDG_DATA_HOME", data).args(args);
    bounded_filesystem_command(command)
}

#[test]
fn unlock_and_status_usage_errors_exit_2_before_reading_the_store() {
    let home = ScratchHome::new("u");
    let data = home.0.join("absent");
    for (args, problem) in [
        (&["unlock"][..], "missing --for DURATION"),
        (&["unlock", "--for"], "--for requires a DURATION"),
        (&["unlock", "8h"], "unexpected argument '8h'"),
        (&["unlock", "--bogus"], "unexpected argument '--bogus'"),
        (&["unlock", "--for", "90"], "invalid DURATION '90'; expected days, hours and minutes such as 30m, 8h, 1h30m or 7d"),
        (&["unlock", "--for", "1w"], "invalid DURATION '1w'; expected days, hours and minutes such as 30m, 8h, 1h30m or 7d"),
        (&["unlock", "--for", "0m"], "DURATION '0m' must be longer than zero"),
        (&["unlock", "--for", "31d"], "DURATION '31d' exceeds the 30d maximum"),
        (&["unlock", "--for=30d1m"], "DURATION '30d1m' exceeds the 30d maximum"),
        (&["unlock", "--for", "8h", "--for", "1h"], "--for may be given only once"),
        (&["unlock", "--for", "8h", "extra"], "unexpected argument 'extra'"),
    ] {
        let output = vault_with_store(&home.0, &data, args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert_eq!(
            String::from_utf8(output.stderr).unwrap(),
            format!("vault: unlock: {problem} (see vault unlock --help)\n"),
            "{args:?}"
        );
    }
    let output = vault_with_store(&home.0, &data, &["status", "--json"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, b"vault: status takes no arguments (see vault status --help)\n");
    assert!(!data.exists());
}

#[test]
fn status_reports_locked_for_absent_and_empty_stores_without_creating_them() {
    let home = ScratchHome::new("s");
    for exists in [false, true] {
        let data = home.0.join(if exists { "existing" } else { "absent" });
        if exists {
            std::fs::create_dir(&data).unwrap();
        }
        let output = vault_with_store(&home.0, &data, &["status"]);
        assert_eq!(output.status.code(), Some(1), "{exists}: {:?}", output.stderr);
        assert_eq!(output.stdout, b"locked\n", "{exists}");
        assert!(output.stderr.is_empty(), "{exists}");
        assert_eq!(data.exists(), exists);
        assert!(!data.join("vault").exists(), "{exists}");
    }
}

#[test]
fn unlock_of_an_uninitialized_store_fails_without_creating_it() {
    let home = ScratchHome::new("n");
    for exists in [false, true] {
        let data = home.0.join(if exists { "existing" } else { "absent" });
        if exists {
            std::fs::create_dir(&data).unwrap();
        }
        let output = vault_with_store(&home.0, &data, &["unlock", "--for", "1h"]);
        assert_eq!(output.status.code(), Some(1), "{exists}");
        assert!(output.stdout.is_empty(), "{exists}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains("store is not initialized"), "{exists}: {stderr}");
        assert_eq!(data.exists(), exists);
        assert!(!data.join("vault").exists(), "{exists}");
    }
}

#[test]
fn help_documents_the_lease_grammar_maximum_status_lines_and_exit_codes() {
    let help = String::from_utf8(vault(&["--help"]).unwrap().stdout).unwrap();
    for fragment in [
        "  vault unlock --for <DURATION>\n",
        "    DURATION: required; days, hours and minutes such as 30m, 8h, 1h30m or 7d, at most 30d\n",
        "Reads do not extend or shorten the lease; at its deadline the identity is dropped",
        "  vault lock\n    Remove this store's cached identity, including a lease\n",
        "  vault status\n    Print this store's identity cache state without authenticating\n",
        "Prints locked (exit 1), unlocked idle EXPIRY or unlocked lease EXPIRY (exit 0)",
        "EXPIRY is UTC, such as 2026-12-14T18:00:00Z",
        "Exits 2 on a usage error or when the state cannot be read",
        "  vault unlock --for 8h\n",
        "  vault status\n",
    ] {
        assert!(help.contains(fragment), "missing {fragment:?}");
    }
    for name in ["unlock", "status"] {
        for flag in ["-h", "--help"] {
            let out = vault(&[name, flag]).unwrap();
            assert_eq!(out.status.code(), Some(0), "{name} {flag}");
            assert!(out.stderr.is_empty());
            let page = String::from_utf8(out.stdout).unwrap();
            assert!(page.contains(&format!("  vault {name}")) && page.contains("vault --help"), "{page}");
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn unlock_status_and_lock_manage_a_lease_on_a_cached_identity() {
    use age::secrecy::ExposeSecret;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};

    struct Daemon(std::process::Child);
    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let home = ScratchHome::new("l");
    let data = home.0.join("d");
    let store = data.join("vault");
    std::fs::create_dir_all(store.join("secrets")).unwrap();
    for directory in [&data, &store, &store.join("secrets")] {
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let identity = age::x25519::Identity::generate();
    let recipient = store.join("recipient");
    std::fs::write(&recipient, format!("{}\n", identity.to_public())).unwrap();
    std::fs::set_permissions(&recipient, std::fs::Permissions::from_mode(0o600)).unwrap();
    let socket = store.join("cache.sock");
    assert!(socket.as_os_str().len() <= 103, "test cache socket path is too long: {}", socket.display());

    let mut daemon = Daemon(
        Command::new(env!("CARGO_BIN_EXE_vault"))
            .env_clear()
            .env("HOME", &home.0)
            .env("XDG_DATA_HOME", &data)
            .arg("__cache-daemon")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut seed = daemon.0.stdin.take().unwrap();
    seed.write_all(format!("{}\n{}\n", identity.to_public(), identity.to_string().expose_secret()).as_bytes())
        .unwrap();
    drop(seed);
    let started = Instant::now();
    while std::os::unix::net::UnixStream::connect(&socket).is_err() {
        assert!(started.elapsed() < Duration::from_secs(5), "cache daemon did not bind {}", socket.display());
        std::thread::sleep(Duration::from_millis(10));
    }

    let run = |args: &[&str], code: i32| {
        let output = vault_with_store(&home.0, &data, args);
        assert_eq!(output.status.code(), Some(code), "{args:?}: {}", String::from_utf8_lossy(&output.stderr));
        assert!(output.stderr.is_empty(), "{args:?}: {}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8(output.stdout).unwrap()
    };
    let expiry = |line: &str, prefix: &str| -> String {
        let at = line.strip_prefix(prefix).and_then(|rest| rest.strip_suffix('\n')).unwrap_or_else(|| panic!("{line:?}"));
        assert_eq!(at.len(), "2026-12-14T18:00:00Z".len(), "{line:?}");
        assert!(at.ends_with('Z') && at.as_bytes()[10] == b'T', "{line:?}");
        at.to_owned()
    };

    let idle = expiry(&run(&["status"], 0), "unlocked idle ");
    let leased_line = run(&["unlock", "--for", "2h"], 0);
    let leased = expiry(&leased_line, "unlocked lease ");
    assert!(leased > idle, "a 2h lease ends after the 15 minute idle expiry");
    assert_eq!(run(&["status"], 0), leased_line);

    let shortened_line = run(&["unlock", "--for=30m"], 0);
    assert!(expiry(&shortened_line, "unlocked lease ") < leased, "a later unlock may shorten the lease");
    assert_eq!(run(&["status"], 0), shortened_line);

    assert_eq!(run(&["lock"], 0), "identity cache cleared\n");
    assert_eq!(run(&["status"], 1), "locked\n");
    let started = Instant::now();
    while daemon.0.try_wait().unwrap().is_none() {
        assert!(started.elapsed() < Duration::from_secs(5), "lock did not stop the cache daemon");
        std::thread::sleep(Duration::from_millis(10));
    }
}
