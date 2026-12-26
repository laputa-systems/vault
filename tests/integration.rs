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

#[cfg(target_os = "linux")]
#[test]
fn a_value_in_a_misread_assignment_is_not_repeated_in_the_error() {
    for args in [
        &["DB=postgres://user:do-not-print@host/?a=b", "--", "true"][..],
        &["=do-not-print", "--", "true"],
        &["set", "DB=do-not-print"],
        &["get", "DB=do-not-print"],
        &["rm", "DB=do-not-print"],
        &["unlock", "DB=do-not-print", "--for", "1h"],
        &["lock", "DB=do-not-print"],
        &["status", "DB=do-not-print"],
        &["unlock", "DB=do-not-print*", "--for", "1h"],
    ] {
        let out = vault(args).unwrap();
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("secret name"), "{args:?}: {stderr}");
        assert!(!stderr.contains("do-not-print"), "{args:?}: {stderr}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_command_gets_arguments_that_are_not_text_and_names_must_be_text() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let run = |args: &[&[u8]]| {
        Command::new(env!("CARGO_BIN_EXE_vault")).args(args.iter().map(|arg| OsStr::from_bytes(arg))).output().unwrap()
    };
    let out = run(&[b"A=b", b"--", b"printf", b"%s", b"caf\xe9"]);
    assert_eq!((out.status.code(), out.stdout.as_slice()), (Some(0), b"caf\xe9".as_slice()));
    for args in [&[b"A=do-not-print\xe9".as_slice(), b"--", b"true"][..], &[b"get", b"do-not-print\xe9"], &[b"\xe9"]] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(1));
        assert!(!String::from_utf8_lossy(&out.stderr).contains("do-not-print"));
    }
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
        for (name, expected) in [("ls", b"".as_slice()), ("lock", b"leases cleared\n".as_slice()), ("purge", b"nothing to purge\n".as_slice())] {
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
    for args in [
        &["unlock"][..], &["unlock", "--for", "1h"],
        &["unlock", "--all", "--for", "1h"], &["unlock", "*", "--for", "1h"],
        &["unlock", "A", "A", "--for", "1h"], &["unlock", "A", "--for"],
        &["unlock", "A", "--for", "90"], &["unlock", "A", "--for", "0m"],
        &["unlock", "A", "--for", "31d"], &["unlock", "A", "--for", "1h", "B"],
        &["status", "--json"], &["lock", "--all"],
    ] {
        let output = vault_with_store(&home.0, &data, args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert!(!output.stderr.is_empty(), "{args:?}");
    }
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
        let output = vault_with_store(&home.0, &data, &["unlock", "TOKEN", "--for", "1h"]);
        assert_eq!(output.status.code(), Some(1), "{exists}");
        assert!(output.stdout.is_empty(), "{exists}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains("store is not initialized"), "{exists}: {stderr}");
        assert_eq!(data.exists(), exists);
        assert!(!data.join("vault").exists(), "{exists}");
    }
}

#[test]
fn help_documents_named_lease_grammar() {
    let help = String::from_utf8(vault(&["--help"]).unwrap().stdout).unwrap();
    for fragment in [
        "vault unlock <NAME>... --for <DURATION>",
        "vault unlock API_KEY --for 8h",
        "no implicit or store-wide unlock",
        "vault lock [NAME...]",
        "vault status [NAME...]",
    ] {
        assert!(help.contains(fragment), "missing {fragment:?}");
    }
}

#[test]
fn legacy_daemon_entrypoint_is_retired() {
    let output = vault(&["__cache-daemon"]).unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("legacy identity-cache daemon is retired"));
}
