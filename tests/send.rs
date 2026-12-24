//! `send` from a shell, up to the point where it would talk to Gmail.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

/// An executable shell script `dir/name`.
fn script(dir: &Path, name: &str, body: &str) {
    let p = dir.join(name);
    std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn the_options_the_refusals_name_can_be_typed() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("accounts.toml"), "").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_solomail"))
        .args(["send", "--account", "work", "--draft", "d1", "--yes"])
        .args(["--again", "--handover"])
        .env("PATH", d.path())
        .env("HOME", d.path())
        .env("SOLOMAIL_ACCOUNTS", d.path().join("accounts.toml"))
        .env("SOLOMAIL_DB", d.path().join("mail.db"))
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    // past the options and the draft's own checks: what stops it is the empty config
    assert!(err.contains("no [accounts.<name>] tables"), "{err}");
}

/// `solomail send` for account `work`, with `dir` as its whole world: the config, the index
/// and the only folder on PATH.
fn send(dir: &Path) -> Output {
    let write = |name: &str, text: &str| std::fs::write(dir.join(name), text).unwrap();
    write(
        "accounts.toml",
        &format!("[accounts.work]\ngws = \"{}\"\n", dir.display()),
    );
    write(
        "client_secret.json",
        r#"{"installed":{"client_id":"id","client_secret":"s","token_uri":"http://127.0.0.1:9/token"}}"#,
    );
    write("body.txt", "Hello");
    Command::new(env!("CARGO_BIN_EXE_solomail"))
        .args(["send", "--account", "work", "--from", "me@example.org"])
        .args(["--to", "jane@example.org", "--subject", "hello"])
        .arg("--body-file")
        .arg(dir.join("body.txt"))
        .env("PATH", dir)
        .env("HOME", dir)
        .env("SOLOMAIL_ACCOUNTS", dir.join("accounts.toml"))
        .env("SOLOMAIL_DB", dir.join("mail.db"))
        .env_remove("SECRETS_BACKEND")
        .output()
        .unwrap()
}

#[test]
fn a_locked_keystore_is_not_reported_as_no_token() {
    let d = tempfile::tempdir().unwrap();
    script(
        d.path(),
        "security",
        "echo 'User interaction is not allowed.' >&2; exit 36",
    );
    let out = send(d.path());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(err.contains("keystore could not be read"), "{err}");
    assert!(err.contains("User interaction is not allowed"), "{err}");
    assert!(!err.contains("no token"), "{err}");

    script(d.path(), "security", "exit 44");
    let err = String::from_utf8_lossy(&send(d.path()).stderr).into_owned();
    assert!(err.contains("no token for work"), "{err}");
}
