//! The binary from a shell.

use std::process::Command;

use serde_json::Value;

#[test]
fn invalid_from_exits_two_before_connecting() {
    let out = Command::new(env!("CARGO_BIN_EXE_solomail"))
        .args([
            "send",
            "--account",
            "work",
            "--from",
            "one@example.org\nBcc: two@example.org",
            "--to",
            "three@example.org",
            "--subject",
            "hello",
            "--body-file",
            "unused",
        ])
        .env("SOLOMAIL_ACCOUNTS", "/nonexistent")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--from"));
}

/// A scheduled sync that finds another one running for the account skips it.
#[test]
fn sync_skips_an_account_another_sync_holds() {
    let t = tempfile::tempdir().unwrap();
    let accounts = t.path().join("accounts.toml");
    std::fs::write(&accounts, "[accounts.work]\ngws = \"/nonexistent\"\n").unwrap();
    let held = std::fs::File::create(t.path().join("sync-work.lock")).unwrap();
    held.lock().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_solomail"))
        .args(["sync", "--json"])
        .env("SOLOMAIL_DB", t.path().join("mail.db"))
        .env("SOLOMAIL_ACCOUNTS", &accounts)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["busy"][0], "work");
    assert_eq!(v["failed"].as_array().unwrap().len(), 0);
    drop(held);
    // Free again: it tries, and fails on the missing OAuth client.
    let out = Command::new(env!("CARGO_BIN_EXE_solomail"))
        .args(["sync", "--json"])
        .env("SOLOMAIL_DB", t.path().join("mail.db"))
        .env("SOLOMAIL_ACCOUNTS", &accounts)
        .output()
        .unwrap();
    assert!(!out.status.success());
}

#[test]
fn option_value_that_looks_like_a_flag_is_an_error() {
    let out = Command::new(env!("CARGO_BIN_EXE_solomail"))
        .args([
            "send",
            "--account",
            "work",
            "--from",
            "a@example.org",
            "--to",
            "b@example.org",
            "--subject",
            "--yes",
            "--body-file",
            "unused",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("needs a value"));
}
