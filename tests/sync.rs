//! `solomail sync` from a shell, over several accounts and beside another sync.

use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;
use solomail::store::{State, Store};

fn sync(dir: &Path, accounts: &str) -> Output {
    std::fs::write(dir.join("accounts.toml"), accounts).unwrap();
    Command::new(env!("CARGO_BIN_EXE_solomail"))
        .args(["sync", "--json"])
        .env("SOLOMAIL_DB", dir.join("mail.db"))
        .env("SOLOMAIL_ACCOUNTS", dir.join("accounts.toml"))
        .env("SECRETS_BACKEND", "file")
        .env("SECRETS_FILE_STORE", dir)
        .output()
        .unwrap()
}

/// While the second account is read, another sync can already take the first one.
#[test]
fn an_account_is_free_as_soon_as_it_is_done() {
    let t = tempfile::tempdir().unwrap();
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let url = format!("http://{}", server.server_addr().to_ip().unwrap());
    for name in ["one", "two"] {
        std::fs::write(t.path().join(format!("solomail-mailroom@{name}")), "key").unwrap();
    }
    let dir = t.path().to_path_buf();
    let free = std::thread::spawn(move || {
        let held = |name: &str| {
            let f = std::fs::File::open(dir.join(format!("sync-{name}.lock"))).unwrap();
            f.try_lock().is_err()
        };
        let mut seen = Vec::new();
        for _ in 0..2 {
            let request = server.recv().unwrap();
            seen.push((
                held("one"),
                dir.join("sync-two.lock").exists() && held("two"),
            ));
            let empty = tiny_http::Response::from_string(r#"{"data": [], "has_more": false}"#);
            request.respond(empty).unwrap();
        }
        seen
    });
    let out = sync(
        t.path(),
        &format!("[accounts.one]\nmailroom = \"{url}\"\n[accounts.two]\nmailroom = \"{url}\"\n"),
    );
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{said}");
    assert_eq!(free.join().unwrap(), [(true, false), (false, true)]);
}

/// A sync that has held an account for hours is a failure, not "another one is running";
/// a first import may take that long.
#[test]
fn an_account_held_for_hours_fails_the_run_unless_it_is_a_first_import() {
    let t = tempfile::tempdir().unwrap();
    let account = "[accounts.work]\ngws = \"/nonexistent\"\n";
    let path = t.path().join("sync-work.lock");
    let since = chrono::Utc::now().timestamp() - 3 * 3600;
    std::fs::write(&path, since.to_string()).unwrap();
    let lock = std::fs::File::open(&path).unwrap();
    lock.lock().unwrap();

    let out = sync(t.path(), account);
    assert!(out.status.success(), "the first import still runs");

    let store = Store::open(&t.path().join("mail.db")).unwrap();
    let done = State {
        full_done: true,
        ..Default::default()
    };
    store.set_state("work", &done).unwrap();
    let out = sync(t.path(), account);
    assert!(!out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["failed"][0], "work");
    assert!(String::from_utf8_lossy(&out.stderr).contains("180 min"));
}
