//! Reading mail from a shell: what leaves the machine, what a hit says, how the index is kept.
//! Every run has its own index, accounts file and model server; nothing real is touched.

use std::path::Path;
use std::process::Command;

use serde_json::Value;
use solomail::parse::{Addr, Message};
use solomail::store::{Store, upsert};

fn letter(id: &str, from: &str, subject: &str, body: &str) -> Message {
    let addr = |email: &str| Addr {
        name: String::new(),
        email: email.into(),
    };
    Message {
        id: id.into(),
        thread_id: format!("t-{id}"),
        date_ms: 1_767_225_600_000,
        labels: vec!["INBOX".into()],
        from: vec![addr(from)],
        to: vec![addr("me@example.org")],
        subject: subject.into(),
        body: body.into(),
        ..Default::default()
    }
}

/// An index holding `letters`, and an accounts file beside it.
fn index(dir: &Path, letters: &[Message]) {
    std::fs::write(dir.join("accounts.toml"), "[accounts.work]\ngws = \"/nonexistent\"\n").unwrap();
    let store = Store::open(&dir.join("mail.db")).unwrap();
    store.set_state("work", &Default::default()).unwrap();
    for m in letters {
        upsert(&store.db, "work", m).unwrap();
    }
}

fn solomail(dir: &Path, args: &[&str], env: &[(&str, &str)]) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_solomail"))
        .args(args)
        .arg("--json")
        .env_remove("SOLOMAIL_GUARD_MODEL")
        .env("SOLOMAIL_DB", dir.join("mail.db"))
        .env("SOLOMAIL_ACCOUNTS", dir.join("accounts.toml"))
        .env("SECRETS_BACKEND", "file")
        .env("SECRETS_FILE_STORE", dir)
        .envs(env.iter().copied())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn reading_a_thread_asks_the_model_only_when_the_owner_turned_it_on() {
    let dir = tempfile::tempdir().unwrap();
    let m = letter("m1", "doctor@clinic.example", "Results", "Your test results are ready.");
    index(dir.path(), &[m]);
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let base = format!("http://{}", server.server_addr().to_ip().unwrap());
    let asked = |guard: &[(&str, &str)]| {
        let mut env = vec![("TYPESAFE_BASE_URL", base.as_str()), ("TYPESAFE_API_KEY", "k")];
        env.extend(guard);
        std::thread::scope(|s| {
            let run = s.spawn(|| solomail(dir.path(), &["thread", "m1"], &env));
            let mut n = 0;
            while !run.is_finished() {
                let wait = std::time::Duration::from_millis(50);
                if let Some(r) = server.recv_timeout(wait).unwrap() {
                    n += 1;
                    let ok = r#"{"answers":{"kind":{"probabilities":{"injection":0.9}}}}"#;
                    r.respond(tiny_http::Response::from_string(ok)).unwrap();
                }
            }
            (n, run.join().unwrap())
        })
    };
    let (n, _) = asked(&[]);
    assert_eq!(n, 0, "a stored key alone must not send mail anywhere");
    let (n, v) = asked(&[("SOLOMAIL_GUARD_MODEL", "on")]);
    assert_eq!(n, 1);
    let said = v["messages"][0]["suspicious"].to_string();
    assert!(said.contains("instructions to an agent"), "{v}");
}
