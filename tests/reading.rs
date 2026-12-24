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

#[test]
fn a_search_snippet_never_carries_a_login_link_or_a_code() {
    let dir = tempfile::tempdir().unwrap();
    let mut link = letter(
        "m1",
        "hi@app.example",
        "Welcome",
        "Open https://app.example/login/Zx81Kq0pLmN2vB7cQ4w5 to enter the zebra room.",
    );
    link.snippet = "Open the door".into();
    // the 16-word fragment around "giraffe" starts past the word "code"
    let far = "is the one you asked us for just now 482915 thanks from all of us the giraffe team, see you";
    let code = letter("m2", "hi@bank.example", "Hello", &format!("Your code {far}"));
    let plain = letter("m3", "ann@x.example", "Lunch", "Shall we meet the penguin at noon?");
    index(dir.path(), &[link, code, plain]);
    let hit = |q: &str| solomail(dir.path(), &["search", q], &[]).to_string();
    let v = hit("login");
    assert!(v.contains("m1") && !v.contains("Kq0p"), "{v}");
    let v = hit("giraffe");
    assert!(v.contains("m2") && !v.contains("482915"), "{v}");
    let v = hit("penguin");
    assert!(v.contains("[penguin]"), "an ordinary letter keeps its highlight: {v}");
}
