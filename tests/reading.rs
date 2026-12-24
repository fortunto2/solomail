//! Reading mail from a shell: what leaves the machine, what a hit says, how the index is kept.
//! Every run has its own index, accounts file and model server; nothing real is touched.

use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use serde_json::Value;
use solomail::parse::{Addr, Message};
use solomail::store::{Store, check_keys_with, upsert};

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
    std::fs::write(
        dir.join("accounts.toml"),
        "[accounts.work]\ngws = \"/nonexistent\"\n",
    )
    .unwrap();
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
    let m = letter(
        "m1",
        "doctor@clinic.example",
        "Results",
        "Your test results are ready.",
    );
    index(dir.path(), &[m]);
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let base = format!("http://{}", server.server_addr().to_ip().unwrap());
    let asked = |guard: &[(&str, &str)]| {
        let mut env = vec![
            ("TYPESAFE_BASE_URL", base.as_str()),
            ("TYPESAFE_API_KEY", "k"),
        ];
        env.extend(guard);
        std::thread::scope(|s| {
            let run = s.spawn(|| solomail(dir.path(), &["thread", "m1"], &env));
            let mut n = 0;
            while !run.is_finished() {
                let wait = Duration::from_millis(50);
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
    let code = letter(
        "m2",
        "hi@bank.example",
        "Hello",
        &format!("Your code {far}"),
    );
    let plain = letter(
        "m3",
        "ann@x.example",
        "Lunch",
        "Shall we meet the penguin at noon?",
    );
    index(dir.path(), &[link, code, plain]);
    let hit = |q: &str| solomail(dir.path(), &["search", q], &[]).to_string();
    let v = hit("login");
    assert!(v.contains("m1") && !v.contains("Kq0p"), "{v}");
    let v = hit("giraffe");
    assert!(v.contains("m2") && !v.contains("482915"), "{v}");
    let v = hit("penguin");
    assert!(
        v.contains("[penguin]"),
        "an ordinary letter keeps its highlight: {v}"
    );
}

/// What shows no secret when read alone: only the rest of the letter says that it is one.
/// Named in the subject and bare in the body: the index keeps neither.
#[test]
fn a_password_named_in_the_subject_is_not_kept_in_the_body() {
    let dir = tempfile::tempdir().unwrap();
    let m = letter(
        "m1",
        "a@x.com",
        "Password: Qwer1234",
        "Qwer1234\n\nThe heron.",
    );
    index(dir.path(), &[m]);
    let store = Store::open(&dir.path().join("mail.db")).unwrap();
    let sql = "SELECT subject || ' ' || body FROM fts";
    let kept: String = store.db.query_row(sql, [], |r| r.get(0)).unwrap();
    assert!(kept.contains("heron"), "{kept}");
    assert!(!kept.to_lowercase().contains("qwer1234"), "{kept}");
}

#[test]
fn a_letter_known_to_hold_a_secret_shows_no_piece_of_it() {
    let dir = tempfile::tempdir().unwrap();
    let with = |id: &str, subject: &str, body: &str, snippet: &str| Message {
        snippet: snippet.into(),
        ..letter(id, &format!("{id}@bank.example"), subject, body)
    };
    let link = "https://app.example/login/Zx81Kq0pLmN2vB7cQ4w5";
    index(
        dir.path(),
        &[
            with("bare", "Hello", "Your code is 482915. The heron.", "482915"),
            with(
                "line",
                "Hello",
                "Your code is:\n\n482915\n\nThe ibis.",
                "482915 The ibis",
            ),
            with(
                "title",
                "Your login code",
                "482915 or call the egret.",
                "482915 or call",
            ),
            with(
                "subject",
                "482915",
                "Your code is 482915. The crane.",
                "Your",
            ),
            with(
                "cut",
                "Hello",
                "Your code is 482915. The stork.",
                "Dear Ann, 4829",
            ),
            with(
                "link",
                "Hello",
                &format!("Open {link} The finch."),
                &link[..45],
            ),
        ],
    );
    for (id, word) in [
        ("bare", "heron"),
        ("line", "ibis"),
        ("title", "egret"),
        ("subject", "crane"),
        ("cut", "stork"),
        ("link", "finch"),
    ] {
        // by an operator alone, and by a word, whose fragment would show the text around it
        for q in [format!("from:{id}@bank.example"), word.to_string()] {
            let v = solomail(dir.path(), &["search", &q], &[]);
            assert_eq!(v[0]["id"], id, "{q}: {v}");
            let v = v.to_string();
            assert!(!v.contains("4829") && !v.contains("Kq0p"), "{q}: {v}");
            assert!(v.contains("[redacted:login-"), "{q}: {v}");
        }
    }
    // nor one call later, when the letter is opened
    for id in ["bare", "line", "title", "subject", "cut", "link"] {
        let v = solomail(dir.path(), &["thread", id], &[]).to_string();
        assert!(!v.contains("4829") && !v.contains("Kq0p"), "{id}: {v}");
        assert!(v.contains("[redacted:login-"), "{id}: {v}");
    }
    // a secret that does not expire never enters the index, so it has to go before that
    let m = with(
        "lasting",
        "Hello",
        "Password: qwer1234. The swan.",
        "qwer1234",
    );
    index(dir.path(), &[m]);
    let v = solomail(dir.path(), &["search", "from:lasting@bank.example"], &[]);
    assert_eq!(v[0]["snippet"], "[redacted:password]");
    // a word after "password:" is masked there, and is no secret elsewhere
    let m = with("form", "Login page", "Password: Login. The teal.", "Login");
    index(dir.path(), &[m]);
    let v = solomail(dir.path(), &["search", "from:form@bank.example"], &[]);
    assert_eq!(
        (&v[0]["subject"], &v[0]["snippet"]),
        (&"Login page".into(), &"Login".into())
    );
    // the owner may allow a fresh code; the old letter stays masked
    let mut now = with(
        "fresh",
        "Hello",
        "Your code is 482915. The heron.",
        "482915",
    );
    now.date_ms = chrono::Utc::now().timestamp_millis();
    index(dir.path(), &[now]);
    let accounts = "[accounts.work]\ngws = \"/x\"\n[secrets]\nreveal_codes_minutes = 10\n";
    std::fs::write(dir.path().join("accounts.toml"), accounts).unwrap();
    let snippet = |q: &str| solomail(dir.path(), &["search", q], &[])[0]["snippet"].clone();
    assert_eq!(snippet("from:fresh@bank.example"), "482915");
    assert_eq!(snippet("from:bare@bank.example"), "[redacted:login-code]");
}

/// What is masked in one field because of another is the secret itself, not text that shares
/// some characters with it.
#[test]
fn a_secret_takes_nothing_else_of_the_letter_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let with = |id: &str, subject: &str, body: &str, snippet: &str, file: &str| Message {
        snippet: snippet.into(),
        attachments: vec![file.into()],
        ..letter(id, &format!("{id}@bank.example"), subject, body)
    };
    let acme = "Password: Acme2026! The heron.";
    let ships = "How the finch team ships code\n\n10000 people came.";
    index(
        dir.path(),
        &[
            with("start", "Welcome to Acme", acme, "Password: Acme20", "Acme"),
            with(
                "year",
                "Report for 2026",
                "Password: 2026-Q4x",
                "Hi",
                "2026",
            ),
            with(
                "file",
                "Patch",
                "The stork has the code",
                "The",
                "report 20481.pdf",
            ),
            with("lines", "Weekly", ships, "How the", "invoice 10000.pdf"),
            with(
                "title",
                "How we ship code",
                "10000 egrets came.",
                "Hi",
                "10000.pdf",
            ),
            with(
                "tail",
                "Gate 4829",
                "Door code 482915.",
                "Gate 4829",
                "gate 4829",
            ),
            with(
                "order",
                "Order 5512345",
                "Door code 1234.",
                "Order 551234",
                "1234.pdf",
            ),
        ],
    );
    let hit = |q: &str| solomail(dir.path(), &["search", q], &[])[0].clone();
    for (id, subject, snippet, file) in [
        (
            "start",
            "Welcome to Acme",
            "Password: [redacted:password]",
            "Acme",
        ),
        ("year", "Report for 2026", "Hi", "2026"),
        ("file", "Patch", "The", "report 20481.pdf"),
        ("lines", "Weekly", "How the", "invoice 10000.pdf"),
        ("title", "How we ship code", "Hi", "10000.pdf"),
        (
            "tail",
            "Gate 4829",
            "Gate [redacted:login-code]",
            "gate 4829",
        ),
        (
            "order",
            "Order 5512345",
            "Order 551234",
            "[redacted:login-code].pdf",
        ),
    ] {
        let v = hit(&format!("from:{id}@bank.example"));
        assert_eq!(v["subject"], subject, "{v}");
        assert_eq!(v["snippet"], snippet, "{v}");
        assert_eq!(v["attachments"], file, "{v}");
    }
    // the index keeps the words of a subject, and a letter without a secret shows its match
    assert_eq!(hit("subject:acme")["id"], "start");
    for (word, id) in [("finch", "lines"), ("egrets", "title"), ("stork", "file")] {
        let v = hit(word);
        assert_eq!(v["id"], id);
        assert!(
            v["snippet"].to_string().contains(&format!("[{word}]")),
            "{v}"
        );
        let v = solomail(dir.path(), &["thread", id], &[]);
        assert!(!v.to_string().contains("redacted"), "{v}");
    }
}

#[test]
fn a_secret_in_a_file_name_is_masked_wherever_the_letter_is_listed() {
    let dir = tempfile::tempdir().unwrap();
    let m = Message {
        attachments: vec![
            "card 4111 1111 1111 1111.pdf".into(),
            "login code 482915.txt".into(),
            "plan 2027.pdf".into(),
        ],
        ..letter("m1", "ann@x.example", "Papers", "Here is the walrus.")
    };
    index(dir.path(), &[m]);
    let shown =
        "card [redacted:card-number].pdf, login code [redacted:login-code].txt, plan 2027.pdf";
    for q in ["walrus", "has:attachment"] {
        let v = solomail(dir.path(), &["search", q], &[]);
        assert_eq!(v[0]["attachments"], shown, "{q}");
    }
    let v = solomail(dir.path(), &["thread", "m1"], &[]);
    assert_eq!(v["messages"][0]["attachments"], shown);
    // the index itself keeps only what expires, as for the subject and the body
    let db = Store::open(&dir.path().join("mail.db")).unwrap().db;
    let sql = "SELECT attachments FROM messages";
    let kept: String = db.query_row(sql, [], |r| r.get(0)).unwrap();
    assert!(!kept.contains("4111") && kept.contains("482915"), "{kept}");
}

/// The body holds a bracket of its own (the mark of cut quoted mail): that is no highlight.
#[test]
fn a_snippet_highlights_matches_and_never_shows_the_mark_of_a_cut_quote() {
    let dir = tempfile::tempdir().unwrap();
    let quote = "From: Bob <bob@x.example>\r\nSent: Monday\r\nTo: Ann\r\n\r\nWhich gate?";
    let text = format!("Ok, see you there, Ann\r\n\r\n{quote}");
    let raw = serde_json::json!({"id": "m1", "threadId": "t1", "internalDate": "1767225600000",
        "labelIds": ["INBOX"], "snippet": "Ok, see you there, Ann From: Bob Sent: Monday",
        "payload": {"mimeType": "text/plain", "headers": [
            {"name": "From", "value": "Ann <ann@x.example>"},
            {"name": "Subject", "value": "RE: Zebra"}],
            "body": {"data": encoded(&text)}}});
    let m = solomail::parse::message(&raw);
    assert!(
        m.body.contains('[') && !m.body.contains("gate"),
        "{}",
        m.body
    );
    index(dir.path(), &[m]);
    let snippet = |q: &str| solomail(dir.path(), &["search", q], &[])[0]["snippet"].clone();
    assert_eq!(
        snippet("zebra"),
        "Ok, see you there, Ann From: Bob Sent: Monday"
    );
    assert_eq!(snippet("ann"), "Ok, see you there, [Ann]");
}

fn encoded(text: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text)
}

/// DNS works, three domains answer with an error: the keys after them are still read.
#[test]
fn domains_with_broken_dns_do_not_hold_up_the_other_keys() {
    let dir = tempfile::tempdir().unwrap();
    let letters: Vec<Message> = ["a1", "a2", "a3", "good"]
        .iter()
        .map(|d| Message {
            auth: format!("dkim=pass dkim.d={d}.example dkim.s=s"),
            ..letter(d, "a@x.example", "Hi", "Hi")
        })
        .collect();
    index(dir.path(), &letters);
    let store = Store::open(&dir.path().join("mail.db")).unwrap();
    let later = Instant::now() + Duration::from_secs(60);
    let run = || {
        // two hours pass between runs, so every unanswered key is due again
        let done = check_keys_with(&store.db, 50, later, &|d, _| {
            (d == "good.example").then(|| serde_json::json!({"alg": "rsa", "bits": 512}))
        });
        store
            .db
            .execute("UPDATE dkim_keys SET at = at - 7200", [])
            .unwrap();
        done.unwrap()
    };
    let read: Vec<usize> = (0..3).map(|_| run()).collect();
    assert_eq!(read, [0, 1, 0]);
    // a month later it is due again, among keys that never answered
    let old = "UPDATE dkim_keys SET at = at - 30 * 86400 WHERE domain = 'good.example'";
    store.db.execute(old, []).unwrap();
    assert_eq!(run(), 1);
}

#[test]
fn a_dead_dns_host_costs_three_lookups_and_forgets_no_key() {
    let dir = tempfile::tempdir().unwrap();
    let letters: Vec<Message> = (0..9)
        .map(|i| Message {
            auth: format!("dkim=pass dkim.d=d{i}.example dkim.s=s"),
            ..letter(&format!("m{i}"), "a@x.example", "Hi", "Hi")
        })
        .collect();
    index(dir.path(), &letters);
    let store = Store::open(&dir.path().join("mail.db")).unwrap();
    let weak = r#"{"alg":"rsa","bits":512}"#;
    let known = "INSERT INTO dkim_keys(domain, selector, key, at) VALUES ('d0.example', 's', ?, 1)";
    store.db.execute(known, [weak]).unwrap();
    let check = |until: Instant, answer: Option<Value>| {
        let asked = std::cell::RefCell::new(Vec::new());
        let done = check_keys_with(&store.db, 50, until, &|d, _| {
            asked.borrow_mut().push(d.to_string());
            answer.clone()
        });
        (done.unwrap(), asked.into_inner())
    };
    let later = Instant::now() + Duration::from_secs(60);
    assert_eq!(check(Instant::now(), None).1.len(), 0, "past the deadline");
    let (done, asked) = check(later, None);
    assert_eq!((done, asked.len()), (0, 3), "{asked:?}");
    // the next call goes on with others, and the key known before is still there
    let (done, asked) = check(later, serde_json::from_str(weak).unwrap());
    assert_eq!((done, asked.len()), (6, 6), "{asked:?}");
    let sql = "SELECT key FROM dkim_keys WHERE domain = 'd0.example'";
    let key: String = store.db.query_row(sql, [], |r| r.get(0)).unwrap();
    assert_eq!(key, weak);
}

#[cfg(unix)]
#[test]
fn only_the_owner_can_read_the_index_new_or_old() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mail.db");
    let mode = |name: &str| {
        let m = std::fs::metadata(dir.path().join(name)).unwrap();
        m.permissions().mode() & 0o777
    };
    let store = Store::open(&path).unwrap();
    for f in ["mail.db", "mail.db-wal", "mail.db-shm"] {
        assert_eq!(mode(f), 0o600, "{f}");
    }
    drop(store);
    // an index made before this was fixed
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let _store = Store::open(&path).unwrap();
    assert_eq!(mode("mail.db"), 0o600);
}

#[test]
fn a_search_hit_carries_the_tier_the_owners_rules_set() {
    let dir = tempfile::tempdir().unwrap();
    index(
        dir.path(),
        &[letter(
            "m1",
            "tax@office.example",
            "Notice",
            "Please pay the levy.",
        )],
    );
    let tier = || solomail(dir.path(), &["search", "levy"], &[])[0]["tier"].clone();
    assert_eq!(tier(), 4);
    let rule = "[[rule]]\nfrom = \"office.example\"\ntier = 1\n";
    std::fs::write(dir.path().join("rules.toml"), rule).unwrap();
    assert_eq!(tier(), 1);
}
