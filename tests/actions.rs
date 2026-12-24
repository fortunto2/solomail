//! The commands that change mail (tidy.rs), over an index filled by hand and mailboxes in
//! memory. Its own process: the index, the log and the config are found through the
//! environment, so every test points it at its own folder and holds the lock while it runs.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::{Result, bail};
use serde_json::Value;
use solomail::act::{Action, GmailWrite, Journal};
use solomail::args::Args;
use solomail::parse::{Message, addresses};
use solomail::store::{Store, upsert};
use solomail::tidy::{self, Hands};

const DAY: i64 = 86_400_000;

static ENV: Mutex<()> = Mutex::new(());

/// The mailboxes: what was asked of each account, and the accounts that cannot be reached.
#[derive(Default)]
struct Mail {
    calls: Vec<String>,
    down: Vec<String>,
    /// Link -> the status of a POST to it, 200 when not here.
    answers: BTreeMap<String, u16>,
    /// Letter -> its List-Unsubscribe link.
    links: BTreeMap<String, String>,
}

struct Mailbox(Arc<Mutex<Mail>>, String);

impl Mailbox {
    fn call(&self, what: &str, ids: &[String]) {
        let line = format!("{what} {}/{}", self.1, ids.join(","));
        self.0.lock().unwrap().calls.push(line);
    }
}

impl GmailWrite for Mailbox {
    fn modify(&self, ids: &[String], add: &[&str], _: &[&str]) -> Result<Vec<String>> {
        self.call(if add.is_empty() { "archive" } else { "inbox" }, ids);
        Ok(ids.to_vec())
    }
    fn trash(&self, id: &str) -> Result<bool> {
        self.call("trash", &[id.into()]);
        Ok(true)
    }
    fn untrash(&self, id: &str, to: Option<&str>) -> Result<Option<String>> {
        self.call("untrash", &[id.into()]);
        Ok(Some(to.unwrap_or("INBOX").into()))
    }
    fn headers(&self, id: &str, _: &[&str]) -> Result<Vec<(String, String)>> {
        let mail = self.0.lock().unwrap();
        let link = mail.links.get(id).into_iter();
        Ok(link
            .flat_map(|l| {
                [
                    ("List-Unsubscribe".into(), format!("<{l}>")),
                    (
                        "List-Unsubscribe-Post".into(),
                        "List-Unsubscribe=One-Click".into(),
                    ),
                ]
            })
            .collect())
    }
}

struct Desk {
    dir: tempfile::TempDir,
    mail: Arc<Mutex<Mail>>,
    _env: MutexGuard<'static, ()>,
}

impl Desk {
    /// Accounts `l2f` and `rs` on Gmail, and `room`, a Mailroom inbox, between them.
    fn new() -> Self {
        let env = ENV.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("accounts.toml"),
            "[approve]\nwindow = []\n[accounts.l2f]\ngws = \"/nonexistent\"\n\
             [accounts.room]\nmailroom = \"http://127.0.0.1:9\"\n\
             [accounts.rs]\ngws = \"/nonexistent\"\n",
        )
        .unwrap();
        // SAFETY: every test here reads and writes the environment under this lock.
        unsafe {
            std::env::set_var("SOLOMAIL_DB", dir.path().join("mail.db"));
            std::env::set_var("SOLOMAIL_ACCOUNTS", dir.path().join("accounts.toml"));
        }
        let mail = Arc::default();
        Self {
            dir,
            mail,
            _env: env,
        }
    }

    fn store(&self) -> Store {
        Store::open(&self.dir.path().join("mail.db")).unwrap()
    }

    /// A letter `account/id`, `age` days old.
    fn add(&self, at: &str, from: &str, subject: &str, labels: &[&str], age: i64) {
        let (account, id) = at.split_once('/').unwrap();
        let m = Message {
            id: id.into(),
            thread_id: format!("t-{id}"),
            date_ms: chrono::Utc::now().timestamp_millis() - age * DAY - 60_000,
            labels: labels.iter().map(|l| l.to_string()).collect(),
            from: addresses(from),
            to: addresses("me@corp.example"),
            subject: subject.into(),
            body: "Text.".into(),
            list: Some(vec![]),
            ..Default::default()
        };
        let mut store = self.store();
        upsert(&store.db, account, &m).unwrap();
        solomail::graph::refresh(&mut store).unwrap();
    }

    /// Run one command with these mailboxes for hands.
    fn run<T>(&self, line: &[&str], command: impl Fn(&Args, &Hands) -> Result<T>) -> Result<T> {
        let mail = self.mail.clone();
        let writer = move |account: &str| -> Result<Box<dyn GmailWrite>> {
            if mail.lock().unwrap().down.iter().any(|d| d == account) {
                bail!("no connection");
            }
            Ok(Box::new(Mailbox(mail.clone(), account.into())))
        };
        let mail = self.mail.clone();
        let post = move |url: &str| -> Result<u16> {
            let mut mail = mail.lock().unwrap();
            mail.calls.push(format!("post {url}"));
            if mail.down.iter().any(|d| d == url) {
                bail!("timed out");
            }
            Ok(mail.answers.get(url).copied().unwrap_or(200))
        };
        let hands = Hands {
            journal: Journal::here(),
            writer: &writer,
            reader: &writer,
            confirm: &|action, title, body| {
                solomail::approve::decide(action, &solomail::approve::Page::text(title, body))
            },
            post: &post,
        };
        let line: Vec<String> = line.iter().map(|w| w.to_string()).collect();
        command(&Args::parse(&line).unwrap(), &hands)
    }

    fn archive(&self, line: &[&str]) -> Result<Value> {
        self.run(line, |a, h| tidy::by_query_with(a, Action::Archive, h))
    }

    fn trash(&self, line: &[&str]) -> Result<Value> {
        self.run(line, |a, h| tidy::by_query_with(a, Action::Trash, h))
    }

    /// What was asked of the mailboxes since the last look.
    fn calls(&self) -> Vec<String> {
        std::mem::take(&mut self.mail.lock().unwrap().calls)
    }
}

#[test]
fn a_bulk_action_never_widens_its_query() {
    let d = Desk::new();
    d.add("rs/both", "a@x.org", "acme digest", &["INBOX"], 1);
    d.add("rs/one", "a@x.org", "acme invoice", &["INBOX"], 1);
    d.trash(&["acme", "digest", "--yes"]).unwrap();
    assert_eq!(d.calls(), ["trash rs/both"]);
    let again = d.trash(&["acme", "digest", "--yes"]).unwrap();
    assert_eq!(again["matched"], 0);
    for q in [
        "subject:acme",
        "!!!",
        "",
        "in:anywhere",
        "from:x.org -label:typo",
    ] {
        assert!(d.trash(&["--yes", "--", q]).is_err(), "{q}");
        assert!(d.archive(&["--yes", "--", q]).is_err(), "{q}");
    }
    assert!(d.calls().is_empty());
}

#[test]
fn archive_takes_only_mail_in_the_inbox() {
    let d = Desk::new();
    d.add("rs/in", "a@acme.org", "one", &["INBOX"], 1);
    d.add("rs/old", "a@acme.org", "two", &["IMPORTANT"], 1);
    let out = d.archive(&["from:acme.org", "--yes"]).unwrap();
    assert_eq!((&out["matched"], &out["changed"]), (&1.into(), &1.into()));
    assert_eq!(d.calls(), ["archive rs/in"]);
}

#[test]
fn a_limit_that_left_mail_out_is_said_before_and_in_json() {
    let d = Desk::new();
    for i in 0..3 {
        d.add(&format!("rs/m{i}"), "a@acme.org", "one", &["INBOX"], i);
    }
    let out = d.trash(&["from:acme.org", "-n", "2"]).unwrap();
    assert_eq!((&out["more"], &out["matched"]), (&true.into(), &2.into()));
    assert_eq!(
        d.trash(&["from:acme.org", "-n", "3"]).unwrap()["more"],
        false
    );

    let shell = std::process::Command::new(env!("CARGO_BIN_EXE_solomail"))
        .args(["trash", "from:acme.org", "-n", "2", "--json"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&shell.stderr).contains("only 2 are taken"));
    let said: Value = serde_json::from_slice(&shell.stdout).unwrap();
    assert_eq!(said["more"], true);
}

#[test]
fn apply_does_the_plan_it_is_given_and_no_other_view() {
    let d = Desk::new();
    let promo = &["INBOX", "CATEGORY_PROMOTIONS"][..];
    d.add("rs/new", "a@shop.example", "Sale", promo, 1);
    d.add("rs/older", "b@shop.example", "Sale", promo, 10);
    let shown = std::process::Command::new(env!("CARGO_BIN_EXE_solomail"))
        .args(["--days", "3"])
        .output()
        .unwrap();
    let shown = String::from_utf8(shown.stdout).unwrap();
    let command = shown
        .lines()
        .find(|l| l.contains("apply promotions"))
        .unwrap();
    let words: Vec<&str> = command.split_whitespace().skip(3).collect();
    assert_eq!((words[1], words[3]), ("--plan", "--yes"));

    // An agent asks for a wider view: its plan is not the owner's.
    solomail::mcp::inbox(30).unwrap();
    let e = d
        .run(&["promotions", "--yes"], tidy::apply_with)
        .unwrap_err();
    assert!(format!("{e:#}").contains("--plan"), "{e:#}");
    d.run(&words, tidy::apply_with).unwrap();
    assert_eq!(d.calls(), ["archive rs/new"]);
}

#[test]
fn a_script_that_reads_the_view_leaves_no_plan_for_a_bare_apply() {
    let d = Desk::new();
    let promo = &["INBOX", "CATEGORY_PROMOTIONS"][..];
    d.add("rs/new", "a@shop.example", "Sale", promo, 1);
    d.add("rs/older", "b@shop.example", "Sale", promo, 10);
    let shell = |args: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_solomail"))
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        out.stdout
    };
    shell(&["--days", "3"]);
    let script: Value = serde_json::from_slice(&shell(&["--days", "30", "--json"])).unwrap();
    let bare = ["promotions", "--yes"];
    let e = d.run(&bare, tidy::apply_with).unwrap_err();
    assert!(format!("{e:#}").contains("--plan"), "{e:#}");
    assert!(d.calls().is_empty());

    // The owner looks again and it is his; the script's own is still there under its id.
    shell(&["--days", "3"]);
    d.run(&bare, tidy::apply_with).unwrap();
    assert_eq!(d.calls(), ["archive rs/new"]);
    let plan = script["plan"].as_str().unwrap();
    d.run(&[&bare[..], &["--plan", plan]].concat(), tidy::apply_with)
        .unwrap();
    assert_eq!(d.calls(), ["archive rs/older"]);
}

#[test]
fn me_is_asked_only_of_the_accounts_a_bulk_action_changes() {
    let d = Desk::new();
    let known = |account: &str| {
        let state = solomail::store::State {
            email: "me@corp.example".into(),
            ..Default::default()
        };
        d.store().set_state(account, &state).unwrap();
    };
    known("rs");
    d.add("rs/mine", "me@corp.example", "Note", &["INBOX"], 400);
    d.add("rs/theirs", "a@acme.org", "Note", &["INBOX"], 400);
    // Mailroom gives no address
    d.add("room/c", "a@acme.org", "Note", &["INBOX"], 400);
    d.archive(&["--yes", "--", "older_than:1y", "-from:me"])
        .unwrap();
    d.trash(&["from:me", "--yes"]).unwrap();
    assert_eq!(d.calls(), ["archive rs/theirs", "trash rs/mine"]);

    // An account that would be changed still has to say who `me` is there.
    d.add("l2f/d", "a@acme.org", "Note", &["INBOX"], 400);
    let e = d.trash(&["--yes", "--", "-from:me"]).unwrap_err();
    assert!(e.to_string().contains("your address in l2f"), "{e:#}");
    assert!(d.calls().is_empty());
}

#[test]
fn one_account_that_fails_does_not_stop_the_others_and_mailroom_is_left_out() {
    let d = Desk::new();
    let promo = &["INBOX", "CATEGORY_PROMOTIONS"][..];
    let letters = ["icloud/a", "l2f/b", "room/c", "rs/d"];
    let config = d.dir.path().join("accounts.toml");
    let more = "[accounts.icloud]\nimap = \"127.0.0.1\"\nemail = \"me@corp.example\"\n";
    std::fs::write(&config, std::fs::read_to_string(&config).unwrap() + more).unwrap();
    for at in letters {
        d.add(at, "a@shop.example", "Sale", promo, 1);
    }
    d.mail.lock().unwrap().down.push("l2f".into());

    let out = d.archive(&["from:shop.example", "--yes"]).unwrap();
    assert_eq!((&out["matched"], &out["changed"]), (&3.into(), &2.into()));
    assert_eq!(out["failed"][0]["account"], "l2f");
    assert_eq!(d.calls(), ["archive icloud/a", "archive rs/d"]);
    assert!(
        d.archive(&["from:shop.example", "--yes", "--account", "room"])
            .is_err()
    );

    // The same through a plan and through keep; the one that failed is still in the inbox.
    d.add("rs/e", "a@shop.example", "Sale", promo, 1);
    solomail::inbox::view(&d.store().db, 3, chrono::Utc::now().timestamp_millis()).unwrap();
    assert!(d.run(&["all", "--yes"], tidy::apply_with).is_err());
    assert_eq!(d.calls(), ["archive rs/e"]);
    d.add("rs/f", "a@shop.example", "Sale", promo, 1);
    let e = d.run(&["--yes"], tidy::keep_with).unwrap_err();
    assert!(e.to_string().contains("l2f"), "{e:#}");
    assert_eq!(d.calls(), ["archive rs/f"]);

    // One undo for the first command brings back both of its accounts.
    for _ in 0..3 {
        d.run(&["--yes"], tidy::undo_with).unwrap();
    }
    assert_eq!(d.calls()[2..], ["inbox icloud/a", "inbox rs/d"]);
}

/// Mail of three newsletters with a one-click link each, and the owner's view of it.
fn newsletters(d: &Desk) {
    for who in ["a", "b", "c"] {
        for i in 0..4 {
            let id = format!("{who}{i}");
            let from = format!("noreply@{who}.example");
            d.add(&format!("rs/{id}"), &from, "News", &["INBOX", "UNREAD"], i);
            let link = format!("https://{who}.example/u");
            d.mail.lock().unwrap().links.insert(id, link);
        }
    }
    solomail::inbox::view(&d.store().db, 30, chrono::Utc::now().timestamp_millis()).unwrap();
}

#[test]
fn a_dead_unsubscribe_link_stops_nothing_and_nobody_is_asked_twice() {
    let d = Desk::new();
    newsletters(&d);
    d.mail
        .lock()
        .unwrap()
        .down
        .push("https://b.example/u".into());
    let e = d
        .run(&["unsubscribe", "--yes"], tidy::apply_with)
        .unwrap_err();
    assert!(e.to_string().contains("noreply@b.example"), "{e:#}");
    let calls = d.calls();
    let posts = |calls: &[String]| {
        let posts = calls.iter().filter(|c| c.starts_with("post "));
        posts.cloned().collect::<Vec<_>>()
    };
    assert_eq!(posts(&calls).len(), 3);
    assert_eq!(
        calls.last().unwrap().matches(',').count(),
        11,
        "all archived: {calls:?}"
    );

    // New mail from them, a new plan: only the sender that did not answer is asked again.
    d.mail.lock().unwrap().down.clear();
    newsletters(&d);
    d.run(&["unsubscribe", "--yes"], tidy::apply_with).unwrap();
    assert_eq!(posts(&d.calls()), ["post https://b.example/u"]);
    // Asked for by name, it is done again.
    d.run(&["noreply@a.example", "--yes"], tidy::unsubscribe_with)
        .unwrap();
    assert_eq!(posts(&d.calls()), ["post https://a.example/u"]);
}

/// The plan showed the mail of one box; a newer letter of the sender, in another box or of
/// another list in the same one, is not in it.
#[test]
fn a_plan_unsubscribes_by_the_letters_it_showed() {
    let d = Desk::new();
    newsletters(&d);
    for at in ["l2f/z", "rs/y"] {
        d.add(at, "noreply@a.example", "News", &["INBOX"], 0);
        let id = at.split_once('/').unwrap().1.to_string();
        let other = "https://other.example/u".to_string();
        d.mail.lock().unwrap().links.insert(id, other);
    }
    // Of the letters shown, the newest has the link that still works.
    for id in ["a1", "a2", "a3"] {
        let old = "https://other.example/old".to_string();
        d.mail.lock().unwrap().links.insert(id.into(), old);
    }
    d.run(&["unsubscribe", "--yes"], tidy::apply_with).unwrap();
    let calls = d.calls();
    assert!(
        calls.contains(&"post https://a.example/u".into()),
        "{calls:?}"
    );
    assert!(
        !calls.iter().any(|c| c.contains("other.example")),
        "{calls:?}"
    );
}

/// One letter of a killed run is back and nobody knows about the other: that is no success.
#[test]
fn an_undo_that_leaves_letters_unaccounted_for_says_so() {
    let d = Desk::new();
    let line =
        r#"{"at":"1","run":"r","action":"trash","account":"rs","intended":["a","b"],"ids":["a"]}"#;
    std::fs::write(d.dir.path().join("actions.jsonl"), format!("{line}\n")).unwrap();
    let e = d.run(&["--yes"], tidy::undo_with).unwrap_err().to_string();
    assert!(e.contains("no record of 1 more"), "{e}");
    assert_eq!(d.calls(), ["untrash rs/a"]);
}

/// Left unread, the option would look like a limit on what is taken.
#[test]
fn an_option_a_command_does_not_take_stops_it() {
    let d = Desk::new();
    d.add("rs/a", "a@acme.org", "one", &["INBOX"], 1);
    for line in [
        "archive from:acme.org --plan abc --yes",
        "trash from:acme.org --days 3 --yes",
        "keep --plan abc --yes",
        "keep account:rs --yes",
        "undo account:rs --yes",
        "apply all account:rs --yes",
        "undo -n 1 --yes",
        "unsubscribe a@acme.org --plan abc --yes",
        "apply all -n 1 --yes",
    ] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_solomail"))
            .args(line.split(' '))
            .output()
            .unwrap();
        let said = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(1), "{line}: {said}");
        assert!(said.contains("nothing was done"), "{line}: {said}");
    }
    assert!(!d.dir.path().join("actions.jsonl").exists());
}

#[test]
fn an_unsubscribe_logged_after_a_torn_line_is_not_asked_again() {
    let d = Desk::new();
    newsletters(&d);
    let log = d.dir.path().join("actions.jsonl");
    std::fs::write(&log, r#"{"at":"2026-01-01","act"#).unwrap();
    d.run(&["noreply@a.example", "--yes"], tidy::unsubscribe_with)
        .unwrap();
    assert_eq!(d.calls(), ["post https://a.example/u"]);
    d.run(&["unsubscribe", "--yes"], tidy::apply_with).unwrap();
    let calls = d.calls();
    assert!(calls.contains(&"post https://b.example/u".into()));
    assert!(
        !calls.contains(&"post https://a.example/u".into()),
        "{calls:?}"
    );
}

#[test]
fn a_no_and_a_window_nobody_answered_end_differently() {
    use std::os::unix::fs::PermissionsExt;
    let d = Desk::new();
    let config = d.dir.path().join("accounts.toml");
    let asks = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, asks.replace("[]", "[\"trash\", \"unsubscribe\"]")).unwrap();
    d.add("rs/a", "a@acme.org", "one", &["INBOX"], 1);
    newsletters(&d);
    let tool = d.dir.path().join("approve");
    let shell = |args: &[&str], answer: &str| {
        let script = format!("#!/bin/sh\ncat > /dev/null\necho '{answer}'\nexit 1\n");
        std::fs::write(&tool, script).unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_solomail"))
            .args(args)
            .env("SOLOMAIL_APPROVE", &tool)
            .output()
            .unwrap();
        (
            out.status.code().unwrap(),
            String::from_utf8(out.stderr).unwrap(),
        )
    };
    let trash = ["trash", "from:acme.org", "--yes"];
    let unsubscribe = ["unsubscribe", "noreply@a.example", "--yes"];
    for command in [&trash[..], &unsubscribe[..]] {
        let no = r#"{"approved": false, "how": "refused", "comment": "keep it"}"#;
        let (code, said) = shell(command, no);
        assert_eq!(code, 4, "{said}");
        assert!(
            said.contains("declined") && said.contains("keep it"),
            "{said}"
        );
        let (code, said) = shell(command, r#"{"approved": false, "how": "timeout"}"#);
        assert_eq!(code, 5, "{said}");
        assert!(said.contains("nobody answered"), "{said}");
        let (code, said) = shell(command, "");
        assert_eq!(code, 5, "{said}");
        assert!(said.contains("gave no answer"), "{said}");
    }
    // A no to unsubscribing leaves the mail of that group where it is, too.
    std::fs::write(&config, asks.replace("[]", "[\"unsubscribe\"]")).unwrap();
    let no = r#"{"approved": false, "how": "refused", "comment": ""}"#;
    let (code, said) = shell(&["apply", "unsubscribe", "--yes"], no);
    assert_eq!(code, 4, "{said}");
    assert!(!said.contains("/nonexistent"), "went on to archive: {said}");
    assert!(!d.dir.path().join("actions.jsonl").exists());
}

#[test]
fn keep_reports_what_it_did_and_forgets_no_run() {
    let d = Desk::new();
    let read = |name: &str| std::fs::read_to_string(d.dir.path().join(name)).unwrap();
    // people whose mail waits for no answer: the group `other`
    let config = read("accounts.toml") + "[inbox]\nignore = [\"acme.org\"]\n";
    std::fs::write(d.dir.path().join("accounts.toml"), config).unwrap();
    d.add("rs/p1", "Ann <ann@acme.org>", "The boiler", &["INBOX"], 1);
    d.add("rs/p2", "Bob <bob@acme.org>", "The roof", &["INBOX"], 2);
    d.add("l2f/p3", "Eve <eve@acme.org>", "The door", &["INBOX"], 1);
    d.add("l2f/p4", "Dan <dan@acme.org>", "The floor", &["INBOX"], 2);
    d.mail.lock().unwrap().down.push("l2f".into());
    let e = d.run(&["-n", "1", "--yes"], tidy::keep_with).unwrap_err();
    assert!(e.to_string().contains("l2f"), "{e:#}");
    let last: Value = serde_json::from_str(&read("keep-last.json")).unwrap();
    let (l2f, rs) = (&last["accounts"][0], &last["accounts"][1]);
    assert_eq!(
        (&last["applied"], &l2f["applied"], &rs["applied"]),
        (&false.into(), &false.into(), &true.into())
    );
    assert_eq!(
        (&rs["archived"], &l2f["error"]),
        (&1.into(), &"no connection".into())
    );
    assert_eq!(rs["people_archived"][0]["subject"], "The roof");
    assert_eq!(l2f["people_archived"], serde_json::json!([]), "still there");

    // The next run leaves nothing over; the first one can still be read.
    d.mail.lock().unwrap().down.clear();
    d.run(&["-n", "9", "--yes"], tidy::keep_with).unwrap();
    assert!(!read("keep-last.json").contains("The roof"));
    let runs: Vec<Value> = (read("keep.jsonl").lines())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(runs.len(), 4, "a line before each run and one after");
    assert_eq!(
        runs[0]["accounts"][1]["people_archived"][0]["subject"],
        "The roof"
    );
    assert_eq!(
        (&runs[0]["applied"], &runs[3]["applied"]),
        (&false.into(), &true.into())
    );
}

#[test]
fn account_limits_every_action_to_one_box() {
    let d = Desk::new();
    let promo = &["INBOX", "CATEGORY_PROMOTIONS"][..];
    for (at, age) in [("l2f/a", 0), ("rs/b", 0), ("l2f/c", 1), ("rs/d", 1)] {
        d.add(at, "a@shop.example", "Sale", promo, age);
    }
    let both = ["--yes", "--account", "l2f"];
    // the owner's view, of two boxes
    solomail::inbox::view(&d.store().db, 3, chrono::Utc::now().timestamp_millis()).unwrap();
    d.run(&[&["all"], &both[..]].concat(), tidy::apply_with)
        .unwrap();
    assert_eq!(d.calls(), ["archive l2f/a,c"]);
    d.run(&["--yes", "-a", "rs"], tidy::keep_with).unwrap();
    assert_eq!(d.calls(), ["archive rs/b,d"]);
    d.run(&both, tidy::undo_with).unwrap();
    assert_eq!(d.calls(), ["inbox l2f/a,c"], "not keep's, which came later");
    d.run(&both, tidy::undo_with).unwrap();
    assert!(d.calls().is_empty(), "nothing left there");

    // The newest letter of the sender is in l2f; the one asked for is not.
    d.add("rs/n", "noreply@news.example", "News", &["INBOX"], 2);
    d.add("l2f/n", "noreply@news.example", "News", &["INBOX"], 1);
    let link = "https://news.example/u".to_string();
    d.mail.lock().unwrap().links.insert("n".into(), link);
    let one = ["noreply@news.example", "--yes", "--account", "rs"];
    d.run(&one, tidy::unsubscribe_with).unwrap();
    let log = std::fs::read_to_string(d.dir.path().join("actions.jsonl")).unwrap();
    let last: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
    assert_eq!(
        (&last["action"], &last["account"]),
        (&"unsubscribe".into(), &"rs".into())
    );

    let typo = ["all", "--yes", "--account", "l2"];
    assert!(d.run(&typo, tidy::apply_with).is_err());
    assert!(d.run(&typo[1..], tidy::keep_with).is_err());
    assert!(d.run(&typo[1..], tidy::undo_with).is_err());
    assert!(d.run(&typo[1..], tidy::unsubscribe_with).is_err());
}

#[test]
fn unsubscribe_yes_takes_a_whole_address_and_that_one_only() {
    let d = Desk::new();
    newsletters(&d);
    for part in [
        "noreply",
        "a.example",
        "noreply@a",
        "noreply@a.example noreply@b.example",
    ] {
        let e = d.run(&["--yes", part], tidy::unsubscribe_with).unwrap_err();
        assert!(e.to_string().contains("whole address"), "{e:#}");
    }
    // An address that is part of another one is not that other one.
    d.run(&["reply@a.example", "--yes"], tidy::unsubscribe_with)
        .unwrap();
    assert!(d.calls().is_empty());
    d.run(&["NoReply@A.example", "--yes"], tidy::unsubscribe_with)
        .unwrap();
    assert_eq!(d.calls(), ["post https://a.example/u"]);
    // Without --yes a part is enough to look.
    d.run(&["a.example"], tidy::unsubscribe_with).unwrap();
    assert!(d.calls().is_empty());
}

#[test]
fn an_unsubscribe_the_server_did_not_take_is_a_failure() {
    let d = Desk::new();
    newsletters(&d);
    let link = "https://a.example/u".to_string();
    for status in [302, 404, 500] {
        d.mail.lock().unwrap().answers.insert(link.clone(), status);
        let one = ["noreply@a.example", "--yes"];
        let e = d.run(&one, tidy::unsubscribe_with).unwrap_err();
        assert!(e.to_string().contains(&format!("HTTP {status}")), "{e:#}");
    }
    // Not taken, so a plan asks again.
    d.mail.lock().unwrap().answers.clear();
    d.calls();
    d.run(&["unsubscribe", "--yes"], tidy::apply_with).unwrap();
    assert!(d.calls().contains(&format!("post {link}")));
}

#[test]
fn the_one_click_post_stays_with_the_host_the_letter_named() {
    let (first, other) = [(); 2]
        .map(|()| tiny_http::Server::http("127.0.0.1:0").unwrap())
        .into();
    let at = |s: &tiny_http::Server| format!("http://{}/u", s.server_addr().to_ip().unwrap());
    let (url, elsewhere) = (at(&first), at(&other));
    let answer = std::thread::spawn(move || {
        let location = format!("Location: {elsewhere}");
        let to = location.parse::<tiny_http::Header>().unwrap();
        let request = first.recv().unwrap();
        let post = request.method() == &tiny_http::Method::Post;
        request
            .respond(tiny_http::Response::empty(302).with_header(to))
            .unwrap();
        post
    });
    let followed = std::thread::spawn(move || {
        let request = other
            .recv_timeout(std::time::Duration::from_secs(1))
            .unwrap();
        request
            .map(|r| r.respond(tiny_http::Response::empty(200)))
            .is_some()
    });
    assert_eq!(solomail::act::one_click(&url).unwrap(), 302);
    assert!(answer.join().unwrap());
    assert!(!followed.join().unwrap(), "the redirect was followed");
}

#[test]
fn a_person_nobody_answered_is_no_candidate_for_unsubscribing() {
    let d = Desk::new();
    newsletters(&d);
    for i in 0..6 {
        let id = format!("rs/lena{i}");
        d.add(
            &id,
            "Lena <lena@home.example>",
            "The boiler",
            &["INBOX", "UNREAD"],
            i,
        );
    }
    let found = solomail::act::unsubscribe_candidates(&d.store().db, 90, 25).unwrap();
    let mut who: Vec<&str> = found.iter().map(|c| c["email"].as_str().unwrap()).collect();
    who.sort();
    let news = [
        "noreply@a.example",
        "noreply@b.example",
        "noreply@c.example",
    ];
    assert_eq!(who, news);
}

#[test]
fn the_terminal_view_lists_what_waits_fires_or_matters_at_any_age() {
    let d = Desk::new();
    let starred = &["INBOX", "IMPORTANT", "STARRED", "CATEGORY_UPDATES"][..];
    let alarm = "ALARM: \"api-5xx\" in US East (N. Virginia)";
    d.add(
        "rs/fire1",
        "AWS <no-reply@sns.amazonaws.com>",
        alarm,
        &["INBOX"],
        1,
    );
    d.add(
        "rs/fire2",
        "AWS <no-reply@sns.amazonaws.com>",
        alarm,
        &["INBOX"],
        2,
    );
    d.add(
        "rs/waits",
        "Ann <ann@acme.org>",
        "The contract",
        &["INBOX"],
        10,
    );
    d.add(
        "rs/bill",
        "Bank <statements@bank.example>",
        "Statement",
        starred,
        12,
    );
    let config = d.dir.path().join("accounts.toml");
    let shell = |args: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_solomail"))
            .args(args)
            .env("SOLOMAIL_ACCOUNTS", &config)
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    let view = shell(&["--days", "3"]);
    let under = |title: &str| {
        let from = view
            .find(title)
            .unwrap_or_else(|| panic!("no {title}: {view}"));
        view[from..].split("\n\n").next().unwrap().to_string()
    };
    let alerts = under("Alerts still firing (1)");
    assert!(
        alerts.contains("api-5xx") && alerts.contains("x2"),
        "{alerts}"
    );
    assert!(
        under("Waiting for your reply (1)").contains("The contract"),
        "{view}"
    );
    assert!(
        under("Important, older (1)").contains("Statement"),
        "{view}"
    );
}

#[test]
fn n_shows_every_older_letter_that_matters() {
    let d = Desk::new();
    let starred = &["INBOX", "IMPORTANT", "STARRED", "CATEGORY_UPDATES"][..];
    for i in 0..25 {
        let subject = format!("Statement {i}.");
        let at = format!("rs/bill{i}");
        d.add(&at, "Bank <statements@bank.example>", &subject, starred, 12);
    }
    let shell = |args: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_solomail"))
            .args(args)
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    let short = shell(&["-n", "15"]);
    assert!(short.contains("Important, older (25)"), "{short}");
    assert!(short.contains("and 10 more (-n to see them)"), "{short}");
    let whole = shell(&["-n", "100"]);
    assert_eq!(whole.matches("Statement ").count(), 25, "{whole}");
    assert!(!whole.contains("-n to see them"), "{whole}");
    // An agent reads all it is given: the newest, and how many there are.
    let v: Value = serde_json::from_str(&shell(&["--json"])).unwrap();
    let older = &v["important_older"];
    assert_eq!(older["messages"], 25);
    assert_eq!(older["newest"].as_array().unwrap().len(), 20);
}
