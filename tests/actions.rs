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
        let hands = Hands {
            journal: Journal::here(),
            writer: &writer,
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
