//! The inbox view, the plan it saves and what `keep` would hold, over an index filled by hand.
//! Its own process: the index, the plans and the config are found through the environment, so
//! every test points it at its own folder and holds the lock while it runs.

use std::sync::{Mutex, MutexGuard};

use solomail::inbox::{self, Item};
use solomail::parse::{Message, addresses};
use solomail::store::{Store, upsert};

const DAY: i64 = 86_400_000;

static ENV: Mutex<()> = Mutex::new(());

struct Box_ {
    s: Store,
    now: i64,
    dir: tempfile::TempDir,
    _env: MutexGuard<'static, ()>,
}

/// One letter: who, subject, labels, age in days, and its headers when they were read.
struct Letter<'a>(
    &'a str,
    &'a str,
    &'a str,
    &'a [&'a str],
    i64,
    Option<&'a [(&'a str, &'a str)]>,
);

impl Box_ {
    fn new() -> Self {
        let env = ENV.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        // SAFETY: every test here reads and writes the environment under this lock.
        unsafe {
            std::env::set_var("SOLOMAIL_DB", dir.path().join("mail.db"));
            std::env::set_var("SOLOMAIL_ACCOUNTS", dir.path().join("accounts.toml"));
        }
        let s = Store::open(&dir.path().join("mail.db")).unwrap();
        s.db.execute(
            "INSERT INTO accounts(account, email) VALUES ('rs', 'me@corp.example')",
            [],
        )
        .unwrap();
        Self {
            s,
            now: chrono::Utc::now().timestamp_millis(),
            dir,
            _env: env,
        }
    }

    fn add(&mut self, l: Letter) {
        let Letter(id, from, subject, labels, age, headers) = l;
        let m = Message {
            id: id.into(),
            thread_id: format!("t-{id}"),
            date_ms: self.now - age * DAY - 60_000,
            labels: labels.iter().map(|l| l.to_string()).collect(),
            from: addresses(from),
            to: addresses("me@corp.example"),
            subject: subject.into(),
            body: "Text.".into(),
            list: headers.map(|h| {
                h.iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect()
            }),
            ..Default::default()
        };
        upsert(&self.s.db, "rs", &m).unwrap();
        solomail::graph::refresh(&mut self.s).unwrap();
    }

    fn view(&self, days: i64) -> serde_json::Value {
        inbox::view(&self.s.db, days, self.now).unwrap()
    }
}

fn ids(items: &[Item]) -> Vec<&str> {
    let mut v: Vec<&str> = items.iter().map(|i| i.id.as_str()).collect();
    v.sort();
    v
}

const PLAIN: Option<&[(&str, &str)]> = Some(&[]);

#[test]
fn a_person_who_writes_often_and_is_never_answered_is_not_a_newsletter() {
    let mut b = Box_::new();
    for i in 0..6 {
        let n = |p: &str| format!("{p}{i}");
        b.add(Letter(
            &n("landlord"),
            "Lena <lena@home.example>",
            "The boiler",
            &["INBOX", "UNREAD"],
            i,
            PLAIN,
        ));
        b.add(Letter(
            &n("boss"),
            "Boss <boss@corp.example>",
            "Plan",
            &["INBOX", "UNREAD"],
            i,
            None,
        ));
        b.add(Letter(
            &n("unread"),
            "Digest <digest@old.example>",
            "Weekly",
            &["INBOX", "UNREAD"],
            i,
            None,
        ));
        b.add(Letter(
            &n("list"),
            "Shop <deals@shop.example>",
            "Deals",
            &["INBOX", "UNREAD"],
            i,
            Some(&[("List-Unsubscribe", "<https://shop.example/u>")]),
        ));
    }
    let (bulk, _) = inbox::bulk_senders(&b.s.db).unwrap();
    let mut bulk: Vec<&str> = bulk.iter().map(String::as_str).collect();
    bulk.sort();
    assert_eq!(bulk, ["deals@shop.example", "digest@old.example"]);

    let (kept, gone) = inbox::keep_plan(&b.s.db, 12).unwrap();
    let mut people: Vec<String> = (0..6)
        .flat_map(|i| [format!("landlord{i}"), format!("boss{i}")])
        .collect();
    people.sort();
    assert_eq!(ids(&kept), people);
    for (it, group) in &gone {
        assert_eq!(*group, "unsubscribe", "{}", it.id);
        // bulk by volume alone: `keep` names this sender, it may be a person
        assert_eq!(it.headers_unread, it.id.starts_with("unread"), "{}", it.id);
    }
    assert_eq!(gone.len(), 12);
}
