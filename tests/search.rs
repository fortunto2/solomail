//! What a query selects, through the library's own entry points on a temporary index.

use std::sync::Once;

use solomail::{
    parse::{Message, addresses},
    search_at,
    store::{Store, upsert},
};

/// One indexed letter: id, From, To, subject, labels.
type Letter<'a> = (&'a str, &'a str, &'a str, &'a str, &'a [&'a str]);

struct Index {
    dir: tempfile::TempDir,
}

impl Index {
    fn new(letters: &[Letter]) -> Self {
        static ENV: Once = Once::new();
        // The owner's own accounts file is never read. Every test comes through here first.
        ENV.call_once(|| unsafe { std::env::set_var("SOLOMAIL_ACCOUNTS", "/nonexistent") });
        let index = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        let st = index.store();
        for (n, (id, from, to, subject, labels)) in letters.iter().enumerate() {
            let m = Message {
                id: id.to_string(),
                thread_id: id.to_string(),
                date_ms: 1_767_225_600_000 + n as i64 * 86_400_000,
                labels: labels.iter().map(|l| l.to_string()).collect(),
                from: addresses(from),
                to: addresses(to),
                subject: subject.to_string(),
                ..Default::default()
            };
            upsert(&st.db, "rs", &m).unwrap();
        }
        index
    }

    fn path(&self) -> std::path::PathBuf {
        self.dir.path().join("mail.db")
    }

    fn store(&self) -> Store {
        Store::open(&self.path()).unwrap()
    }

    /// The ids a plain search returns, in order of id.
    fn find(&self, q: &str) -> Vec<String> {
        ids(&search_at(&self.path(), q, None, 50).unwrap())
    }
}

fn ids(hits: &[serde_json::Value]) -> Vec<String> {
    let mut out: Vec<String> = hits
        .iter()
        .map(|h| h["id"].as_str().unwrap().to_string())
        .collect();
    out.sort();
    out
}

#[test]
fn a_period_that_is_not_one_is_an_error() {
    let ix = Index::new(&[("m1", "a@x.com", "me@x.com", "Hello", &["INBOX"])]);
    for q in [
        "newer_than:7д",
        "newer_than:д",
        "older_than:9223372036854775807y",
        "older_than:99999999999d",
        "older_than:-1y",
        "newer_than:d",
    ] {
        let e = search_at(&ix.path(), q, None, 5).unwrap_err().to_string();
        assert!(e.contains("not a period"), "{q}: {e}");
    }
    assert_eq!(ix.find("older_than:0d newer_than:100y"), ["m1"]);
}

#[test]
fn names_and_labels_match_in_any_case_of_any_script() {
    let ix = Index::new(&[
        (
            "m1",
            "Иван Петров <ip@x.com>",
            "me@x.com",
            "One",
            &["INBOX", "Label_1"],
        ),
        ("m2", "ann@y.org", "Фёдор <f@x.com>", "Two", &["INBOX"]),
    ]);
    let labels = [("Label_1".to_string(), "Клиенты".to_string())];
    ix.store().put_labels("rs", &labels).unwrap();
    for q in [
        "from:Иван",
        "from:иван",
        "from:ИВАН",
        "label:Клиенты",
        "label:КЛИЕНТЫ",
    ] {
        assert_eq!(ix.find(q), ["m1"], "{q}");
    }
    assert_eq!(ix.find("to:ФЕДОР"), ["m2"], "ё and е are one letter");
    assert_eq!(ix.find("-from:Иван"), ["m2"]);
    assert_eq!(ix.find("-label:Клиенты"), ["m2"]);
}

#[test]
fn from_and_to_take_whole_addresses_domains_and_words() {
    let ix = Index::new(&[
        ("m1", "a@x.com", "me@mine.org", "One", &["INBOX"]),
        (
            "m2",
            "Netflix.com <a@fedex.com>",
            "james@mine.org",
            "Two",
            &["INBOX"],
        ),
        ("m3", "b@mail.x.com", "me@mine.org", "Three", &["INBOX"]),
        (
            "m4",
            "billing@stripe.com",
            "me@mine.org",
            "Four",
            &["INBOX"],
        ),
        (
            "m5",
            "\"Doe, Jane\" <jane.doe@acme-corp.com>",
            "me@mine.org",
            "Five",
            &["INBOX"],
        ),
        (
            "m6",
            "Me <me@mine.org>",
            "doe@acme-corp.com",
            "Six",
            &["SENT"],
        ),
    ]);
    ix.store()
        .db
        .execute(
            "INSERT INTO accounts(account, email) VALUES ('rs', 'Me@Mine.org')",
            [],
        )
        .unwrap();
    for (q, want) in [
        ("from:x.com", &["m1", "m3"][..]),
        ("from:@x.com", &["m1"]),
        ("from:A@X.com", &["m1"]),
        ("from:stripe", &["m4"]),
        ("from:strip", &[]),
        ("from:jane.doe", &["m5"]),
        ("from:acme", &["m5"]),
        ("from:\"Doe, Jane\"", &["m5"]),
        ("from:doe@acme-corp.com", &[]),
        ("from:me", &["m6"]),
        ("to:me", &["m1", "m3", "m4", "m5"]),
        ("from:%", &[]),
        ("from:j_ne", &[]),
        ("-from:x.com -from:me", &["m2", "m4", "m5"]),
    ] {
        assert_eq!(ix.find(q), want, "{q}");
    }
}
