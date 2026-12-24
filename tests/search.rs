//! What a query selects, through the library's own entry points on a temporary index.

use std::sync::Once;

use solomail::{
    parse::{Message, addresses},
    search_at, select_at,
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

/// `trash cc:jane` must not take what was written to her.
#[test]
fn cc_is_not_to() {
    let ix = Index::new(&[("m1", "a@x.com", "jane@x.com", "Hello", &["INBOX"])]);
    let m = Message {
        id: "m2".into(),
        thread_id: "m2".into(),
        date_ms: 1_767_225_600_000,
        to: addresses("bob@x.com"),
        cc: addresses("jane@x.com"),
        ..Default::default()
    };
    upsert(&ix.store().db, "rs", &m).unwrap();
    assert_eq!(ix.find("cc:jane@x.com"), ["m2"]);
    assert_eq!(ix.find("to:jane@x.com"), ["m1", "m2"], "as Gmail's to:");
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

#[test]
fn a_bulk_query_takes_only_what_every_condition_names() {
    let ix = Index::new(&[
        (
            "m1",
            "a@x.com",
            "me@x.com",
            "Acme digest",
            &["INBOX", "Label_1"],
        ),
        ("m2", "b@x.com", "me@x.com", "Weekly digest", &["INBOX"]),
        ("m3", "c@x.com", "me@x.com", "Hello", &["Old Bills"]),
    ]);
    let labels = [("Label_1".to_string(), "Finance".to_string())];
    ix.store().put_labels("rs", &labels).unwrap();
    let take = |q: &str, n| {
        let (hits, more) = select_at(&ix.path(), q, None, n).unwrap();
        (ids(&hits), more)
    };
    let all = |ids: &[&str]| (ids.iter().map(|s| s.to_string()).collect::<Vec<_>>(), false);

    assert_eq!(take("acme digest", 9), all(&["m1"]));
    // Nothing has both words: a search falls back to either one, an action takes nothing.
    assert_eq!(ix.find("acme hello"), ["m1", "m3"]);
    assert_eq!(take("acme hello", 9), all(&[]));

    assert_eq!(take("from:x.com -label:finance", 9), all(&["m2", "m3"]));
    assert_eq!(take("in:inbox -digest", 9), all(&[]));
    assert_eq!(
        take("label:\"old bills\"", 9),
        all(&["m3"]),
        "an IMAP folder"
    );
    assert_eq!(take("-in:spam -is:starred", 9), all(&["m1", "m2", "m3"]));
    assert_eq!(take("-account:rs", 9), all(&[]));
    assert_eq!(take("digest", 2), all(&["m1", "m2"]));
    let (hits, more) = take("digest", 1);
    assert_eq!((hits.len(), more), (1, true), "the limit left one out");
}

#[test]
fn a_bulk_query_refuses_a_condition_it_cannot_apply() {
    let ix = Index::new(&[("m1", "a@x.com", "me@x.com", "Hello", &["INBOX"])]);
    // A label of another account guards nothing in this one.
    let labels = [("Label_1".to_string(), "Finance".to_string())];
    ix.store().put_labels("sd", &labels).unwrap();
    for q in [
        "",
        "  ",
        "!!!",
        "in:anywhere",
        "subject:hello",
        "has:drive",
        "hello category:promotions",
        "hello :x",
        "from: x.com",
        "hello -!!!",
        "hello -from:!!!",
        "hello -from:me",
        "hello -(from:a@x.com)",
        "hello -in:anywhere",
        "hello -label:typo",
        "hello -is:read",
        "label:%",
        "hello -account:typo",
        "account:rs -label:finance",
        "hello - from:a@x.com",
        "hello -from:(a@x.com)",
        "hello -from:{a@x.com",
        "hello -(a@x.com)",
        "hello -from:a@x.com,b@x.com",
        "hello -from:alice,bob",
        "hello -from:<a@x.com>",
        "hello -from:*@x.com",
        "hello -from:a@x.com.",
        "hello -from:a@",
        "hello OR from:a@x.com",
        "hello NOT from:a@x.com",
        "from:a@x.com -\"promo older_than:1y",
    ] {
        assert!(select_at(&ix.path(), q, None, 9).is_err(), "{q:?} accepted");
    }
    for q in ["from:x.com -from:\"Doe, Jane\"", "-from:o'neil@y.org hello"] {
        assert!(select_at(&ix.path(), q, None, 9).is_ok(), "{q:?} refused");
    }
    assert!(select_at(&ix.path(), "hello -label:finance", Some("rs"), 9).is_err());
    assert!(select_at(&ix.path(), "hello -label:finance", None, 9).is_ok());
}

/// Three letters that all say hello, from three people.
fn hello_box() -> Index {
    Index::new(&[
        (
            "m1",
            "Jane Doe <jane@x.com>",
            "me@mine.org",
            "Hello",
            &["INBOX"],
        ),
        (
            "m2",
            "bob@mail.x.com",
            "me@mine.org",
            "Hello annual report",
            &["INBOX"],
        ),
        (
            "m3",
            "news@shop.com",
            "me@mine.org",
            "Hello report, later annual",
            &["INBOX"],
        ),
    ])
}

impl Index {
    fn take(&self, q: &str) -> Vec<String> {
        ids(&select_at(&self.path(), q, None, 9)
            .unwrap_or_else(|e| panic!("{q} refused: {e}"))
            .0)
    }

    /// The error of a query a bulk action must not run.
    #[track_caller]
    fn refused(&self, q: &str) -> String {
        match select_at(&self.path(), q, None, 9) {
            Ok((hits, _)) => panic!("{q:?} accepted, takes {:?}", ids(&hits)),
            Err(e) => e.to_string(),
        }
    }
}

#[test]
fn a_bulk_query_takes_one_person_per_condition() {
    let ix = hello_box();
    for who in [
        "\"Jane Doe <jane@x.com>\"",
        "\"jane@x.com, bob@mail.x.com\"",
        "\"jane@x.com bob@mail.x.com\"",
        "\"jane@x.com OR bob@mail.x.com\"",
        "\"jane OR bob\"",
        "\"x.com, shop.com\"",
        "\"x.com shop.com\"",
        "\"jane; bob\"",
        "jane@x.com|bob@mail.x.com",
        "jane|bob",
        "jane|bob@x.com",
        "jane/bob",
        "x.com/shop.com",
        "x.com+shop.com",
        "mailto:jane@x.com",
        ".x.com",
        "@.x.com",
        "x..com",
        "x.com\u{ff0c}shop.com",
        "jane@x.com@",
        "jane@x.com+bob",
        "?ane@x.com",
        "[jane]",
    ] {
        for q in [
            format!("hello -from:{who}"),
            format!("hello -to:{who}"),
            format!("from:{who}"),
        ] {
            let e = ix.refused(&q);
            assert!(e.contains("not one address, domain or name"), "{q}: {e}");
        }
    }
    // Written like one name, but nobody has it and its parts are people here.
    for who in ["\"jane, bob\"", "\"jane and bob\"", "jane&bob", "jane+bob"] {
        let e = ix.refused(&format!("hello -from:{who}"));
        assert!(e.contains("nobody is called"), "{who}: {e}");
    }
    for (who, left) in [
        ("jane@x.com", &["m2", "m3"][..]),
        ("x.com", &["m3"]),
        ("@x.com", &["m2", "m3"]),
        ("jane", &["m2", "m3"]),
        ("\"Jane Doe\"", &["m2", "m3"]),
        ("\" jane@x.com \"", &["m2", "m3"]),
        ("noreply", &["m1", "m2", "m3"]),
        ("jane+news@x.com", &["m1", "m2", "m3"]),
        ("\"Booking.com Support\"", &["m1", "m2", "m3"]),
        ("\"O'Neil, J.R.\"", &["m1", "m2", "m3"]),
    ] {
        assert_eq!(ix.take(&format!("hello -from:{who}")), left, "{who}");
    }
}

#[test]
fn a_bulk_query_takes_me_only_when_every_account_searched_has_an_address() {
    let ix = hello_box();
    let db = ix.store().db;
    let set = |account: &str, email: Option<&str>| {
        let sql = "INSERT OR REPLACE INTO accounts(account, email) VALUES (?, ?)";
        db.execute(sql, (account, email)).unwrap();
    };
    // Mailroom stores its accounts with an empty address.
    for email in [None, Some("")] {
        set("rs", email);
        for q in ["hello -to:me", "hello -from:me", "to:me"] {
            assert!(ix.refused(q).contains("your address in rs"), "{q}");
        }
    }
    set("rs", Some("Me@Mine.org"));
    assert!(ix.take("hello -to:me").is_empty());
    assert_eq!(ix.take("hello -from:me"), ["m1", "m2", "m3"]);

    let room = Message {
        id: "r1".into(),
        thread_id: "r1".into(),
        from: addresses("ann@y.org"),
        to: addresses("me@room.org"),
        subject: "Hello".into(),
        ..Default::default()
    };
    upsert(&db, "room", &room).unwrap();
    set("room", Some(""));
    assert!(ix.refused("hello -to:me").contains("your address in room"));
    assert!(ix.refused("account:room -to:me").contains("in room"));
    assert!(ix.take("account:rs hello -to:me").is_empty());
}

#[test]
fn me_is_every_address_mail_was_sent_from_also_since_the_graph_was_built() {
    let ix = Index::new(&[
        ("m1", "me@mine.org", "ann@y.org", "Hello", &["SENT"]),
        ("m2", "ann@y.org", "me@mine.org", "Hello", &["INBOX"]),
    ]);
    let mut st = ix.store();
    let sql = "INSERT INTO accounts(account, email) VALUES ('rs', 'me@mine.org')";
    st.db.execute(sql, []).unwrap();
    solomail::graph::refresh(&mut st).unwrap();
    // the first letter sent from an alias comes with the next sync
    for (id, label) in [("m3", "SENT"), ("m4", "INBOX")] {
        let m = Message {
            id: id.into(),
            thread_id: id.into(),
            labels: vec![label.into()],
            from: addresses("Alias@Other.org"),
            to: addresses("ann@y.org"),
            subject: "Hello".into(),
            ..Default::default()
        };
        upsert(&st.db, "rs", &m).unwrap();
    }
    assert_eq!(ix.take("hello -from:me"), ["m2"]);
    assert_eq!(ix.find("from:me"), ["m1", "m3", "m4"]);
}

#[test]
fn a_bulk_query_drops_no_condition_it_cannot_read() {
    let ix = hello_box();
    for q in [
        "hello --from:jane@x.com",
        "hello \u{2013}from:jane@x.com",
        "hello -rfc822msgid:abc@x.com",
        "hello -from\u{ff1a}jane:x",
        "hello 10:30",
    ] {
        assert!(ix.refused(q).contains("not an operator"), "{q}");
    }
    for q in [
        "from:shop.com \"!!!\"",
        "from:shop.com $$$",
        "from:shop.com ___",
        "from:shop.com \"\"",
        "hello -___",
    ] {
        assert!(ix.refused(q).contains("no word to look for"), "{q}");
    }
    for q in [
        "hello \u{2013}report",
        "hello !report",
        "from:shop.com !!!",
        "hello -annual,jane",
        "hello -annual|jane",
        "hello -*port",
        "hello -\"\"",
    ] {
        assert!(ix.refused(q).contains("on its own"), "{q}");
    }
    assert!(ix.refused("hello -thread:typo").contains("no such thread"));
    assert_eq!(ix.take("hello -thread:m1"), ["m2", "m3"]);
    assert_eq!(ix.take("thread:m1"), ["m1"]);
}

#[test]
fn a_bulk_query_keeps_words_written_as_one_side_by_side() {
    let ix = hello_box();
    assert_eq!(ix.take("\"annual report\""), ["m2"]);
    assert_eq!(ix.take("hello -\"Annual Report\""), ["m1", "m3"]);
    assert_eq!(ix.take("annual report"), ["m2", "m3"]);
    assert_eq!(ix.take("\"report, later\""), ["m3"]);
    assert_eq!(ix.take("hello jane@x.com"), ["m1"]);
    assert_eq!(ix.take("hello -jane@x.com"), ["m2", "m3"]);
    assert_eq!(ix.take("reports"), ["m2", "m3"], "one word is stemmed");
}
