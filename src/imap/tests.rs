//! imap.rs: messages, folders and moves, against a server in memory.

use super::*;

const REPLY: &[u8] = b"From: =?UTF-8?B?0JDQvdC90LA=?= <Anna@Example.com>\r\n\
To: me@icloud.com\r\n\
Subject: Re: =?UTF-8?Q?=D0=B4=D0=BE=D0=B3=D0=BE=D0=B2=D0=BE=D1=80?=\r\n\
Date: Tue, 1 Dec 2026 10:00:00 +0000\r\n\
Message-ID: <b@x>\r\n\
In-Reply-To: <a@x>\r\n\
References: <a@x>\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"B\"\r\n\
\r\n\
--B\r\n\
Content-Type: text/html; charset=utf-8\r\n\
\r\n\
<p>Signed &amp; attached</p>\r\n\
--B\r\n\
Content-Type: application/pdf; name=\"contract.pdf\"\r\n\
Content-Disposition: attachment; filename=\"contract.pdf\"\r\n\
Content-Transfer-Encoding: base64\r\n\
\r\n\
JVBERi0=\r\n\
--B--\r\n";

const FIRST: &[u8] = b"From: me@icloud.com\r\nTo: anna@example.com\r\nSubject: contract\r\n\
Message-ID: <a@x>\r\nDate: Mon, 30 Nov 2026 09:00:00 +0000\r\n\r\nPlease sign.\r\n";

#[test]
fn a_raw_message_becomes_a_row_in_the_thread_it_answers() {
    let m = message("icloud", "id1".into(), REPLY, 0);
    assert_eq!(m.subject, "Re: договор");
    assert_eq!(
        m.from,
        vec![Addr {
            name: "Анна".into(),
            email: "anna@example.com".into()
        }]
    );
    assert_eq!(m.body.trim(), "Signed & attached");
    assert_eq!(m.attachments, ["contract.pdf"]);
    assert_eq!(
        m.date_ms, 1_796_119_200_000,
        "the Date header without INTERNALDATE"
    );
    let first = message("icloud", "id0".into(), FIRST, 5);
    assert_eq!(first.date_ms, 5, "INTERNALDATE wins");
    assert_eq!(
        m.thread_id, first.thread_id,
        "reply and original share a thread"
    );
    let other = message("icloud", "id2".into(), b"Subject: x\r\n\r\nno ids", 0);
    assert_eq!(other.thread_id, "id2");
}

#[test]
fn an_outlook_forward_is_kept_and_an_outlook_reply_says_it_was_cut() {
    let read = |subject: &str| {
        let raw = format!(
            "From: Ann <ann@x.com>\r\nTo: me@corp.example\r\nSubject: {subject}\r\n\r\n\
             See below.\r\n\r\nFrom: Bob <bob@y.com>\r\nSent: Monday\r\nTo: Ann\r\n\
             Subject: price\r\n\r\nThe price is 5000 EUR."
        );
        message("icloud", "f".into(), raw.as_bytes(), 0).body
    };
    assert!(read("FW: price").ends_with("The price is 5000 EUR."));
    assert_eq!(read("RE: price"), "See below.\n\n[>…]");
}

#[test]
fn folders_and_flags_map_to_the_labels_search_knows() {
    let f = |name: &str, special: Option<&str>| {
        folder_labels(&Folder {
            name: name.into(),
            special: special.map(String::from),
        })
    };
    assert_eq!(f("INBOX", None), ["INBOX"]);
    assert_eq!(f("Sent Messages", None), ["SENT"]);
    assert_eq!(f("Junk", Some("\\Junk")), ["SPAM"]);
    assert_eq!(f("Deleted Messages", None), ["TRASH"]);
    assert_eq!(f("Archive", Some("\\Archive")), ["Archive"]);
    assert_eq!(flag_labels(&["\\Flagged".into()]), ["UNREAD", "STARRED"]);
    assert!(flag_labels(&["\\Seen".into()]).is_empty());
}

/// A server in memory: folder -> (uidvalidity, uid -> (flags, raw)).
type Stored = (u32, Vec<String>, Vec<u8>);

struct Fake {
    boxes: Vec<(Folder, u32, Vec<Stored>)>,
    fetched: usize,
}

impl Mailbox for Fake {
    fn folders(&mut self) -> Result<Vec<Folder>> {
        Ok(self.boxes.iter().map(|b| b.0.clone()).collect())
    }
    fn uids(&mut self, folder: &str) -> Result<Listing> {
        let b = self.boxes.iter().find(|b| b.0.name == folder).unwrap();
        Ok((b.1, b.2.iter().map(|(u, f, _)| (*u, f.clone())).collect()))
    }
    fn fetch(&mut self, folder: &str, _: u32, uids: &[u32]) -> Result<Vec<Fetched>> {
        let b = self.boxes.iter().find(|b| b.0.name == folder).unwrap();
        let out: Vec<_> =
            b.2.iter()
                .filter(|(u, _, _)| uids.contains(u))
                .map(|(u, _, raw)| (*u, raw.clone(), 1000))
                .collect();
        self.fetched += out.len();
        Ok(out)
    }
}

fn folder(name: &str, special: Option<&str>) -> Folder {
    Folder {
        name: name.into(),
        special: special.map(String::from),
    }
}

#[test]
fn sync_fetches_new_relabels_changed_drops_gone_and_skips_junk() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(&dir.path().join("m.db")).unwrap();
    let mut api = Fake {
        fetched: 0,
        boxes: vec![
            (folder("INBOX", None), 7, vec![(1, vec![], REPLY.to_vec())]),
            (
                folder("Sent Messages", Some("\\Sent")),
                7,
                vec![(1, vec!["\\Seen".into()], FIRST.to_vec())],
            ),
            (
                folder("Junk", Some("\\Junk")),
                7,
                vec![(1, vec![], FIRST.to_vec())],
            ),
            (folder("Notes", None), 7, vec![(1, vec![], FIRST.to_vec())]),
        ],
    };
    let r = sync(&mut store, "icloud", "me@icloud.com", &mut api).unwrap();
    assert_eq!((r.mode, r.fetched, r.deleted), ("full", 2, 0));
    let hits = crate::search_at(&dir.path().join("m.db"), "договор is:unread", None, 10).unwrap();
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0]["account"], "icloud");
    assert!(
        crate::search_at(&dir.path().join("m.db"), "in:sent contract", None, 10)
            .unwrap()
            .len()
            == 1
    );

    // Read on the phone, the sent copy deleted: nothing fetched again.
    api.boxes[0].2[0].1 = vec!["\\Seen".into()];
    api.boxes[1].2.clear();
    let r = sync(&mut store, "icloud", "me@icloud.com", &mut api).unwrap();
    assert_eq!(
        (r.mode, r.fetched, r.relabeled, r.deleted),
        ("incremental", 0, 1, 1)
    );
    assert_eq!(api.fetched, 2);
    assert!(
        crate::search_at(&dir.path().join("m.db"), "договор is:unread", None, 10)
            .unwrap()
            .is_empty()
    );
    assert_eq!(store.state("icloud").unwrap().email, "me@icloud.com");
}

#[test]
fn an_imap_account_needs_its_address_and_not_both_sources() {
    let ok = crate::parse_accounts(
        "[accounts.icloud]\nimap = \"imap.mail.me.com\"\nemail = \"Me@iCloud.com\"\n",
    )
    .unwrap();
    assert_eq!(ok[0].imap.as_deref(), Some("imap.mail.me.com"));
    assert_eq!(ok[0].email.as_deref(), Some("me@icloud.com"));
    assert!(crate::parse_accounts("[accounts.i]\nimap = \"h\"\n").is_err());
    assert!(
        crate::parse_accounts("[accounts.i]\nimap = \"h\"\ngws = \"g\"\nemail = \"a@b\"\n")
            .is_err()
    );
    assert!(crate::parse_accounts("[accounts.i]\nemail = \"a@b\"\n").is_err());
}

#[test]
fn copyuid_pairs_the_old_uids_with_the_new() {
    let r = "* OK [COPYUID 1653292441 142,399:400 41:43] Completed\r\nA1 OK done\r\n";
    assert_eq!(
        copyuid(r),
        Some((1_653_292_441, vec![(142, 41), (399, 42), (400, 43)]))
    );
    assert_eq!(copyuid("A1 OK [COPYUID 7 1,2 5] x"), None, "counts differ");
    assert_eq!(copyuid("A1 OK done"), None);
    assert_eq!(uid_set("5:3,9"), Some(vec![3, 4, 5, 9]));
}

#[test]
fn header_fields_unfolds_and_picks() {
    let raw = b"From: a@b\r\nList-Unsubscribe: <https://x/u?id=1>,\r\n <mailto:u@x>\r\nlist-unsubscribe-post: List-Unsubscribe=One-Click\r\n\r\n";
    assert_eq!(
        header_fields(raw, &["List-Unsubscribe", "List-Unsubscribe-Post"]),
        [
            (
                "List-Unsubscribe".to_string(),
                "<https://x/u?id=1>, <mailto:u@x>".to_string()
            ),
            (
                "list-unsubscribe-post".to_string(),
                "List-Unsubscribe=One-Click".to_string()
            ),
        ]
    );
}

#[test]
fn a_message_solomail_moved_keeps_its_id_and_is_not_fetched_again() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(&dir.path().join("m.db")).unwrap();
    let mut api = Fake {
        fetched: 0,
        boxes: vec![
            (folder("INBOX", None), 1, vec![(5, vec![], REPLY.to_vec())]),
            (folder("Archive", Some("\\Archive")), 9, vec![]),
        ],
    };
    sync(&mut store, "icloud", "me@icloud.com", &mut api).unwrap();
    let id = message_id("icloud", "INBOX", 1, 5);
    assert_eq!(
        location(&store.db, "icloud", &id).unwrap(),
        Some(("INBOX".into(), 1, 5))
    );

    // Archived: the server now has it in Archive as UID 77, COPYUID said so.
    let raw = api.boxes[0].2.remove(0);
    api.boxes[1].2.push((77, raw.1, raw.2));
    locate(&store.db, "icloud", &id, "Archive", 9, 77).unwrap();
    let r = sync(&mut store, "icloud", "me@icloud.com", &mut api).unwrap();
    assert_eq!((r.fetched, r.relabeled, r.deleted), (0, 1, 0), "{r:?}");
    let hit = crate::search_at(&dir.path().join("m.db"), "договор", None, 5).unwrap();
    assert_eq!(hit[0]["id"], id.as_str());
    assert!(!hit[0]["labels"].to_string().contains("INBOX"), "{hit:?}");
}

#[test]
fn a_folder_is_sent_or_trash_by_its_whole_name() {
    let f = |name: &str| folder_labels(&folder(name, None));
    assert_eq!(f("Sentry"), ["Sentry"]);
    assert_eq!(f("Deleted projects"), ["folder:Deleted_projects"]);
    for sent in ["Sent", "Sent Items", "sent-mail", "Sent_Mail"] {
        assert_eq!(f(sent), ["SENT"], "{sent}");
    }
    assert_eq!(f("Deleted Items"), ["TRASH"]);
}

#[test]
fn a_folder_of_two_words_is_one_label_with_its_name() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("m.db");
    let mut store = Store::open(&db).unwrap();
    let mut api = Fake {
        fetched: 0,
        boxes: vec![(
            folder("Old Inbox", None),
            7,
            vec![(1, vec![], FIRST.to_vec())],
        )],
    };
    sync(&mut store, "icloud", "me@icloud.com", &mut api).unwrap();
    let find = |q: &str| crate::search_at(&db, q, None, 10).unwrap();
    assert!(find("contract in:inbox").is_empty());
    let hit = find("contract label:\"old inbox\"");
    assert_eq!(hit.len(), 1);
    assert_eq!(hit[0]["labels"][0], "Old Inbox");
}

#[test]
fn a_header_quoted_in_the_body_is_not_a_header() {
    let raw = b"Subject: hi\r\n\r\nList-Unsubscribe: <https://x/u>\r\n";
    assert!(header_fields(raw, &["List-Unsubscribe"]).is_empty());
}

/// `f` on its own thread: a call that hangs fails its test instead of hanging it.
fn within<T: Send + 'static>(secs: u64, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(f()));
    rx.recv_timeout(Duration::from_secs(secs))
        .expect("still waiting for the server")
}

/// A server that sends `greeting` to whoever connects and then says nothing.
fn silent(greeting: &'static str) -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        std::io::Write::write_all(&mut s, greeting.as_bytes()).unwrap();
        std::thread::sleep(Duration::from_secs(60));
    });
    port
}

const SOON: Duration = Duration::from_millis(300);

#[test]
fn a_server_that_accepts_and_never_answers_is_an_error() {
    let port = silent("");
    let e = within(10, move || {
        open("127.0.0.1", port, imap::ConnectionMode::Tls, SOON, SOON).map(drop)
    });
    assert!(format!("{:#}", e.unwrap_err()).contains("no answer in"));
}

#[test]
fn a_server_that_falls_silent_after_the_greeting_is_an_error() {
    let port = silent("* OK ready\r\n");
    let refused = within(10, move || {
        let plain = imap::ConnectionMode::Plaintext;
        let c = open("127.0.0.1", port, plain, Duration::from_secs(5), SOON).unwrap();
        c.login("me", "pass").is_err()
    });
    assert!(refused);
}

#[test]
fn a_lost_connection_ends_the_sync_instead_of_failing_every_batch() {
    struct Lost(Fake, usize);
    impl Mailbox for Lost {
        fn folders(&mut self) -> Result<Vec<Folder>> {
            self.0.folders()
        }
        fn uids(&mut self, folder: &str) -> Result<Listing> {
            self.0.uids(folder)
        }
        fn fetch(&mut self, _: &str, _: u32, _: &[u32]) -> Result<Vec<Fetched>> {
            self.1 += 1;
            Err(imap::Error::ConnectionLost.into())
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(&dir.path().join("m.db")).unwrap();
    let mail = (1..=120).map(|u| (u, vec![], FIRST.to_vec())).collect();
    let boxes = vec![(folder("INBOX", None), 7, mail)];
    let mut api = Lost(Fake { fetched: 0, boxes }, 0);
    assert!(sync(&mut store, "icloud", "me@icloud.com", &mut api).is_err());
    assert_eq!(api.1, 1);
}

type Said = std::sync::Arc<std::sync::Mutex<Vec<String>>>;

/// A signed-in session with a server that answers each command with `answer(command)`, untagged
/// lines first and the tagged line as `TAG ...`; and every command it was given.
fn scripted(answer: fn(&str) -> &'static str) -> (Server, Said) {
    use std::io::{BufRead, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let said = Said::default();
    let log = said.clone();
    std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.write_all(b"* OK ready\r\n").unwrap();
        for line in std::io::BufReader::new(s.try_clone().unwrap()).lines() {
            let Ok(line) = line else { return };
            let (tag, command) = line.split_once(' ').unwrap();
            let reply = match command.starts_with("LOGIN") {
                true => "TAG OK in\r\n",
                false => {
                    log.lock().unwrap().push(command.to_string());
                    answer(command)
                }
            };
            s.write_all(reply.replace("TAG", tag).as_bytes()).unwrap();
        }
    });
    let (plain, wait) = (imap::ConnectionMode::Plaintext, Duration::from_secs(5));
    let client = open("127.0.0.1", port, plain, wait, wait).unwrap();
    let session = client.login("me", "pass").map_err(|(e, _)| e).unwrap();
    (Server { session }, said)
}

/// A writer over that server, whose index has letter `five` as UID 5 and `six` as UID 6 of
/// INBOX, UIDVALIDITY 1.
fn writer(answer: fn(&str) -> &'static str) -> (tempfile::TempDir, Writer, Said) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("m.db")).unwrap();
    for (id, uid) in [("five", 5), ("six", 6)] {
        locate(&store.db, "icloud", id, "INBOX", 1, uid).unwrap();
    }
    let (server, said) = scripted(answer);
    let w = Writer {
        account: "icloud".into(),
        inner: std::sync::Mutex::new((server, store)),
        archive: "Archive".into(),
        trash: "Deleted Messages".into(),
        folders: ["INBOX", "Clients"].map(String::from).to_vec(),
        uidplus: true,
    };
    (dir, w, said)
}

#[test]
fn a_folder_renumbered_between_the_list_and_the_letters_is_read_anew() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    static LOOKS: AtomicUsize = AtomicUsize::new(0);
    let (mut api, _said) = scripted(|c| match c {
        c if c.starts_with("LIST") => "* LIST () \"/\" INBOX\r\nTAG OK done\r\n",
        // UID 5 was one letter when it was listed, and is another when it is fetched
        c if c.starts_with("EXAMINE") => match LOOKS.fetch_add(1, SeqCst) {
            0 => "* 1 EXISTS\r\n* OK [UIDVALIDITY 1] ok\r\nTAG OK done\r\n",
            _ => "* 1 EXISTS\r\n* OK [UIDVALIDITY 2] ok\r\nTAG OK done\r\n",
        },
        c if c.starts_with("UID FETCH 1:*") => {
            "* 1 FETCH (UID 5 FLAGS (\\Seen))\r\nTAG OK done\r\n"
        }
        _ => "* 1 FETCH (UID 5 BODY[] {15}\r\nSubject: x\r\n\r\nB)\r\nTAG OK done\r\n",
    });
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(&dir.path().join("m.db")).unwrap();
    let ids = |store: &Store| -> Vec<String> {
        let all = indexed(store, "icloud").unwrap();
        all.into_keys().collect()
    };
    let r = sync(&mut store, "icloud", "me@icloud.com", &mut api).unwrap();
    assert_eq!((r.fetched, r.failed), (0, 1));
    assert!(ids(&store).is_empty());
    let r = sync(&mut store, "icloud", "me@icloud.com", &mut api).unwrap();
    assert_eq!((r.fetched, r.failed), (1, 0));
    assert_eq!(ids(&store), [message_id("icloud", "INBOX", 2, 5)]);
}

#[test]
fn a_renumbered_folder_stops_every_change() {
    use crate::act::GmailWrite;
    let (_d, w, said) = writer(|c| match c {
        "SELECT \"INBOX\"" | "EXAMINE \"INBOX\"" => {
            "* 2 EXISTS\r\n* OK [UIDVALIDITY 2] ok\r\nTAG OK done\r\n"
        }
        _ => "TAG OK [COPYUID 3 5 50] done\r\n",
    });
    let e = w.trash("five").unwrap_err();
    assert!(format!("{e:#}").contains("run `solomail sync` first"));
    assert!(w.modify(&["five".into()], &[], &["UNREAD"]).is_err());
    assert!(w.headers("five", &["List-Unsubscribe"]).is_err());
    let said = said.lock().unwrap();
    assert!(said.iter().all(|c| !c.starts_with("UID ")), "{said:?}");
}

#[test]
fn only_letters_the_server_copied_are_expunged_and_counted() {
    let (_d, w, said) = writer(|c| match c {
        "SELECT \"INBOX\"" => "* 1 EXISTS\r\n* OK [UIDVALIDITY 1] ok\r\nTAG OK done\r\n",
        // UID 6 was moved on the phone: only 5 is there to copy, and alone it copies nothing
        "UID COPY 5,6 \"Deleted Messages\"" => "TAG OK [COPYUID 3 5 50] done\r\n",
        _ => "TAG OK done\r\n",
    });
    let ids = ["five".to_string(), "six".to_string()];
    assert_eq!(w.move_to(&ids, "Deleted Messages").unwrap(), ["five"]);
    assert!(!crate::act::GmailWrite::trash(&w, "six").unwrap());
    let said = said.lock().unwrap();
    let changes: Vec<&str> = said
        .iter()
        .map(String::as_str)
        .filter(|c| c.starts_with("UID STORE") || c.starts_with("UID EXPUNGE"))
        .collect();
    assert_eq!(
        changes,
        ["UID STORE 5 +FLAGS.SILENT (\\Deleted)", "UID EXPUNGE 5"]
    );
    let store = &w.inner.lock().unwrap().1;
    let at = |id: &str| location(&store.db, "icloud", id).unwrap();
    assert_eq!(at("five"), Some(("Deleted Messages".into(), 3, 50)));
    assert_eq!(at("six"), Some(("INBOX".into(), 1, 6)));
}

/// The server moved both and the index could not write the first down: both are said to be moved,
/// and an undo looks on the server and not into that index.
#[test]
fn what_the_server_moved_is_known_even_when_the_index_fails() {
    use crate::act::{GmailWrite, Partly};
    let (_d, w, said) = writer(|c| match c {
        "SELECT \"INBOX\"" | "EXAMINE \"INBOX\"" => {
            "* 2 EXISTS\r\n* OK [UIDVALIDITY 1] ok\r\nTAG OK done\r\n"
        }
        "UID COPY 5,6 \"Archive\"" => "TAG OK [COPYUID 3 5,6 50,51] done\r\n",
        _ => "TAG OK done\r\n",
    });
    let index = |sql: &str| w.inner.lock().unwrap().1.db.execute_batch(sql).unwrap();
    index(
        "CREATE TEMP TRIGGER full BEFORE INSERT ON imap_uids WHEN new.id = 'five'
         BEGIN SELECT raise(ABORT, 'disk full'); END;",
    );
    let ids = ["five".to_string(), "six".to_string()];
    let e = w.move_to(&ids, "Archive").unwrap_err();
    assert_eq!(e.downcast_ref::<Partly>().unwrap().0, ids, "{e:#}");
    let six = location(&w.inner.lock().unwrap().1.db, "icloud", "six").unwrap();
    assert_eq!(six, Some(("Archive".into(), 3, 51)), "its place is kept");
    // The index still has the other in the inbox, where the server does not find it.
    index("DROP TRIGGER full;");
    let ids = ["five".to_string()];
    assert!(w.modify(&ids, &["INBOX"], &[]).unwrap().is_empty());
    assert_eq!(w.untrash("five", Some("INBOX")).unwrap(), None);
    let said = said.lock().unwrap();
    assert_eq!(said.last().unwrap(), "UID SEARCH UID 5");
}

/// What a list leaves out is dropped from the index, so a short one is asked for again and is
/// an error when it stays short.
#[test]
fn a_list_shorter_than_the_folder_drops_nothing() {
    const ONE: &str = "* 1 FETCH (UID 10 FLAGS ())\r\nTAG OK done\r\n";
    const TWICE: &str =
        "* 1 FETCH (UID 10 FLAGS ())\r\n* 1 FETCH (UID 10 FLAGS ())\r\nTAG OK done\r\n";
    fn listed(c: &str, list: &'static str) -> &'static str {
        if c.starts_with("EXAMINE") {
            INBOX_OPEN
        } else {
            list
        }
    }
    let short: [fn(&str) -> &'static str; 2] = [|c| listed(c, ONE), |c| listed(c, TWICE)];
    for server in short {
        let (mut api, said) = scripted(server);
        let e = api.uids("INBOX").unwrap_err().to_string();
        assert!(e.contains("1 of 2 letters"), "{e}");
        assert_eq!(said.lock().unwrap().len(), 4, "asked twice");
    }
}

/// Another run is writing the index: the letters stay until it can be told where they went.
#[test]
fn a_busy_index_moves_nothing() {
    use crate::act::{GmailWrite, Refused};
    let (d, w, said) = writer(|c| match c {
        "SELECT \"INBOX\"" | "EXAMINE \"INBOX\"" => INBOX_OPEN,
        "UID SEARCH UID 5,6" => "* SEARCH 5 6\r\nTAG OK done\r\n",
        _ => "TAG OK done\r\n",
    });
    let index = |sql: &str| w.inner.lock().unwrap().1.db.execute_batch(sql).unwrap();
    index("PRAGMA busy_timeout = 0");
    let other = Store::open(&d.path().join("m.db")).unwrap();
    other.db.execute_batch("BEGIN IMMEDIATE").unwrap();
    let ids = ["five".to_string(), "six".to_string()];
    let e = w.modify(&ids, &[], &["INBOX"]).unwrap_err();
    assert!(
        e.is::<Refused>() && format!("{e:#}").contains("busy"),
        "{e:#}"
    );
    let said = said.lock().unwrap();
    assert!(!said.iter().any(|c| c.starts_with("UID COPY")), "{said:?}");
}

/// `apply(Archive)` of `five` and `six` through `w`: its result, and the labels left in the index.
fn archive_both(dir: &tempfile::TempDir, w: Writer) -> (Result<usize>, Vec<String>) {
    use crate::act::{Action, GmailWrite, Journal, Pick, apply};
    let mut store = Store::open(&dir.path().join("m.db")).unwrap();
    let mut picks = Vec::new();
    for id in ["five", "six"] {
        let mut m = message("icloud", id.into(), FIRST, 5);
        m.labels = vec!["INBOX".into()];
        store::upsert(&store.db, "icloud", &m).unwrap();
        let hit = serde_json::json!({"account": "icloud", "id": id});
        picks.push(Pick::from_hit(&hit));
    }
    let w = std::sync::Mutex::new(Some(w));
    let api = |_: &str| -> Result<Box<dyn GmailWrite>> {
        Ok(Box::new(w.lock().unwrap().take().unwrap()))
    };
    let log = Journal::at(dir.path().join("actions.jsonl"));
    let n = apply(&log, &mut store, &picks, Action::Archive, &api).whole();
    let labels = indexed(&store, "icloud").unwrap();
    let of = |id: &str| labels[id].trim().to_string();
    (n, vec![of("five"), of("six")])
}

const INBOX_OPEN: &str = "* 2 EXISTS\r\n* OK [UIDVALIDITY 1] ok\r\nTAG OK done\r\n";

#[test]
fn an_archive_with_a_letter_gone_from_the_inbox_changes_nothing() {
    let (d, w, said) = writer(|c| match c {
        "SELECT \"INBOX\"" | "EXAMINE \"INBOX\"" => INBOX_OPEN,
        // UID 6 was moved on the phone
        "UID SEARCH UID 5,6" => "* SEARCH 5\r\nTAG OK done\r\n",
        "UID COPY 5,6 \"Archive\"" => "TAG OK [COPYUID 3 5 50] done\r\n",
        _ => "TAG OK done\r\n",
    });
    let log = d.path().join("actions.jsonl");
    let earlier = r#"{"at":"1","action":"trash","account":"icloud","ids":["four"]}"#;
    std::fs::write(&log, format!("{earlier}\n")).unwrap();
    let (n, labels) = archive_both(&d, w);
    let e = format!("{:#}", n.expect_err("counted a letter that did not move"));
    assert!(e.contains("1 of 2 letters") && e.contains("sync"), "{e}");
    assert_eq!(labels, ["INBOX", "INBOX"]);
    let said = said.lock().unwrap();
    assert!(!said.iter().any(|c| c.starts_with("UID COPY")), "{said:?}");
    // so the change to undo is still the one before it
    let run = crate::act::Journal::at(log).last_run(None).unwrap();
    assert_eq!((run.len(), &run[0].ids[..]), (1, &["four".into()][..]));
}

#[test]
fn a_move_is_refused_until_the_server_takes_the_copy() {
    use crate::act::{GmailWrite, Refused};
    let refused = |answer: fn(&str) -> &'static str| {
        let (_d, w, _) = writer(answer);
        w.trash("five").unwrap_err().is::<Refused>()
    };
    assert!(refused(|_| "TAG NO not now\r\n"));
    assert!(refused(|c| match c {
        "SELECT \"INBOX\"" => INBOX_OPEN,
        _ => "TAG NO over quota\r\n",
    }));
    // Copied, and then a no to taking it out of the inbox: that is not nothing.
    assert!(!refused(|c| match c {
        "SELECT \"INBOX\"" => INBOX_OPEN,
        c if c.starts_with("UID COPY") => "TAG OK [COPYUID 3 5 50] done\r\n",
        _ => "TAG NO not now\r\n",
    }));
}

#[test]
fn an_archive_the_server_does_not_confirm_is_an_error() {
    let (d, w, said) = writer(|c| match c {
        "SELECT \"INBOX\"" | "EXAMINE \"INBOX\"" => INBOX_OPEN,
        "UID SEARCH UID 5,6" => "* SEARCH 5 6\r\nTAG OK done\r\n",
        _ => "TAG OK done\r\n",
    });
    let (n, labels) = archive_both(&d, w);
    assert!(n.is_err(), "no COPYUID, nothing left the inbox");
    assert_eq!(labels, ["INBOX", "INBOX"]);
    let said = said.lock().unwrap();
    assert!(!said.iter().any(|c| c.starts_with("UID STORE")), "{said:?}");
}

#[test]
fn an_archive_moves_every_letter_that_is_there() {
    use crate::act::GmailWrite;
    let (_d, w, _) = writer(|c| match c {
        "SELECT \"INBOX\"" | "EXAMINE \"INBOX\"" => INBOX_OPEN,
        "UID SEARCH UID 5,6" => "* SEARCH 6 5\r\nTAG OK done\r\n",
        "UID COPY 5,6 \"Archive\"" => "TAG OK [COPYUID 3 5:6 50:51] done\r\n",
        _ => "TAG OK done\r\n",
    });
    let ids = ["five".to_string(), "six".to_string()];
    assert_eq!(w.modify(&ids, &[], &["INBOX"]).unwrap(), ids);
    // Already in the archive: nothing to do, and no error.
    assert!(w.modify(&ids, &[], &["INBOX"]).unwrap().is_empty());
    let store = &w.inner.lock().unwrap().1;
    let at = |id: &str| location(&store.db, "icloud", id).unwrap();
    assert_eq!(at("five"), Some(("Archive".into(), 3, 50)));
    assert_eq!(at("six"), Some(("Archive".into(), 3, 51)));
}

#[test]
fn a_letter_gone_from_the_archive_does_not_block_the_others_way_back() {
    use crate::act::{GmailWrite, Partly};
    let answer = |c: &str| match c {
        "SELECT \"Archive\"" | "SELECT \"Old\"" => INBOX_OPEN,
        "EXAMINE \"Archive\"" | "EXAMINE \"Old\"" => INBOX_OPEN,
        "UID COPY 5,6 \"INBOX\"" => "TAG OK [COPYUID 3 6 60] done\r\n",
        "UID COPY 7 \"INBOX\"" => "TAG NO not now\r\n",
        _ => "TAG OK done\r\n",
    };
    let (_d, w, _) = writer(answer);
    let ids = ["five", "six", "seven"].map(String::from);
    let put = |id: &str, folder: &str, uid| {
        let db = &w.inner.lock().unwrap().1.db;
        locate(db, "icloud", id, folder, 1, uid).unwrap();
    };
    put("five", "Archive", 5);
    put("six", "Archive", 6);
    assert_eq!(w.modify(&ids[..2], &["INBOX"], &[]).unwrap(), ["six"]);
    // A folder that fails after another has moved: the error says what moved.
    put("six", "Archive", 6);
    put("seven", "Old", 7);
    let e = w.modify(&ids, &["INBOX"], &[]).unwrap_err();
    assert_eq!(e.downcast_ref::<Partly>().unwrap().0, ["six"]);
}

/// Trash `five` out of `folder` and undo it: the undo, and the folder it is in after that.
fn trash_and_undo(folder: &str) -> (crate::act::Undone, String) {
    use crate::act::{Action, GmailWrite, Journal, Pick, apply, undo};
    let (d, w, _) = writer(|c| match c {
        c if c.starts_with("SELECT") => INBOX_OPEN,
        "UID COPY 5 \"Deleted Messages\"" => "TAG OK [COPYUID 1 5 50] done\r\n",
        c if c.starts_with("UID COPY 50") => "TAG OK [COPYUID 1 50 8] done\r\n",
        _ => "TAG OK done\r\n",
    });
    let mut store = Store::open(&d.path().join("m.db")).unwrap();
    locate(&store.db, "icloud", "five", folder, 1, 5).unwrap();
    let w = std::sync::Arc::new(w);
    struct Shared(std::sync::Arc<Writer>);
    impl GmailWrite for Shared {
        fn modify(&self, i: &[String], a: &[&str], r: &[&str]) -> Result<Vec<String>> {
            self.0.modify(i, a, r)
        }
        fn trash(&self, id: &str) -> Result<bool> {
            self.0.trash(id)
        }
        fn untrash(&self, id: &str, to: Option<&str>) -> Result<Option<String>> {
            self.0.untrash(id, to)
        }
        fn headers(&self, id: &str, n: &[&str]) -> Result<Vec<(String, String)>> {
            self.0.headers(id, n)
        }
    }
    let api = |_: &str| -> Result<Box<dyn GmailWrite>> { Ok(Box::new(Shared(w.clone()))) };
    let log = Journal::at(d.path().join("actions.jsonl"));
    let pick = Pick::from_hit(&serde_json::json!({"account": "icloud", "id": "five"}));
    let done = apply(&log, &mut store, &[pick], Action::Trash, &api);
    assert_eq!(done.whole().unwrap(), 1);
    let run = log.last_run(None).unwrap();
    let undone = undo(&log, &mut store, &run, &api).remove(0);
    let at = location(&store.db, "icloud", "five").unwrap().unwrap().0;
    (undone, at)
}

#[test]
fn undo_takes_a_letter_back_to_the_folder_it_was_in() {
    let (undone, at) = trash_and_undo("Clients");
    assert_eq!((undone.back, at.as_str()), (vec!["five".into()], "Clients"));
    assert!(undone.elsewhere.is_empty());
    // The folder was deleted since: the inbox, and the owner is told.
    let (undone, at) = trash_and_undo("Projects");
    assert_eq!(at, "INBOX");
    assert_eq!(undone.elsewhere, [("five".into(), "Projects".into())]);
}

#[test]
fn a_server_without_uidplus_is_read_but_takes_no_moves() {
    use crate::act::GmailWrite;
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("m.db")).unwrap();
    locate(&store.db, "icloud", "five", "INBOX", 1, 5).unwrap();
    let (server, said) = scripted(|c| match c {
        "CAPABILITY" => "* CAPABILITY IMAP4rev1\r\nTAG OK done\r\n",
        "SELECT \"INBOX\"" | "EXAMINE \"INBOX\"" => INBOX_OPEN,
        "UID FETCH 5 BODY.PEEK[HEADER]" => {
            "* 1 FETCH (UID 5 BODY[HEADER] {21}\r\nList-Id: <news.x>\r\n\r\n)\r\nTAG OK done\r\n"
        }
        c if c.starts_with("LIST") => {
            "* LIST () \"/\" Archive\r\n* LIST () \"/\" Trash\r\nTAG OK done\r\n"
        }
        _ => "TAG OK [COPYUID 3 5 50] done\r\n",
    });
    let w = Writer::over(server, store, "icloud").unwrap();
    let h = w.headers("five", &["List-Id"]).unwrap();
    assert_eq!(h, [("List-Id".to_string(), "<news.x>".to_string())]);
    let e = w.trash("five").unwrap_err();
    assert!(format!("{e:#}").contains("UIDPLUS"));
    let said = said.lock().unwrap();
    assert!(!said.iter().any(|c| c.starts_with("UID COPY")), "{said:?}");
}

#[test]
fn a_server_with_uidplus_takes_moves() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("m.db")).unwrap();
    let (server, _) = scripted(|c| match c {
        "CAPABILITY" => "* CAPABILITY IMAP4rev1 UIDPLUS\r\nTAG OK done\r\n",
        _ => "* LIST () \"/\" Archive\r\n* LIST () \"/\" Trash\r\nTAG OK done\r\n",
    });
    assert!(Writer::over(server, store, "icloud").unwrap().uidplus);
}
