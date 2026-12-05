//! A mailbox reached over IMAP (iCloud, Fastmail, any server with an app
//! password), synced into the same index as the Gmail boxes. Read-only: folders
//! are opened with EXAMINE and bodies fetched with BODY.PEEK, so nothing is
//! marked read on the server.
//!
//! IMAP has no Gmail ids or labels, so they are made up the same way every time:
//! a message's id is a hash of account, folder, UIDVALIDITY and UID; its thread
//! is the first Message-ID it refers to; its folder and flags become the labels
//! the search operators already know (INBOX, SENT, DRAFT, UNREAD, STARRED).

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result, bail};
use rusqlite::params;
use sha2::{Digest, Sha256};

use crate::parse::{Addr, BODY_CAP, Message, clip, html_entities, html_to_text, strip_quoted};
use crate::store::{self, State, Store, excluded};
use crate::sync::Report;

/// Where the app password lives in the keystore: service, with the account name.
pub const KEYCHAIN_SERVICE: &str = "solomail-imap";

/// Messages per UID FETCH of whole bodies.
const FETCH_BATCH: usize = 50;

/// One folder as the server lists it.
#[derive(Debug, Clone)]
pub struct Folder {
    pub name: String,
    /// `\Sent`, `\Junk`, `\Trash`, `\Drafts`, `\Archive`, `\All` from SPECIAL-USE, when sent.
    pub special: Option<String>,
}

/// A folder's UIDVALIDITY and every UID in it with its flags.
pub type Listing = (u32, Vec<(u32, Vec<String>)>);

/// What a sync needs from a server; the tests give a fake one.
pub trait Mailbox {
    fn folders(&mut self) -> Result<Vec<Folder>>;
    /// UIDVALIDITY and every UID in the folder with its flags.
    fn uids(&mut self, folder: &str) -> Result<Listing>;
    /// Whole messages: UID, raw RFC 822 bytes, INTERNALDATE in ms (0 if missing).
    fn fetch(&mut self, folder: &str, uids: &[u32]) -> Result<Vec<(u32, Vec<u8>, i64)>>;
}

/// The labels a folder gives its messages, Gmail's names where Gmail has one.
/// Spam and trash come out as SPAM and TRASH, which the index leaves out.
pub fn folder_labels(f: &Folder) -> Vec<String> {
    let special = f.special.as_deref().unwrap_or("").to_ascii_lowercase();
    let name = f.name.to_ascii_lowercase();
    let label = match () {
        _ if name == "inbox" => "INBOX",
        _ if special == "\\sent" || name.starts_with("sent") => "SENT",
        _ if special == "\\drafts" || name == "drafts" => "DRAFT",
        _ if special == "\\junk" || name == "junk" || name == "spam" => "SPAM",
        _ if special == "\\trash" || name.starts_with("deleted") || name == "trash" => "TRASH",
        _ => return vec![f.name.clone()],
    };
    vec![label.to_string()]
}

/// Folders worth indexing: not `\All` (a copy of everything, as Gmail's All Mail),
/// not Notes (Apple keeps notes there as messages).
fn wanted(f: &Folder) -> bool {
    let special = f.special.as_deref().unwrap_or("").to_ascii_lowercase();
    special != "\\all" && special != "\\noselect" && !f.name.eq_ignore_ascii_case("notes")
}

pub fn flag_labels(flags: &[String]) -> Vec<String> {
    let has = |f: &str| flags.iter().any(|x| x.eq_ignore_ascii_case(f));
    let mut out = Vec::new();
    if !has("\\Seen") {
        out.push("UNREAD".to_string());
    }
    if has("\\Flagged") {
        out.push("STARRED".to_string());
    }
    out
}

fn short_hash(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p.as_bytes());
        h.update([0]);
    }
    h.finalize()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The id a message gets: stable while the server keeps the folder's UIDVALIDITY.
pub fn message_id(account: &str, folder: &str, validity: u32, uid: u32) -> String {
    short_hash(&[account, folder, &validity.to_string(), &uid.to_string()])
}

/// A raw RFC 822 message as an index row. The thread is the root of References,
/// else In-Reply-To, else the message's own Message-ID, so a reply lands in the
/// thread of what it answers, across folders.
pub fn message(account: &str, id: String, raw: &[u8], internal_ms: i64) -> Message {
    let Some(m) = mail_parser::MessageParser::default().parse(raw) else {
        return Message {
            id: id.clone(),
            thread_id: id,
            date_ms: internal_ms,
            ..Default::default()
        };
    };
    let addrs = |l: Option<mail_parser::AddressList>| -> Vec<Addr> {
        l.map(|l| {
            l.mailboxes()
                .filter_map(|a| {
                    Some(Addr {
                        name: a.name().unwrap_or("").to_string(),
                        email: a.address()?.trim().to_lowercase(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
    };
    let root = m
        .references()
        .and_then(|r| r.first().map(str::to_string))
        .or_else(|| m.in_reply_to().and_then(|r| r.first().map(str::to_string)))
        .or_else(|| m.message_id().map(str::to_string));
    let thread_id = match root {
        Some(r) => short_hash(&[account, "thread", r.trim_matches(['<', '>', ' '])]),
        None => id.clone(),
    };
    let plain = m.body_text(0).map(|t| t.into_owned()).unwrap_or_default();
    let body = if plain.trim().is_empty() {
        m.body_html(0).map(|h| html_to_text(&h)).unwrap_or_default()
    } else {
        plain
    };
    let body = clip(&strip_quoted(&body), BODY_CAP);
    let snippet: String = body.split_whitespace().collect::<Vec<_>>().join(" ");
    // The server's arrival time, as Gmail's internalDate; the Date header only without it.
    let date_ms = if internal_ms != 0 {
        internal_ms
    } else {
        m.date().map_or(0, |d| d.to_timestamp() * 1000)
    };
    Message {
        id,
        thread_id,
        history_id: 0,
        date_ms,
        labels: Vec::new(),
        from: addrs(m.from()),
        to: addrs(m.to()),
        cc: addrs(m.cc()),
        subject: m.subject().unwrap_or("").to_string(),
        snippet: html_entities(&clip(&snippet, 200)),
        body,
        attachments: m
            .attachments()
            .filter_map(|a| a.attachment_name().map(str::to_string))
            .collect(),
    }
}

/// The index's ids and labels for one account.
fn indexed(store: &Store, account: &str) -> Result<HashMap<String, String>> {
    let mut st = store
        .db
        .prepare("SELECT id, labels FROM messages WHERE account = ?")?;
    let rows = st.query_map(params![account], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Bring the index in line with the server: new messages fetched whole, flags
/// re-read for all, messages gone from the server dropped. A mailbox of a few
/// thousand messages costs one UID FETCH of flags per folder when nothing is new.
pub fn sync(
    store: &mut Store,
    account: &str,
    email: &str,
    api: &mut dyn Mailbox,
) -> Result<Report> {
    let before = indexed(store, account)?;
    let first = before.is_empty();
    let mut seen = HashSet::new();
    let mut report = Report {
        mode: if first { "full" } else { "incremental" },
        fetched: 0,
        relabeled: 0,
        deleted: 0,
        failed: 0,
        pending: 0,
        history_id: None,
    };
    for folder in api.folders()?.into_iter().filter(wanted) {
        let base = folder_labels(&folder);
        if excluded(&base) {
            continue;
        }
        let (validity, uids) = api
            .uids(&folder.name)
            .with_context(|| format!("listing {}", folder.name))?;
        let mut new = Vec::new();
        let tx = store
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        for (uid, flags) in &uids {
            let id = message_id(account, &folder.name, validity, *uid);
            let mut labels = base.clone();
            labels.extend(flag_labels(flags));
            match before.get(&id) {
                None => new.push((*uid, labels)),
                Some(old) if *old != store::label_field(&labels) => {
                    store::set_labels(&tx, account, &id, &labels)?;
                    report.relabeled += 1;
                }
                Some(_) => {}
            }
            seen.insert(id);
        }
        tx.commit()?;
        for chunk in new.chunks(FETCH_BATCH) {
            let want: Vec<u32> = chunk.iter().map(|(u, _)| *u).collect();
            let labels: HashMap<u32, &Vec<String>> = chunk.iter().map(|(u, l)| (*u, l)).collect();
            let got = match api.fetch(&folder.name, &want) {
                Ok(g) => g,
                Err(e) => {
                    eprintln!("{account}: fetching {} failed: {e:#}", folder.name);
                    report.failed += want.len();
                    continue;
                }
            };
            report.failed += want.len().saturating_sub(got.len());
            let tx = store
                .db
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            for (uid, raw, internal) in got {
                let id = message_id(account, &folder.name, validity, uid);
                let mut m = message(account, id, &raw, internal);
                m.labels = labels.get(&uid).map(|l| (*l).clone()).unwrap_or_default();
                store::upsert(&tx, account, &m)?;
                report.fetched += 1;
            }
            tx.commit()?;
        }
    }
    let tx = store
        .db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    for id in before.keys().filter(|id| !seen.contains(*id)) {
        if store::delete(&tx, account, id)? {
            report.deleted += 1;
        }
    }
    tx.commit()?;
    store.set_state(
        account,
        &State {
            email: email.to_string(),
            history_id: None,
            full_hid: None,
            full_done: true,
        },
    )?;
    Ok(report)
}

// ---- The real server ----------------------------------------------------------

pub struct Server {
    session: imap::Session<imap::Connection>,
}

/// The stored app password, None when there is none.
pub fn password(account: &str) -> Result<Option<String>> {
    crate::keystore::backend()?.get(KEYCHAIN_SERVICE, Some(account))
}

pub fn set_password(account: &str, password: &str) -> Result<()> {
    crate::keystore::backend()?.set(
        KEYCHAIN_SERVICE,
        account,
        &format!("solomail imap {account}"),
        password,
    )
}

impl Server {
    /// Sign in over TLS on port 993 with `password`, or the stored one.
    pub fn connect(host: &str, user: &str, account: &str, password: Option<&str>) -> Result<Self> {
        let stored;
        let pass = match password {
            Some(p) => p,
            None => {
                stored = self::password(account)?.with_context(|| {
                    format!(
                        "no app password for {account}: run `solomail login --account {account}` once"
                    )
                })?;
                &stored
            }
        };
        let client = imap::ClientBuilder::new(host, 993)
            .tls_kind(imap::TlsKind::Rust)
            .connect()
            .with_context(|| format!("connecting to {host}:993"))?;
        let session = client
            .login(user, pass)
            .map_err(|(e, _)| anyhow::anyhow!("{host}: sign-in as {user} refused: {e}"))?;
        Ok(Self { session })
    }

    pub fn logout(mut self) {
        let _ = self.session.logout();
    }
}

impl Mailbox for Server {
    fn folders(&mut self) -> Result<Vec<Folder>> {
        let names = self.session.list(Some(""), Some("*"))?;
        Ok(names
            .iter()
            .filter(|n| {
                !n.attributes()
                    .iter()
                    .any(|a| matches!(a, imap_proto::NameAttribute::NoSelect))
            })
            .map(|n| Folder {
                name: n.name().to_string(),
                special: n.attributes().iter().find_map(|a| {
                    use imap_proto::NameAttribute as A;
                    Some(
                        match a {
                            A::Sent => "\\Sent",
                            A::Junk => "\\Junk",
                            A::Trash => "\\Trash",
                            A::Drafts => "\\Drafts",
                            A::Archive => "\\Archive",
                            A::All => "\\All",
                            _ => return None,
                        }
                        .to_string(),
                    )
                }),
            })
            .collect())
    }

    fn uids(&mut self, folder: &str) -> Result<Listing> {
        let mb = self.session.examine(folder)?;
        let validity = mb.uid_validity.unwrap_or(0);
        if mb.exists == 0 {
            return Ok((validity, Vec::new()));
        }
        let fetches = self.session.uid_fetch("1:*", "FLAGS")?;
        let out = fetches
            .iter()
            .filter_map(|f| Some((f.uid?, f.flags().iter().map(|fl| format!("{fl}")).collect())))
            .collect();
        Ok((validity, out))
    }

    fn fetch(&mut self, folder: &str, uids: &[u32]) -> Result<Vec<(u32, Vec<u8>, i64)>> {
        if uids.is_empty() {
            return Ok(Vec::new());
        }
        self.session.examine(folder)?;
        let set: Vec<String> = uids.iter().map(u32::to_string).collect();
        let fetches = self
            .session
            .uid_fetch(set.join(","), "(UID INTERNALDATE BODY.PEEK[])")?;
        Ok(fetches
            .iter()
            .filter_map(|f| {
                Some((
                    f.uid?,
                    f.body()?.to_vec(),
                    f.internal_date().map_or(0, |d| d.timestamp_millis()),
                ))
            })
            .collect())
    }
}

/// `solomail login` for an IMAP account: check the password against the server,
/// then keep it. Nothing is stored when the server refuses it.
pub fn login(host: &str, user: &str, account: &str, password: &str) -> Result<()> {
    let password = password.trim();
    if password.is_empty() {
        bail!("empty password");
    }
    Server::connect(host, user, account, Some(password))?.logout();
    set_password(account, password)
}

#[cfg(test)]
mod tests {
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
        fn fetch(&mut self, folder: &str, uids: &[u32]) -> Result<Vec<(u32, Vec<u8>, i64)>> {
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
        let hits =
            crate::search_at(&dir.path().join("m.db"), "договор is:unread", None, 10).unwrap();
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
}
