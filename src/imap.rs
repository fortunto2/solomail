//! A mailbox reached over IMAP (iCloud, Fastmail, any server with an app
//! password), synced into the same index as the Gmail boxes. Sync never changes
//! the server: folders are opened with EXAMINE and bodies fetched with BODY.PEEK.
//! The writes are the same commands as Gmail's, behind `--yes`: archive moves to
//! the Archive folder, trash to the server's trash, undo back to INBOX, and
//! unsubscribe reads List-Unsubscribe over IMAP.
//!
//! IMAP has no Gmail ids or labels, so they are made up the same way every time:
//! a message's id is a hash of account, folder, UIDVALIDITY and UID, kept in
//! `imap_uids` so a move solomail makes does not change it; its thread is the
//! first Message-ID it refers to; its folder and flags become the labels the
//! search operators already know (INBOX, SENT, DRAFT, UNREAD, STARRED).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use rusqlite::params;
use sha2::{Digest, Sha256};

use crate::act::refused;
use crate::parse::{Addr, BODY_CAP, Message, clip, html_entities, html_to_text, own_text};
use crate::store::{self, State, Store, excluded};
use crate::sync::Report;

/// Where the app password lives in the keystore: service, with the account name.
pub const KEYCHAIN_SERVICE: &str = "solomail-imap";

/// Messages per UID FETCH of whole bodies.
const FETCH_BATCH: usize = 50;

/// How long the connection, TLS and the greeting may take together.
const CONNECT: Duration = Duration::from_secs(30);

/// How long a server may stay silent while it owes an answer. Listing the flags of a large
/// folder takes it a while to begin.
const SILENCE: Duration = Duration::from_secs(120);

/// One folder as the server lists it.
#[derive(Debug, Clone)]
pub struct Folder {
    pub name: String,
    /// `\Sent`, `\Junk`, `\Trash`, `\Drafts`, `\Archive`, `\All` from SPECIAL-USE, when sent.
    pub special: Option<String>,
}

/// A folder's UIDVALIDITY and every UID in it with its flags.
pub type Listing = (u32, Vec<(u32, Vec<String>)>);

/// UID, raw bytes, INTERNALDATE in ms.
pub type Fetched = (u32, Vec<u8>, i64);

/// What a sync needs from a server; the tests give a fake one.
pub trait Mailbox {
    fn folders(&mut self) -> Result<Vec<Folder>>;
    /// UIDVALIDITY and every UID in the folder with its flags.
    fn uids(&mut self, folder: &str) -> Result<Listing>;
    /// Whole messages: UID, raw RFC 822 bytes, INTERNALDATE in ms (0 if missing). An error when
    /// the folder is no longer under `validity`: its UIDs name other letters by then.
    fn fetch(&mut self, folder: &str, validity: u32, uids: &[u32]) -> Result<Vec<Fetched>>;
}

/// The labels a folder gives its messages, Gmail's names where Gmail has one.
/// Spam and trash come out as SPAM and TRASH, which the index leaves out. Sent is any name that
/// begins with that word ("sent-mail", "Sent Items"), so "Sentry" is not; the others are whole
/// names, so "Deleted projects" is not the trash.
pub fn folder_labels(f: &Folder) -> Vec<String> {
    let special = f.special.as_deref().unwrap_or("").to_ascii_lowercase();
    let name = f.name.to_ascii_lowercase();
    let is = |names: &[&str]| names.contains(&name.as_str());
    let sent = name
        .strip_prefix("sent")
        .is_some_and(|rest| !rest.starts_with(char::is_alphabetic));
    let label = match () {
        _ if name == "inbox" => "INBOX",
        _ if special == "\\sent" || sent => "SENT",
        _ if special == "\\drafts" || is(&["drafts"]) => "DRAFT",
        _ if special == "\\junk" || is(&["junk", "spam"]) => "SPAM",
        _ if special == "\\trash"
            || is(&["trash", "deleted", "deleted messages", "deleted items"]) =>
        {
            "TRASH"
        }
        _ => return vec![label_id(&f.name)],
    };
    vec![label.to_string()]
}

/// A folder's label: its name when that is one word. The index keeps labels as words in one
/// field, where "Old Inbox" would also be INBOX, so such a folder gets a one-word id, and `sync`
/// records its name for it, as Gmail's user labels have theirs.
fn label_id(folder: &str) -> String {
    let words: Vec<&str> = folder.split_whitespace().collect();
    match words[..] {
        [w] if w == folder => w.to_string(),
        _ => format!("folder:{}", words.join("_")),
    }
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

pub(crate) fn short_hash(parts: &[&str]) -> String {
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
    let subject = m.subject().unwrap_or("").to_string();
    let body = clip(&own_text(&body, &subject), BODY_CAP);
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
        subject,
        snippet: html_entities(&clip(&snippet, 200)),
        body,
        attachments: m
            .attachments()
            .filter_map(|a| a.attachment_name().map(str::to_string))
            .collect(),
        // only Gmail's own verdict is read for now
        auth: String::new(),
        list: Some(header_fields(raw, crate::rank::LIST_HEADERS)),
    }
}

/// Where each message of a folder sits: UID -> id, for this UIDVALIDITY.
fn located(
    db: &rusqlite::Connection,
    account: &str,
    folder: &str,
    validity: u32,
) -> Result<HashMap<u32, String>> {
    let mut st = db.prepare(
        "SELECT uid, id FROM imap_uids WHERE account = ? AND folder = ? AND validity = ?",
    )?;
    let rows = st.query_map(params![account, folder, validity], |r| {
        Ok((r.get::<_, u32>(0)?, r.get::<_, String>(1)?))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Record (or move) a message: the id keeps its meaning when solomail moves it,
/// so an archive, a trash and their undo all name the same message.
pub fn locate(
    db: &rusqlite::Connection,
    account: &str,
    id: &str,
    folder: &str,
    validity: u32,
    uid: u32,
) -> Result<()> {
    db.execute(
        "DELETE FROM imap_uids WHERE account = ?1 AND folder = ?2 AND validity = ?3 AND uid = ?4 AND id != ?5",
        params![account, folder, validity, uid, id],
    )?;
    db.execute(
        "INSERT INTO imap_uids(account, id, folder, validity, uid) VALUES (?1, ?2, ?3, ?4, ?5) \
         ON CONFLICT(account, id) DO UPDATE SET folder = ?3, validity = ?4, uid = ?5",
        params![account, id, folder, validity, uid],
    )?;
    Ok(())
}

/// Where a message is now: folder, UIDVALIDITY, UID.
pub fn location(
    db: &rusqlite::Connection,
    account: &str,
    id: &str,
) -> Result<Option<(String, u32, u32)>> {
    use rusqlite::OptionalExtension;
    Ok(db
        .query_row(
            "SELECT folder, validity, uid FROM imap_uids WHERE account = ? AND id = ?",
            params![account, id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?)
}

/// The stored label field holds the same labels, in any order.
fn same_labels(stored: &str, labels: &[String]) -> bool {
    let mut a: Vec<&str> = stored.split_whitespace().collect();
    let mut b: Vec<&str> = labels.iter().map(String::as_str).collect();
    a.sort_unstable();
    b.sort_unstable();
    a == b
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
        ..Default::default()
    };
    for folder in api.folders()?.into_iter().filter(wanted) {
        let base = folder_labels(&folder);
        if excluded(&base) {
            continue;
        }
        if base[0].starts_with("folder:") {
            store.put_labels(account, &[(base[0].clone(), folder.name.clone())])?;
        }
        let (validity, uids) = api
            .uids(&folder.name)
            .with_context(|| format!("listing {}", folder.name))?;
        let mut new = Vec::new();
        let tx = store
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        // Where solomail itself moved a message, the id it had stays (see `locate`).
        let known = located(&tx, account, &folder.name, validity)?;
        let listed: HashSet<u32> = uids.iter().map(|(u, _)| *u).collect();
        for (_, gone) in known.iter().filter(|(u, _)| !listed.contains(u)) {
            tx.execute(
                "DELETE FROM imap_uids WHERE account = ? AND id = ?",
                params![account, gone],
            )?;
        }
        tx.execute(
            "DELETE FROM imap_uids WHERE account = ? AND folder = ? AND validity != ?",
            params![account, folder.name, validity],
        )?;
        let mut ids: HashMap<u32, String> = HashMap::new();
        for (uid, flags) in &uids {
            let id = match known.get(uid) {
                Some(id) => id.clone(),
                None => {
                    let id = message_id(account, &folder.name, validity, *uid);
                    locate(&tx, account, &id, &folder.name, validity, *uid)?;
                    id
                }
            };
            ids.insert(*uid, id.clone());
            let mut labels = base.clone();
            labels.extend(flag_labels(flags));
            match before.get(&id) {
                None => new.push((*uid, labels)),
                Some(old) if !same_labels(old, &labels) => {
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
            let got = match api.fetch(&folder.name, validity, &want) {
                Ok(g) => g,
                // Every further batch would wait out the same silence; the next run goes on.
                Err(e) if connection_lost(&e) => {
                    return Err(e.context(format!("fetching {}", folder.name)));
                }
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
                let id = ids
                    .get(&uid)
                    .cloned()
                    .unwrap_or_else(|| message_id(account, &folder.name, validity, uid));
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
    // Gmail's fetch queue means nothing here; undo of a trash leaves an entry in it.
    tx.execute("DELETE FROM pending WHERE account = ?", [account])?;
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

/// Whether this error means the connection is of no more use.
fn connection_lost(e: &anyhow::Error) -> bool {
    use imap::Error as E;
    matches!(
        e.downcast_ref(),
        Some(E::Io(_) | E::ConnectionLost | E::Bye(_) | E::TagMismatch(_))
    )
}

/// A connection that gives up: on connecting after `connect`, on any answer after `silence`.
/// The crate opens its own socket and offers no timeout for it, so that part runs on a thread
/// that is left behind when it is late.
fn open(
    host: &str,
    port: u16,
    mode: imap::ConnectionMode,
    connect: Duration,
    silence: Duration,
) -> Result<imap::Client<imap::Connection>> {
    use imap::extensions::idle::SetReadTimeout;
    let (tx, rx) = std::sync::mpsc::channel();
    let builder = imap::ClientBuilder::new(host.to_string(), port)
        .mode(mode)
        .tls_kind(imap::TlsKind::Rust);
    std::thread::spawn(move || tx.send(builder.connect()));
    let client = rx
        .recv_timeout(connect)
        .with_context(|| format!("no answer in {} s", connect.as_secs()))??;
    let mut stream = client.into_inner()?;
    stream.set_read_timeout(Some(silence))?;
    Ok(imap::Client::new(stream))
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
        let client = open(host, 993, imap::ConnectionMode::Tls, CONNECT, SILENCE)
            .with_context(|| format!("connecting to {host}:993"))?;
        let session = client
            .login(user, pass)
            .map_err(|(e, _)| anyhow!("{host}: sign-in as {user} refused: {e}"))?;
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
        let mut short = String::new();
        // What the list leaves out is dropped from the index, so it has to be whole. A letter
        // that went while it was read makes one list short, not two.
        for _ in 0..2 {
            let mb = self.session.examine(folder)?;
            let validity = mb.uid_validity.unwrap_or(0);
            if mb.exists == 0 {
                return Ok((validity, Vec::new()));
            }
            let fetches = self.session.uid_fetch("1:*", "FLAGS")?;
            let flags = |f: &imap::types::Fetch| f.flags().iter().map(|l| l.to_string()).collect();
            let out: Vec<(u32, Vec<String>)> = (fetches.iter())
                .filter_map(|f| Some((f.uid?, flags(f))))
                .collect();
            let listed: HashSet<u32> = out.iter().map(|(uid, _)| *uid).collect();
            if listed.len() >= mb.exists as usize {
                return Ok((validity, out));
            }
            short = format!("{} of {} letters", listed.len(), mb.exists);
        }
        bail!("the server listed {short}; nothing was dropped from the index")
    }

    fn fetch(&mut self, folder: &str, validity: u32, uids: &[u32]) -> Result<Vec<Fetched>> {
        if uids.is_empty() {
            return Ok(Vec::new());
        }
        let now = self.session.examine(folder)?.uid_validity.unwrap_or(0);
        ensure!(
            now == validity,
            "the server renumbered the folder while it was read; the next sync reads it anew"
        );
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

// ---- Writes: archive, trash, undo, unsubscribe headers -------------------------

/// `UID COPY`'s answer under UIDPLUS: `[COPYUID <validity> <from-set> <to-set>]`,
/// the source and destination UIDs pair up in order.
pub fn copyuid(response: &str) -> Option<(u32, Vec<(u32, u32)>)> {
    let i = response.find("[COPYUID ")?;
    let rest = &response[i + 9..];
    let rest = &rest[..rest.find(']')?];
    let mut parts = rest.split_whitespace();
    let validity = parts.next()?.parse().ok()?;
    let from = uid_set(parts.next()?)?;
    let to = uid_set(parts.next()?)?;
    (from.len() == to.len()).then(|| (validity, from.into_iter().zip(to).collect()))
}

/// `3,5:7` as [3, 5, 6, 7].
pub fn uid_set(s: &str) -> Option<Vec<u32>> {
    let mut out = Vec::new();
    for part in s.split(',') {
        match part.split_once(':') {
            Some((a, b)) => {
                let (a, b): (u32, u32) = (a.parse().ok()?, b.parse().ok()?);
                out.extend(a.min(b)..=a.max(b));
            }
            None => out.push(part.parse().ok()?),
        }
    }
    Some(out)
}

/// The named header fields of a raw message or header block, unfolded, in order. The first
/// blank line ends the headers: what the body says is not a header.
pub fn header_fields(raw: &[u8], names: &[&str]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(raw);
    let mut out: Vec<(String, String)> = Vec::new();
    let mut current: Option<(String, String)> = None;
    for line in text.split("\r\n").flat_map(|l| l.split('\n')) {
        if line.is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) {
            if let Some((_, v)) = current.as_mut() {
                v.push(' ');
                v.push_str(line.trim());
            }
            continue;
        }
        if let Some(c) = current.take() {
            out.push(c);
        }
        if let Some((k, v)) = line.split_once(':') {
            current = Some((k.trim().to_string(), v.trim().to_string()));
        }
    }
    out.extend(current);
    out.retain(|(k, _)| names.iter().any(|n| n.eq_ignore_ascii_case(k)));
    out
}

fn quoted(folder: &str) -> String {
    format!("\"{}\"", folder.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The messages of one folder a change is about, by the UIDs the index has for them.
struct Placed {
    validity: u32,
    uids: BTreeMap<u32, String>,
}

impl Placed {
    fn set(&self) -> String {
        let uids: Vec<String> = self.uids.keys().map(u32::to_string).collect();
        uids.join(",")
    }
}

/// Where the index has these messages, by folder. Unknown ids are left out.
fn placed(
    db: &rusqlite::Connection,
    account: &str,
    ids: &[String],
) -> Result<BTreeMap<String, Placed>> {
    let mut out: BTreeMap<String, Placed> = BTreeMap::new();
    for id in ids {
        if let Some((folder, validity, uid)) = location(db, account, id)? {
            let uids = BTreeMap::new();
            let at = out
                .entry(folder.clone())
                .or_insert(Placed { validity, uids });
            if at.validity != validity {
                return Err(renumbered(&folder));
            }
            at.uids.insert(uid, id.clone());
        }
    }
    Ok(out)
}

/// Which of these letters the server has in `folder`.
fn present(
    s: &mut imap::Session<imap::Connection>,
    folder: &str,
    at: &Placed,
) -> Result<Vec<String>> {
    still_numbered(folder, at.validity, &s.examine(folder)?)?;
    let there = s.uid_search(format!("UID {}", at.set()))?;
    let found = at.uids.iter().filter(|(uid, _)| there.contains(uid));
    Ok(found.map(|(_, id)| id.clone()).collect())
}

fn renumbered(folder: &str) -> anyhow::Error {
    anyhow!(
        "the server renumbered folder {folder}; nothing changed in it, run `solomail sync` first"
    )
}

/// Under another UIDVALIDITY the UIDs the index holds name other letters.
fn still_numbered(folder: &str, validity: u32, now: &imap::types::Mailbox) -> Result<()> {
    if now.uid_validity.unwrap_or(0) != validity {
        return Err(renumbered(folder));
    }
    Ok(())
}

/// The write side for an IMAP box, behind the same trait as Gmail's: archive is a
/// move to the Archive folder, trash a move to the trash folder (the server's own
/// 30 days apply), undo a move back to INBOX, or to the folder a trashed letter was in. A move is UID COPY, \Deleted and UID
/// EXPUNGE of those UIDs only (iCloud has no MOVE); UIDPLUS gives the new UIDs.
pub struct Writer {
    account: String,
    inner: std::sync::Mutex<(Server, Store)>,
    archive: String,
    trash: String,
    /// Every folder the server has, to put a letter back where it was.
    folders: Vec<String>,
    /// Without UIDPLUS a server neither says which letters a COPY took nor expunges by UID, so
    /// a move could not tell a letter moved from one that was gone. Reading does not need it.
    uidplus: bool,
}

impl Writer {
    pub fn connect(acct: &crate::Account) -> Result<Self> {
        let host = acct.imap.as_deref().context("not an IMAP account")?;
        let user = acct.email.clone().unwrap_or_default();
        let server = Server::connect(host, &user, &acct.name, None)?;
        Self::over(server, Store::open(&crate::db_path())?, &acct.name)
    }

    /// A writer over a signed-in server and the index.
    fn over(mut server: Server, store: Store, account: &str) -> Result<Self> {
        let uidplus = server.session.capabilities()?.has_str("UIDPLUS");
        let folders = server.folders()?;
        let find = |special: &str, names: &[&str]| -> Option<String> {
            folders
                .iter()
                .find(|f| f.special.as_deref() == Some(special))
                .or_else(|| {
                    folders
                        .iter()
                        .find(|f| names.iter().any(|n| f.name.eq_ignore_ascii_case(n)))
                })
                .map(|f| f.name.clone())
        };
        let archive =
            find("\\Archive", &["Archive"]).context("the server has no Archive folder")?;
        let trash = find("\\Trash", &["Deleted Messages", "Trash"])
            .context("the server has no trash folder")?;
        Ok(Self {
            account: account.to_string(),
            inner: std::sync::Mutex::new((server, store)),
            archive,
            trash,
            folders: folders.into_iter().map(|f| f.name).collect(),
            uidplus,
        })
    }

    /// Archive all of these or none: a letter that is no longer where the index has it (moved
    /// on the phone) says the index is stale, and stops the change before it begins. Returns
    /// the ids moved, without those that were in the archive already.
    fn archive_all(&self, ids: &[String]) -> Result<Vec<String>> {
        self.all_there(ids).map_err(refused)?;
        self.move_to(ids, &self.archive)
    }

    /// Whether every one of these is where the index has it. It only reads.
    fn all_there(&self, ids: &[String]) -> Result<()> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (server, store) = &mut *guard;
        let by_folder = placed(&store.db, &self.account, ids)?;
        let mut gone: HashSet<&String> = ids.iter().collect();
        for (folder, at) in &by_folder {
            if *folder == self.archive {
                for id in at.uids.values() {
                    gone.remove(id);
                }
                continue;
            }
            still_numbered(folder, at.validity, &server.session.examine(folder)?)?;
            let there = server.session.uid_search(format!("UID {}", at.set()))?;
            for (_, id) in at.uids.iter().filter(|(uid, _)| there.contains(uid)) {
                gone.remove(id);
            }
        }
        if !gone.is_empty() {
            bail!(
                "{}: {} of {} letters are no longer where the index has them; nothing \
                 archived, run `solomail sync` first",
                self.account,
                gone.len(),
                ids.len()
            );
        }
        Ok(())
    }

    /// `move_to` for an undo: the ids that are in `dest` now, moved or found there already (an undo
    /// that was cut off). The index may be behind the server, so those are looked up there.
    fn back_to(&self, ids: &[String], dest: &str) -> Result<Vec<String>> {
        let mut there = Vec::new();
        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let (server, store) = &mut *guard;
            let at = placed(&store.db, &self.account, ids).map_err(refused)?;
            if let Some(at) = at.get(dest) {
                there = present(&mut server.session, dest, at).map_err(refused)?;
            }
        }
        match self.move_to(ids, dest) {
            Ok(moved) => there.extend(moved),
            Err(e) => {
                let moved = e.downcast_ref::<crate::act::Partly>();
                there.extend(moved.map(|p| p.0.clone()).unwrap_or_default());
                return Err(crate::act::partly(e, there));
            }
        }
        Ok(there)
    }

    /// Move these messages to `dest`, wherever each is now. Returns the ids moved: unknown ids,
    /// those already there and those no longer in their folder are left out. An
    /// error after some have moved carries them (`act::Partly`), and one before the server took
    /// a COPY is a refusal (`act::Refused`).
    fn move_to(&self, ids: &[String], dest: &str) -> Result<Vec<String>> {
        if !self.uidplus {
            return Err(refused(anyhow!(
                "the IMAP server has no UIDPLUS: solomail cannot move mail there safely"
            )));
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (server, store) = &mut *guard;
        let mut by_folder = placed(&store.db, &self.account, ids).map_err(refused)?;
        by_folder.remove(dest);
        let s = &mut server.session;
        // All folders before the first change: a stop half-way would leave some mail moved.
        if by_folder.len() > 1 {
            for (folder, at) in &by_folder {
                let now = s.examine(folder).map_err(refused)?;
                still_numbered(folder, at.validity, &now).map_err(refused)?;
            }
        }
        let mut moved = Vec::new();
        for (folder, at) in by_folder {
            if let Err(e) = self.move_folder(s, store, (&folder, &at), dest, &mut moved) {
                return Err(crate::act::partly(e, moved));
            }
        }
        Ok(moved)
    }

    /// `move_to` for the letters of one folder.
    fn move_folder(
        &self,
        s: &mut imap::Session<imap::Connection>,
        store: &Store,
        (folder, at): (&str, &Placed),
        dest: &str,
        moved: &mut Vec<String>,
    ) -> Result<()> {
        let now = s.select(folder).map_err(refused)?;
        still_numbered(folder, at.validity, &now).map_err(refused)?;
        // The index is ours to write before a letter moves: one that moved and is not written down
        // where it went cannot be brought back.
        let write = rusqlite::TransactionBehavior::Immediate;
        let tx = rusqlite::Transaction::new_unchecked(&store.db, write)
            .map_err(|e| refused(anyhow::Error::from(e).context("the index is busy")))?;
        let copied = s.run(format!("UID COPY {} {}", at.set(), quoted(dest)));
        let (data, _) = copied.map_err(|e| match e {
            // the server's no: a COPY it does not take whole leaves nothing behind
            imap::Error::No(_) | imap::Error::Bad(_) => refused(e),
            e => e.into(),
        })?;
        // A UID that is gone is not an error to COPY; COPYUID names those that were there.
        let Some((validity, pairs)) = copyuid(&String::from_utf8_lossy(&data)) else {
            if !s.uid_search(format!("UID {}", at.set()))?.is_empty() {
                return Err(refused(anyhow!(
                    "the server did not say which letters it copied to {dest}; none left {folder}"
                )));
            }
            return Ok(());
        };
        let set: Vec<String> = pairs.iter().map(|(from, _)| from.to_string()).collect();
        let set = set.join(",");
        s.uid_store(&set, "+FLAGS.SILENT (\\Deleted)")?;
        s.uid_expunge(&set)?;
        // The folder's label follows at once, as the next sync would set it.
        let label = |name: &str| {
            folder_labels(&Folder {
                name: name.into(),
                special: None,
            })
        };
        let (old, new) = (label(folder), label(dest));
        let remove: Vec<&str> = old.iter().map(String::as_str).collect();
        let add: Vec<&str> = new.iter().map(String::as_str).collect();
        // All of them have moved, whatever the index has to say about one of them below.
        use crate::act::relabel_local;
        let known = |from: &u32| at.uids.get(from).cloned();
        moved.extend(pairs.iter().filter_map(|(from, _)| known(from)));
        // One the index does not take must not lose the place of the others.
        let mut written = Ok(());
        for (from, to) in pairs {
            if let Some(id) = at.uids.get(&from) {
                let one = locate(&tx, &self.account, id, dest, validity, to)
                    .and_then(|()| relabel_local(&tx, &self.account, id, &add, &remove));
                written = written.and(one);
            }
        }
        tx.commit()?;
        written
    }

    /// Set or clear `\Seen`. Returns the ids the index knows a place for.
    fn flag(&self, ids: &[String], op: &str) -> Result<Vec<String>> {
        let mut flagged = Vec::new();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (server, store) = &mut *guard;
        for (folder, at) in placed(&store.db, &self.account, ids)? {
            still_numbered(&folder, at.validity, &server.session.select(&folder)?)?;
            server
                .session
                .uid_store(at.set(), format!("{op}FLAGS.SILENT (\\Seen)"))?;
            flagged.extend(at.uids.into_values());
        }
        Ok(flagged)
    }
}

impl crate::act::GmailWrite for Writer {
    fn modify(&self, ids: &[String], add: &[&str], remove: &[&str]) -> Result<Vec<String>> {
        for l in add.iter().chain(remove) {
            if !["INBOX", "UNREAD"].contains(l) {
                bail!("{}: an IMAP box has folders, not label {l}", self.account);
            }
        }
        let mut changed = if remove.contains(&"INBOX") {
            self.archive_all(ids)?
        } else if add.contains(&"INBOX") {
            self.back_to(ids, "INBOX")?
        } else {
            Vec::new()
        };
        let flagged = if remove.contains(&"UNREAD") {
            self.flag(ids, "+")
        } else if add.contains(&"UNREAD") {
            self.flag(ids, "-")
        } else {
            return Ok(changed);
        };
        match flagged {
            Ok(ids) => {
                let new = ids.into_iter().filter(|id| !changed.contains(id));
                changed.extend(new.collect::<Vec<_>>());
                Ok(changed)
            }
            Err(e) => Err(crate::act::partly(e, changed)),
        }
    }

    fn trash(&self, id: &str) -> Result<bool> {
        Ok(!self.move_to(&[id.to_string()], &self.trash)?.is_empty())
    }

    fn untrash(&self, id: &str, to: Option<&str>) -> Result<Option<String>> {
        let to = to
            .filter(|to| self.folders.iter().any(|f| f == to))
            .unwrap_or("INBOX");
        let back = !self.back_to(&[id.to_string()], to)?.is_empty();
        Ok(back.then(|| to.to_string()))
    }

    fn headers(&self, id: &str, names: &[&str]) -> Result<Vec<(String, String)>> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (server, store) = &mut *guard;
        let Some((folder, validity, uid)) = location(&store.db, &self.account, id)? else {
            bail!(
                "{}: {id} is not where the index last saw it; sync first",
                self.account
            );
        };
        still_numbered(&folder, validity, &server.session.examine(&folder)?)?;
        let f = server
            .session
            .uid_fetch(uid.to_string(), "BODY.PEEK[HEADER]")?;
        let raw = f
            .iter()
            .find_map(|f| f.header().map(<[u8]>::to_vec))
            .unwrap_or_default();
        Ok(header_fields(&raw, names))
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
mod tests;
