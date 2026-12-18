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
        // only Gmail's own verdict is read for now
        auth: String::new(),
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

/// The named header fields of a raw header block, unfolded, in order.
pub fn header_fields(raw: &[u8], names: &[&str]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(raw);
    let mut out: Vec<(String, String)> = Vec::new();
    let mut current: Option<(String, String)> = None;
    for line in text.split("\r\n").flat_map(|l| l.split('\n')) {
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

/// The write side for an IMAP box, behind the same trait as Gmail's: archive is a
/// move to the Archive folder, trash a move to the trash folder (the server's own
/// 30 days apply), undo a move back to INBOX. A move is UID COPY, \Deleted and UID
/// EXPUNGE of those UIDs only (iCloud has no MOVE); UIDPLUS gives the new UIDs.
pub struct Writer {
    account: String,
    inner: std::sync::Mutex<(Server, Store)>,
    archive: String,
    trash: String,
}

impl Writer {
    pub fn connect(acct: &crate::Account) -> Result<Self> {
        let host = acct.imap.as_deref().context("not an IMAP account")?;
        let user = acct.email.clone().unwrap_or_default();
        let mut server = Server::connect(host, &user, &acct.name, None)?;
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
        let store = Store::open(&crate::db_path())?;
        Ok(Self {
            account: acct.name.clone(),
            inner: std::sync::Mutex::new((server, store)),
            archive,
            trash,
        })
    }

    /// Move these messages to `dest`, wherever each is now. Unknown ids are skipped;
    /// returns the ids moved.
    fn move_to(&self, ids: &[String], dest: &str) -> Result<Vec<String>> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (server, store) = &mut *guard;
        let mut by_folder: HashMap<String, Vec<(u32, String)>> = HashMap::new();
        for id in ids {
            if let Some((folder, _, uid)) = location(&store.db, &self.account, id)?
                && folder != dest
            {
                by_folder.entry(folder).or_default().push((uid, id.clone()));
            }
        }
        let mut moved = Vec::new();
        for (folder, items) in by_folder {
            let s = &mut server.session;
            s.select(&folder)?;
            let set: Vec<String> = items.iter().map(|(u, _)| u.to_string()).collect();
            let set = set.join(",");
            let (data, _) = s.run(format!("UID COPY {set} {}", quoted(dest)))?;
            let pairs = copyuid(&String::from_utf8_lossy(&data));
            s.uid_store(&set, "+FLAGS.SILENT (\\Deleted)")?;
            s.uid_expunge(&set)?;
            let by_uid: HashMap<u32, &String> = items.iter().map(|(u, id)| (*u, id)).collect();
            match pairs {
                Some((validity, pairs)) => {
                    for (from, to) in pairs {
                        if let Some(id) = by_uid.get(&from) {
                            locate(&store.db, &self.account, id, dest, validity, to)?;
                        }
                    }
                    // The folder's label follows at once, as the next sync would set it.
                    let label = |name: &str| {
                        folder_labels(&Folder {
                            name: name.into(),
                            special: None,
                        })
                    };
                    let (old, new) = (label(&folder), label(dest));
                    for (_, id) in &items {
                        let remove: Vec<&str> = old.iter().map(String::as_str).collect();
                        let add: Vec<&str> = new.iter().map(String::as_str).collect();
                        crate::act::relabel_local(&store.db, &self.account, id, &add, &remove)?;
                    }
                }
                // No COPYUID: the next sync finds them under new ids.
                None => {
                    for (_, id) in &items {
                        store.db.execute(
                            "DELETE FROM imap_uids WHERE account = ? AND id = ?",
                            params![self.account, id],
                        )?;
                    }
                }
            }
            moved.extend(items.into_iter().map(|(_, id)| id));
        }
        Ok(moved)
    }

    fn flag(&self, ids: &[String], op: &str) -> Result<()> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (server, store) = &mut *guard;
        let mut by_folder: HashMap<String, Vec<String>> = HashMap::new();
        for id in ids {
            if let Some((folder, _, uid)) = location(&store.db, &self.account, id)? {
                by_folder.entry(folder).or_default().push(uid.to_string());
            }
        }
        for (folder, uids) in by_folder {
            server.session.select(&folder)?;
            server
                .session
                .uid_store(uids.join(","), format!("{op}FLAGS.SILENT (\\Seen)"))?;
        }
        Ok(())
    }
}

impl crate::act::GmailWrite for Writer {
    fn modify(&self, ids: &[String], add: &[&str], remove: &[&str]) -> Result<()> {
        for l in add.iter().chain(remove) {
            if !["INBOX", "UNREAD"].contains(l) {
                bail!("{}: an IMAP box has folders, not label {l}", self.account);
            }
        }
        if remove.contains(&"INBOX") {
            self.move_to(ids, &self.archive)?;
        } else if add.contains(&"INBOX") {
            self.move_to(ids, "INBOX")?;
        }
        if remove.contains(&"UNREAD") {
            self.flag(ids, "+")?;
        } else if add.contains(&"UNREAD") {
            self.flag(ids, "-")?;
        }
        Ok(())
    }

    fn trash(&self, id: &str) -> Result<bool> {
        Ok(!self.move_to(&[id.to_string()], &self.trash)?.is_empty())
    }

    fn untrash(&self, id: &str) -> Result<bool> {
        Ok(!self.move_to(&[id.to_string()], "INBOX")?.is_empty())
    }

    fn headers(&self, id: &str, names: &[&str]) -> Result<Vec<(String, String)>> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (server, store) = &mut *guard;
        let Some((folder, _, uid)) = location(&store.db, &self.account, id)? else {
            bail!(
                "{}: {id} is not where the index last saw it; sync first",
                self.account
            );
        };
        server.session.examine(&folder)?;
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
}
