//! The commands that change a mailbox: archive, trash, unsubscribe, undo.
//!
//! Every one of them shows what it would do and stops; `--yes` does it. Trash is
//! Gmail's trash (30 days to take it back), never a permanent delete. Every change
//! is written to `actions.jsonl` next to the index (`Journal`), and `undo` reverses the
//! last run in every account it changed. The local index is updated at once, so the
//! next search already agrees.
//! Unsubscribing uses the RFC 8058 one-click POST only. A `mailto:` link is printed.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

use crate::store::{self, Store, iso};

/// The write side of the Gmail API, as narrow as the commands need.
pub trait GmailWrite: Sync {
    /// Add and remove labels on any number of letters. Returns the ids it really changed: a
    /// letter that is gone is left out and does not stop the others. An error after some were
    /// changed carries them (`Partly`).
    fn modify(&self, ids: &[String], add: &[&str], remove: &[&str]) -> Result<Vec<String>>;
    /// `messages.trash`; false on 404.
    fn trash(&self, id: &str) -> Result<bool>;
    /// Out of the trash, to where the letter was: a folder, INBOX, or "" for no inbox (None:
    /// not known). Returns where it is now, None when it is gone.
    fn untrash(&self, id: &str, to: Option<&str>) -> Result<Option<String>>;
    /// `messages.get` format=metadata with only these headers.
    fn headers(&self, id: &str, names: &[&str]) -> Result<Vec<(String, String)>>;
}

/// On the error of a change that broke off: the letters it had changed by then.
#[derive(Debug)]
pub struct Partly(pub Vec<String>);

impl std::fmt::Display for Partly {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} letter(s) changed before it broke off", self.0.len())
    }
}

/// Mark an error with the letters changed before it.
pub(crate) fn partly(e: anyhow::Error, changed: Vec<String>) -> anyhow::Error {
    match changed.is_empty() {
        true => e,
        false => e.context(Partly(changed)),
    }
}

/// On the error of a change the mailbox refused: no letter was changed but those in `Partly`.
/// An error without this mark leaves that open.
#[derive(Debug)]
pub struct Refused;

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("refused")
    }
}

/// Mark an error as a refusal.
pub(crate) fn refused(e: impl Into<anyhow::Error>) -> anyhow::Error {
    e.into().context(Refused)
}

/// The letters a `modify` changed, whether it got through or broke off, and its error.
fn changed(modified: Result<Vec<String>>) -> (Vec<String>, Result<()>) {
    match modified {
        Ok(ids) => (ids, Ok(())),
        Err(e) => {
            let ids = e.downcast_ref::<Partly>().map(|p| p.0.clone());
            (ids.unwrap_or_default(), Err(e))
        }
    }
}

/// `ids` without those in `gone`.
fn without(ids: &[String], gone: &[String]) -> Vec<String> {
    let gone: HashSet<&String> = gone.iter().collect();
    ids.iter()
        .filter(|id| !gone.contains(id))
        .cloned()
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Archive,
    Trash,
}

impl Action {
    pub fn name(self) -> &'static str {
        match self {
            Action::Archive => "archive",
            Action::Trash => "trash",
        }
    }
}

/// One message picked for an action.
#[derive(Debug, Clone)]
pub struct Pick {
    pub account: String,
    pub id: String,
    pub from: String,
    pub subject: String,
    pub date: String,
}

impl Pick {
    pub fn from_item(i: &crate::inbox::Item) -> Self {
        Self {
            account: i.account.clone(),
            id: i.id.clone(),
            from: i.from.clone(),
            subject: i.subject.clone(),
            date: iso(i.date_ms),
        }
    }

    pub fn from_hit(h: &Value) -> Self {
        let s = |k: &str| h[k].as_str().unwrap_or("").to_string();
        Self {
            account: s("account"),
            id: s("id"),
            from: s("from"),
            subject: s("subject"),
            date: s("date"),
        }
    }

    pub fn json(&self) -> Value {
        json!({"account": self.account, "id": self.id, "from": self.from,
            "subject": self.subject, "date": self.date})
    }
}

pub fn log_path() -> PathBuf {
    crate::db_path().with_file_name("actions.jsonl")
}

/// The log of every change, one JSON object a line. A command opens one, and everything it
/// changes, in however many accounts, carries its run id and is undone together.
///
/// A run writes what it is about to change (`intended`) before the first call, then the `ids`
/// that did change as they do, so a run that was cut off is still undone. `missing` are the
/// letters the mailbox no longer has, `untouched` those it refused to change (`Refused`), so
/// that a run that changed nothing is not the one to undo; `from` is where a trashed one was.
/// An `undo` line names what it `undoes` and the ids it brought back. Entries from before run
/// ids stand alone, one an account.
pub struct Journal {
    path: PathBuf,
    run: String,
}

/// A line of the log that can be read, and its number.
type Entry = (usize, Value);

/// What one run did with one action in one account, as far as it is not undone.
#[derive(Debug, Clone)]
pub struct Change {
    pub at: String,
    pub action: Action,
    pub account: String,
    /// Changed, and not restored since.
    pub ids: Vec<String>,
    /// Meant to change, and nothing says whether they did: the run was cut off.
    pub unrecorded: BTreeSet<String>,
    /// Where the trashed ones were (`place`), when the entry says.
    from: HashMap<String, String>,
    /// The run id, or the time of an entry without one.
    key: String,
    line: usize,
    /// Some letter was changed, or an undo has dealt with this change.
    settled: bool,
}

impl Change {
    fn open(&self) -> bool {
        !self.ids.is_empty() || !self.settled && !self.unrecorded.is_empty()
    }
}

/// One line into `log`, open as `f`: on the disk and read back before this returns. The one writer
/// of `actions.jsonl`, for every change here and for what is sent (send.rs). Only the end of the
/// log is read: it grows for years, and a trash run writes a line a letter.
pub(crate) fn put_line(mut f: std::fs::File, log: &Path, line: &str) -> Result<()> {
    let size = std::fs::metadata(log).map_or(0, |m| m.len());
    // A line some process was cut off in would swallow this one: start a fresh one.
    let last = read_from(log, size.saturating_sub(1))?;
    let cut = last.last().is_some_and(|b| *b != b'\n');
    // One write, so that two processes never mix their lines.
    f.write_all(format!("{}{line}\n", if cut { "\n" } else { "" }).as_bytes())?;
    f.sync_data()?;
    let held = read_from(log, size)?;
    let found = held.split(|b| *b == b'\n').any(|l| l == line.as_bytes());
    ensure!(found, "{} does not hold the entry", log.display());
    Ok(())
}

fn read_from(path: &Path, at: u64) -> std::io::Result<Vec<u8>> {
    let mut f = std::fs::File::open(path)?;
    f.seek(SeekFrom::Start(at))?;
    let mut out = Vec::new();
    f.read_to_end(&mut out)?;
    Ok(out)
}

fn strings(v: &Value) -> impl Iterator<Item = String> + '_ {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(String::from))
}

impl Journal {
    pub fn here() -> Self {
        Self::at(log_path())
    }

    pub fn at(path: PathBuf) -> Self {
        let run = crate::google::random_state();
        Self { path, run }
    }

    /// Append one entry (`put_line`).
    pub fn log(&self, entry: &Value) -> Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .with_context(|| format!("opening {}", self.path.display()))?;
        put_line(f, &self.path, &entry.to_string())
            .with_context(|| format!("writing {}", self.path.display()))
    }

    /// One line of this run about `action` in `account`.
    fn change(&self, action: Action, account: &str, what: Value) -> Result<()> {
        let mut entry = json!({"at": chrono::Utc::now().to_rfc3339(), "run": self.run,
            "action": action.name(), "account": account});
        for (k, v) in what.as_object().into_iter().flatten() {
            entry[k] = v.clone();
        }
        self.log(&entry)
    }

    /// Every entry with its line number, and the numbers of the lines that are damaged.
    fn entries(&self) -> Result<(Vec<Entry>, Vec<usize>)> {
        let text = match std::fs::read(&self.path) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e).with_context(|| format!("reading {}", self.path.display())),
        };
        let (mut entries, mut damaged) = (Vec::new(), Vec::new());
        for (n, line) in (1..).zip(text.lines()) {
            match serde_json::from_str::<Value>(line) {
                Ok(e) if e.is_object() && says_what(&e) => entries.push((n, e)),
                _ if line.trim().is_empty() => {}
                _ => damaged.push(n),
            }
        }
        Ok((entries, damaged))
    }

    /// The newest run with something left to undo (in `account`, when given), one change per
    /// account and action; empty when there is none. A damaged line newer than that run is an
    /// error: it may be the change the owner means.
    pub fn last_run(&self, account: Option<&str>) -> Result<Vec<Change>> {
        let (entries, damaged) = self.entries()?;
        let mut run = changes(&entries);
        run.retain(|c| c.open() && account.is_none_or(|a| a == c.account));
        if let Some(key) = run.last().map(|c| c.key.clone()) {
            run.retain(|c| c.key == key);
        }
        let since = run.first().map_or(0, |c| c.line);
        for n in damaged {
            let at = format!("line {n} of {}", self.path.display());
            if n > since {
                bail!(
                    "{at} is damaged and newer than the last change that can be read: \
                     look at that line and delete it, then undo again"
                );
            }
            crate::approve::note(&format!("Warning: {at} is damaged, skipped"));
        }
        Ok(run)
    }

    /// When `sender` last took an unsubscribe for `account`. Older entries name no account and
    /// stand for all of them.
    pub fn unsubscribed(&self, sender: &str, account: &str) -> Result<Option<String>> {
        let taken = |e: &Value| {
            e["action"] == "unsubscribe"
                && e["sender"] == sender
                && (e["account"].is_null() || e["account"] == account)
                && matches!(e["status"].as_u64(), Some(200..300))
        };
        let (entries, _) = self.entries()?;
        let last = entries.iter().rev().find(|(_, e)| taken(e));
        Ok(last.and_then(|(_, e)| e["at"].as_str().map(String::from)))
    }
}

/// An archive or a trash names letters, whichever way it went; without any, or with a list that
/// holds something else, part of it is lost.
fn says_what(e: &Value) -> bool {
    let changes = e["action"] == "archive" || e["action"] == "trash";
    let lists: Vec<&Value> = ["ids", "intended", "missing", "untouched"]
        .iter()
        .filter_map(|k| e.get(k))
        .collect();
    let ids = |l: &&Value| l.as_array().is_some_and(|l| l.iter().all(Value::is_string));
    (!changes || !lists.is_empty()) && lists.iter().all(ids)
}

/// The archives and trashes of the log in order, less what was undone.
fn changes(entries: &[Entry]) -> Vec<Change> {
    let mut out: Vec<Change> = Vec::new();
    let mut known: HashMap<(String, String, &str), usize> = HashMap::new();
    for (line, e) in entries {
        let s = |k: &str| e[k].as_str().unwrap_or("").to_string();
        if e["action"] == "undo" {
            // without a list of the missing, an undo from before run ids: it closed the entry
            let whole = e["missing"].is_null();
            let back: HashSet<String> = strings(&e["ids"]).chain(strings(&e["missing"])).collect();
            for c in out.iter_mut().filter(|c| e["undoes"] == *c.key) {
                if whole || e["account"] == *c.account && e["of"] == c.action.name() {
                    c.ids.retain(|id| !whole && !back.contains(id));
                    c.settled = true;
                }
            }
            continue;
        }
        let action = match e["action"].as_str() {
            Some("archive") => Action::Archive,
            Some("trash") => Action::Trash,
            _ => continue,
        };
        let (at, account) = (s("at"), s("account"));
        let key = e["run"].as_str().map_or(at.clone(), String::from);
        let i = *known
            .entry((key.clone(), account.clone(), action.name()))
            .or_insert(out.len());
        if i == out.len() {
            out.push(Change {
                at,
                action,
                account,
                ids: Vec::new(),
                unrecorded: BTreeSet::new(),
                from: HashMap::new(),
                key,
                line: *line,
                settled: false,
            });
        }
        let c = &mut out[i];
        c.unrecorded.extend(strings(&e["intended"]));
        for id in strings(&e["missing"]).chain(strings(&e["untouched"])) {
            c.unrecorded.remove(&id);
        }
        for id in strings(&e["ids"]) {
            c.unrecorded.remove(&id);
            if let Some(from) = e["from"].as_str() {
                c.from.insert(id.clone(), from.to_string());
            }
            c.ids.push(id);
            c.settled = true;
        }
    }
    out
}

fn raw_labels(db: &Connection, account: &str, id: &str) -> Result<Option<Vec<String>>> {
    let l: Option<String> = db
        .query_row(
            "SELECT labels FROM messages WHERE account = ? AND id = ?",
            params![account, id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(l.map(|l| l.split_whitespace().map(String::from).collect()))
}

/// Where a letter is before it is trashed, as `untrash` takes it back: its IMAP folder, or
/// whether Gmail has it in the inbox. None when the index does not know the letter.
fn place(db: &Connection, account: &str, id: &str) -> Result<Option<String>> {
    if let Some((folder, ..)) = crate::imap::location(db, account, id)? {
        return Ok(Some(folder));
    }
    let labels = raw_labels(db, account, id)?;
    Ok(labels.map(|l| String::from(if has_inbox(&l) { "INBOX" } else { "" })))
}

/// Whether the index has any mail of this account.
pub fn has_mail(db: &Connection, account: &str) -> Result<bool> {
    let sql = "SELECT EXISTS (SELECT 1 FROM messages WHERE account = ?)";
    Ok(db.query_row(sql, [account], |r| r.get(0))?)
}

/// Whether the index has the letter in the inbox.
pub(crate) fn in_inbox(db: &Connection, account: &str, id: &str) -> Result<bool> {
    Ok(raw_labels(db, account, id)?.is_some_and(|l| has_inbox(&l)))
}

fn has_inbox(labels: &[String]) -> bool {
    labels.iter().any(|l| l == "INBOX")
}

/// Add and remove labels on the local copy, as Gmail just did.
pub fn relabel_local(
    db: &Connection,
    account: &str,
    id: &str,
    add: &[&str],
    remove: &[&str],
) -> Result<()> {
    if let Some(mut labels) = raw_labels(db, account, id)? {
        labels.retain(|l| !remove.contains(&l.as_str()));
        for a in add {
            if !labels.iter().any(|l| l == a) {
                labels.push(a.to_string());
            }
        }
        store::set_labels(db, account, id, &labels)?;
    }
    Ok(())
}

fn by_account(picks: &[Pick]) -> BTreeMap<String, Vec<String>> {
    let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for p in picks {
        m.entry(p.account.clone()).or_default().push(p.id.clone());
    }
    m
}

/// What `apply` came to.
#[derive(Debug, Default)]
pub struct Applied {
    pub changed: usize,
    /// Letters the mailbox no longer has.
    pub missing: Vec<String>,
    /// Accounts it stopped in, and why.
    pub failed: Vec<(String, anyhow::Error)>,
}

impl Applied {
    pub fn failed_json(&self) -> Vec<Value> {
        let one = |(account, e): &(String, anyhow::Error)| json!({"account": account, "error": format!("{e:#}")});
        self.failed.iter().map(one).collect()
    }

    /// How many letters changed, or an error when an account failed.
    pub fn whole(&self) -> Result<usize> {
        if self.failed.is_empty() {
            return Ok(self.changed);
        }
        let why: Vec<String> = self
            .failed
            .iter()
            .map(|(account, e)| format!("{account}: {e:#}"))
            .collect();
        bail!("{}", why.join("; "))
    }
}

/// Apply `action` to `picks` through `api(account)`, writing each change to the journal as it
/// happens. An account that fails does not stop the others.
pub fn apply(
    journal: &Journal,
    store: &mut Store,
    picks: &[Pick],
    action: Action,
    api: &dyn Fn(&str) -> Result<Box<dyn GmailWrite>>,
) -> Applied {
    let mut out = Applied::default();
    for (account, ids) in by_account(picks) {
        if let Err(e) = apply_to(journal, store, &account, &ids, action, api, &mut out) {
            out.failed.push((account, e));
        }
    }
    out
}

fn apply_to(
    journal: &Journal,
    store: &mut Store,
    account: &str,
    ids: &[String],
    action: Action,
    api: &dyn Fn(&str) -> Result<Box<dyn GmailWrite>>,
    out: &mut Applied,
) -> Result<()> {
    // Undo puts an archived letter into the inbox, so only what is there may be archived.
    let mut there = Vec::new();
    for id in ids {
        if action == Action::Trash || in_inbox(&store.db, account, id)? {
            there.push(id.clone());
        }
    }
    if there.is_empty() {
        return Ok(());
    }
    let ids = &there[..];
    let g = api(account)?;
    journal
        .change(action, account, json!({"intended": ids}))
        .context("nothing changed")?;
    match action {
        Action::Archive => {
            let (moved, ended) = changed(g.modify(ids, &[], &["INBOX"]));
            let rest = without(ids, &moved);
            // after an error that is no refusal nobody knows about the rest: it stays unrecorded
            let (missing, untouched) = match &ended {
                Ok(()) => (rest, Vec::new()),
                Err(e) if e.is::<Refused>() => (Vec::new(), rest),
                Err(_) => (Vec::new(), Vec::new()),
            };
            out.changed += moved.len();
            let done = json!({"ids": moved, "missing": missing, "untouched": untouched});
            journal.change(action, account, done)?;
            out.missing.extend(missing);
            for id in &moved {
                relabel_local(&store.db, account, id, &[], &["INBOX"])?;
            }
            ended?;
        }
        Action::Trash => {
            for (i, id) in ids.iter().enumerate() {
                let from = place(&store.db, account, id)?;
                let trashed = g.trash(id);
                if trashed.as_ref().is_err_and(|e| e.is::<Refused>()) {
                    // it stops here, so the letters after this one are as they were too
                    journal.change(action, account, json!({"untouched": ids[i..]}))?;
                }
                // moved, though the index could not follow: it is in the trash all the same
                let half = matches!(&trashed, Err(e) if e.is::<Partly>());
                if half || *trashed.as_ref().unwrap_or(&false) {
                    out.changed += 1;
                    journal
                        .change(action, account, json!({"ids": [id], "from": from}))
                        .with_context(|| format!("{id} is in the trash and not in the log"))?;
                    trashed?;
                    store::delete(&store.db, account, id)?;
                } else {
                    trashed?;
                    out.missing.push(id.clone());
                    journal.change(action, account, json!({"ids": [], "missing": [id]}))?;
                }
            }
        }
    }
    Ok(())
}

/// What undoing one change came to.
#[derive(Debug)]
pub struct Undone {
    pub change: Change,
    pub back: Vec<String>,
    /// Letters the mailbox no longer has: they are not tried again.
    pub missing: Vec<String>,
    /// Letters that did not go back to where they were, and that place: it is gone.
    pub elsewhere: Vec<(String, String)>,
    /// Why the rest is still to be undone.
    pub failed: Option<anyhow::Error>,
}

/// Reverse a run in every account it changed: back into the inbox, or out of the trash to where
/// each letter was (and queued, so the next sync puts it back in the index). An account that
/// fails does not stop the others, and what it did not restore stays to be undone. Letters
/// nothing is recorded about are left alone.
pub fn undo(
    journal: &Journal,
    store: &mut Store,
    run: &[Change],
    api: &dyn Fn(&str) -> Result<Box<dyn GmailWrite>>,
) -> Vec<Undone> {
    let mut out = Vec::new();
    for change in run {
        let mut u = Undone {
            change: change.clone(),
            back: Vec::new(),
            missing: Vec::new(),
            elsewhere: Vec::new(),
            failed: None,
        };
        let restored = restore(store, api, &mut u);
        let marked = if restored.is_ok() || !u.back.is_empty() || !u.missing.is_empty() {
            journal.log(
                &json!({"at": chrono::Utc::now().to_rfc3339(), "action": "undo",
                "undoes": change.key, "of": change.action.name(), "account": change.account,
                "ids": u.back, "missing": u.missing}),
            )
        } else {
            Ok(())
        };
        u.failed = restored.and(marked).err();
        out.push(u);
    }
    out
}

/// The errors in a row after which `restore` gives an account up.
const GIVE_UP: usize = 3;

fn restore(
    store: &Store,
    api: &dyn Fn(&str) -> Result<Box<dyn GmailWrite>>,
    u: &mut Undone,
) -> Result<()> {
    let (account, ids) = (&u.change.account, &u.change.ids);
    if ids.is_empty() {
        return Ok(());
    }
    let g = api(account)?;
    let mut failed = Ok(());
    match u.change.action {
        Action::Archive => {
            let (moved, ended) = changed(g.modify(ids, &["INBOX"], &[]));
            u.back = moved;
            if ended.is_ok() {
                u.missing = without(ids, &u.back);
            }
            for id in &u.back {
                relabel_local(&store.db, account, id, &["INBOX"], &[])?;
            }
            failed = ended;
        }
        Action::Trash => {
            let mut in_a_row = 0;
            for id in ids {
                let from = u.change.from.get(id);
                match g.untrash(id, from.map(String::as_str)) {
                    Ok(Some(to)) => {
                        u.back.push(id.clone());
                        if let Some(from) = from.filter(|from| **from != to) {
                            u.elsewhere.push((id.clone(), from.clone()));
                        }
                        store::queue(&store.db, account, id, false)?;
                    }
                    Ok(None) => u.missing.push(id.clone()),
                    Err(e) => {
                        failed = Err(e.context(id.clone()));
                        in_a_row += 1;
                        if in_a_row == GIVE_UP {
                            break;
                        }
                        continue;
                    }
                }
                in_a_row = 0;
            }
        }
    }
    failed
}

// ---- Unsubscribe -------------------------------------------------------------------

/// Senders worth unsubscribing from: bulk senders you never wrote to, ranked by
/// how much of their mail stays unread. Production alerts (`inbox::is_alert` on the sender or
/// any of its subjects) and people (`inbox::Senders`) are never candidates. Needs the graph
/// current (for `own`, `edges`).
pub fn unsubscribe_candidates(db: &Connection, days: i64, n: usize) -> Result<Vec<Value>> {
    unsubscribe_candidates_in(db, None, days, n)
}

/// `unsubscribe_candidates` by the mail of one account, or of all.
pub fn unsubscribe_candidates_in(
    db: &Connection,
    account: Option<&str>,
    days: i64,
    n: usize,
) -> Result<Vec<Value>> {
    let since = chrono::Utc::now().timestamp_millis() - days * 86_400_000;
    let senders = crate::inbox::Senders::load(db)?;
    let mut st = db.prepare(
        "SELECT a.email, max(a.name), count(*) AS total,
                sum(m.labels LIKE '% UNREAD %') AS unread,
                sum(m.labels LIKE '% INBOX %') AS in_inbox,
                max(m.date_ms), group_concat(DISTINCT m.account),
                group_concat(m.subject, char(10))
         FROM addrs a JOIN messages m ON m.rowid = a.msg
         WHERE a.role = 'from' AND m.date_ms >= ?1 AND m.labels NOT LIKE '% SENT %'
           AND (?2 IS NULL OR m.account = ?2)
           AND a.email NOT IN (SELECT email FROM own)
           AND a.email NOT IN (SELECT e.dst FROM edges e JOIN own o ON o.email = e.src)
         GROUP BY a.email
         HAVING total >= 4
         ORDER BY unread * 1.0 / total DESC, total DESC",
    )?;
    let rows = st
        .query_map(params![since, account], |r| {
            let email: String = r.get(0)?;
            let subjects: String = r.get::<_, Option<String>>(7)?.unwrap_or_default();
            if subjects
                .lines()
                .chain([""])
                .any(|s| crate::inbox::is_alert(&email, s))
            {
                return Ok(None);
            }
            let total: i64 = r.get(2)?;
            let unread: i64 = r.get(3)?;
            Ok(Some(json!({
                "email": email,
                "name": r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                "messages": total,
                "unread_share": (unread as f64 / total as f64 * 100.0).round() / 100.0,
                "in_inbox": r.get::<_, i64>(4)?,
                "last": iso(r.get(5)?),
                "accounts": r.get::<_, String>(6)?,
            })))
        })?
        .filter_map(|r| r.transpose());
    let mut out = Vec::new();
    for row in rows {
        if out.len() == n {
            break;
        }
        let row = row?;
        if senders.of(row["email"].as_str().unwrap_or(""))? != crate::inbox::Sender::Person {
            out.push(row);
        }
    }
    Ok(out)
}

/// The newest message from `sender` (in `account`, never in one of `except`): where to read its
/// List-Unsubscribe header.
pub fn latest_from(
    db: &Connection,
    sender: &str,
    account: Option<&str>,
    except: &[String],
) -> Result<Option<(String, String)>> {
    Ok(db
        .query_row(
            "SELECT m.account, m.id FROM addrs a JOIN messages m ON m.rowid = a.msg
             WHERE a.role = 'from' AND a.email = ?1 AND (?2 IS NULL OR m.account = ?2)
               AND m.account NOT IN (SELECT value FROM json_each(?3))
             ORDER BY m.date_ms DESC LIMIT 1",
            params![sender, account, json!(except).to_string()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?)
}

/// The newest of these letters of `account`.
pub(crate) fn newest_of(db: &Connection, account: &str, ids: &[&str]) -> Result<Option<String>> {
    let sql = "SELECT id FROM messages WHERE account = ? AND id IN (SELECT value FROM json_each(?))
               ORDER BY date_ms DESC LIMIT 1";
    let ids = json!(ids).to_string();
    Ok(db
        .query_row(sql, params![account, ids], |r| r.get(0))
        .optional()?)
}

/// What List-Unsubscribe offers: the https one-click URL when the sender
/// supports RFC 8058, and every link for a human otherwise.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Unsub {
    pub one_click: Option<String>,
    pub links: Vec<String>,
}

pub fn parse_unsubscribe(headers: &[(String, String)]) -> Unsub {
    let get = |n: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(n))
            .map(|(_, v)| v.as_str())
    };
    let links: Vec<String> = get("List-Unsubscribe")
        .unwrap_or("")
        .split(',')
        .filter_map(|p| {
            let p = p.trim();
            p.strip_prefix('<')
                .and_then(|p| p.strip_suffix('>'))
                .map(|p| p.trim().to_string())
        })
        .filter(|l| !l.is_empty())
        .collect();
    let one_click_ok = get("List-Unsubscribe-Post").is_some_and(|v| {
        v.replace(' ', "")
            .eq_ignore_ascii_case("List-Unsubscribe=One-Click")
    });
    Unsub {
        one_click: one_click_ok
            .then(|| links.iter().find(|l| l.starts_with("https://")).cloned())
            .flatten(),
        links,
    }
}

/// The one-click POST (RFC 8058). Returns the HTTP status. A redirect is not followed: the
/// letter named this host and no other, and the RFC has none.
pub fn one_click(url: &str) -> Result<u16> {
    let agent = crate::google::http(30);
    let resp = agent
        .post(url)
        .config()
        .max_redirects(0)
        .build()
        .send_form([("List-Unsubscribe", "One-Click")])?;
    Ok(resp.status().as_u16())
}

pub fn log_unsubscribe(
    journal: &Journal,
    account: &str,
    sender: &str,
    url: &str,
    status: u16,
) -> Result<()> {
    journal.log(
        &json!({"at": chrono::Utc::now().to_rfc3339(), "action": "unsubscribe",
                "account": account, "sender": sender, "url_host": url.split('/').nth(2).unwrap_or(""), "status": status}),
    )
}

#[cfg(test)]
mod tests;
