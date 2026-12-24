//! Keeping the index in step with a mailbox, read-only.
//!
//! First a full import: take the mailbox's historyId, list every message id,
//! queue what the index lacks, fetch the queue. The queue is a table, so an
//! import cut off half-way resumes where it stopped. After that, incremental:
//! `history.list` from the stored historyId, applying adds, deletes and label
//! changes. Gmail keeps history for about a week; a 404 there means the cursor
//! expired, and the account is resynced: listed again, the gone dropped, the new
//! fetched, labels of the rest refreshed with a cheap `format=minimal` get.
//!
//! The cursor handling follows the reading of mxr's Gmail provider
//! (github.com/planetaryescape/mxr, crates/provider-gmail, MIT/Apache-2.0): keep
//! the largest historyId any page reports, and treat a 404 on history as an
//! expired cursor rather than an error. No code is copied from it.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Context, Result, anyhow, bail, ensure};
use rusqlite::TransactionBehavior;
use serde_json::Value;

use super::parse::{label_ids, message, num};
use super::store::{self, Store, excluded, queue, unqueue};

/// The read side of the Gmail API, as JSON in Gmail's own shapes. `None` is a
/// 404: a message deleted since it was listed, or a history cursor past retention.
pub trait Gmail: Sync {
    /// `users.getProfile`: emailAddress, historyId.
    fn profile(&self) -> Result<Value>;
    /// `users.labels.list`.
    fn labels(&self) -> Result<Value>;
    /// `users.messages.list`, one page.
    fn list(&self, page: Option<&str>) -> Result<Value>;
    /// `users.messages.get`, format=full (or minimal: ids and labels).
    fn get(&self, id: &str, minimal: bool) -> Result<Option<Value>>;
    /// `users.history.list` from `start`, one page.
    fn history(&self, start: u64, page: Option<&str>) -> Result<Option<Value>>;
}

#[derive(Debug, Clone)]
pub struct Options {
    pub workers: usize,
    /// Stop after this many letters; the rest stays queued for the next run. One that fails
    /// does not count, or it would use up every run's limit and hold back what sorts after it.
    pub limit: Option<usize>,
    pub progress: bool,
    /// At most this many message gets per second, all workers together: room
    /// left in a per-user quota the account's gws shares with this.
    pub rate: Option<f64>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            workers: 8,
            limit: None,
            progress: false,
            rate: None,
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Report {
    /// "full", "incremental", or "resync" (the history cursor had expired).
    pub mode: &'static str,
    pub fetched: usize,
    pub relabeled: usize,
    pub deleted: usize,
    pub failed: usize,
    pub pending: i64,
    pub history_id: Option<u64>,
}

const BATCH: usize = 200;
/// This many gets failing together, none answered, is an outage, not a few bad letters.
const OUTAGE: usize = 20;

// Write transactions are IMMEDIATE: take the write lock up front. A deferred transaction that reads
// and then writes gets SQLITE_BUSY at once, busy_timeout or not, when another
// process (a second `mail sync`) wrote in between.

pub fn sync(store: &mut Store, account: &str, api: &dyn Gmail, opt: &Options) -> Result<Report> {
    let st = store.state(account)?;
    let mut mode = "full";
    if st.full_done
        && let Some(start) = st.history_id
    {
        if let Some(r) = incremental(store, account, api, opt, start)? {
            return Ok(r);
        }
        mode = "resync";
        let reset = store::State {
            full_done: false,
            full_hid: None,
            history_id: None,
            ..st
        };
        store.set_state(account, &reset)?;
    }
    let mut r = full(store, account, api, opt)?;
    r.mode = mode;
    Ok(r)
}

fn full(store: &mut Store, account: &str, api: &dyn Gmail, opt: &Options) -> Result<Report> {
    let mut st = store.state(account)?;
    let mut r = Report::default();
    if st.full_hid.is_none() {
        // The cursor is read before listing: whatever changes while the list is
        // taken is replayed by history.list afterwards (adds are upserts).
        let profile = api.profile()?;
        let hid = num(&profile["historyId"]);
        if hid == 0 {
            bail!("Gmail profile has no historyId");
        }
        st.email = profile["emailAddress"]
            .as_str()
            .unwrap_or("")
            .to_lowercase();
        put_labels(store, account, api)?;
        let listed = list_all(api, opt.progress)?;
        let tx = store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let local = {
            let mut s = tx.prepare("SELECT id FROM messages WHERE account = ?")?;
            s.query_map([account], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<HashSet<_>>>()?
        };
        for id in local.difference(&listed) {
            store::delete(&tx, account, id)?;
            r.deleted += 1;
        }
        for id in &listed {
            queue(&tx, account, id, local.contains(id))?;
        }
        tx.commit()?;
        st.full_hid = Some(hid);
        store.set_state(account, &st)?;
    }
    drain(store, account, api, opt, &mut r)?;
    r.pending = store.pending_count(account)?;
    // What failed stays queued and is tried again by every later run; it does not hold the
    // import open. Only what `limit` left untried does.
    if r.pending as usize <= r.failed {
        st.history_id = st.full_hid.take();
        st.full_done = true;
    }
    store.set_state(account, &st)?;
    r.history_id = st.history_id;
    Ok(r)
}

/// The names of the mailbox's labels, as they are now. No history record tells of a label made
/// or renamed, so every run asks.
fn put_labels(store: &Store, account: &str, api: &dyn Gmail) -> Result<()> {
    let v = api.labels()?;
    let labels: Vec<(String, String)> = v["labels"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|l| Some((l["id"].as_str()?.into(), l["name"].as_str()?.into())))
        .collect();
    // one commit, not one per label
    let tx = store.db.unchecked_transaction()?;
    store.put_labels(account, &labels)?;
    Ok(tx.commit()?)
}

/// The rows of a page under `key`. A page without any still has `sign`; anything else with
/// status 200 (an empty body, another object) is no listing, and must not read as an empty one.
fn rows<'a>(page: &'a Value, key: &str, sign: &str) -> Result<&'a [Value]> {
    let token = &page["nextPageToken"];
    match &page[key] {
        // A token of another type would read as the last page.
        _ if !token.is_null() && !token.is_string() => {}
        Value::Array(rows) => return Ok(rows),
        Value::Null if !page[sign].is_null() => return Ok(&[]),
        _ => {}
    }
    bail!("Gmail's answer is not a list of {key}; nothing was changed")
}

/// The token of the page after `page`, None at the end. One seen before would lead round the
/// same pages for ever.
fn next_page(page: &Value, seen: &mut HashSet<String>) -> Result<Option<String>> {
    let next = page["nextPageToken"].as_str().filter(|t| !t.is_empty());
    if let Some(token) = next {
        ensure!(
            seen.insert(token.to_string()),
            "Gmail's list of pages repeats itself; nothing was changed"
        );
    }
    Ok(next.map(str::to_string))
}

/// Every id in the mailbox. None at all is believed only when Gmail counts none either: the
/// caller drops from the index what is not listed here.
fn list_all(api: &dyn Gmail, progress: bool) -> Result<HashSet<String>> {
    let mut ids = HashSet::new();
    let mut counts_none = true;
    let (mut page, mut seen) = (None::<String>, HashSet::new());
    loop {
        let v = api.list(page.as_deref())?;
        for m in rows(&v, "messages", "resultSizeEstimate")? {
            let id = m["id"]
                .as_str()
                .context("Gmail listed a message without an id")?;
            ids.insert(id.to_string());
        }
        counts_none &= v["resultSizeEstimate"] == 0;
        if progress {
            eprint!("\r  listed {} ids", ids.len());
        }
        page = next_page(&v, &mut seen)?;
        if page.is_none() {
            break;
        }
    }
    if progress {
        eprintln!();
    }
    ensure!(
        counts_none || !ids.is_empty(),
        "Gmail listed no messages and does not say there are none; nothing was changed"
    );
    Ok(ids)
}

/// What one history.list run says changed.
#[derive(Default)]
struct Changes {
    added: HashSet<String>,
    deleted: HashSet<String>,
    labels: HashMap<String, Vec<String>>,
    latest: u64,
}

/// The letter a change is about, and its id. One without an id would be lost for good: the
/// cursor moves past it.
fn named(change: &Value) -> Result<(&Value, &str)> {
    let m = &change["message"];
    let id = m["id"].as_str();
    Ok((
        m,
        id.context("Gmail's history has a change without its letter")?,
    ))
}

/// The changes of one kind in a record of the history: none when it has no such key.
fn of_kind<'a>(rec: &'a Value, kind: &str) -> Result<&'a [Value]> {
    let rec = rec
        .as_object()
        .context("Gmail's history has a record that is none")?;
    match rec.get(kind) {
        None => Ok(&[]),
        Some(list) => Ok(list
            .as_array()
            .with_context(|| format!("Gmail's history has {kind} that is no list"))?),
    }
}

impl Changes {
    fn read(&mut self, page: &Value) -> Result<()> {
        self.latest = self.latest.max(num(&page["historyId"]));
        for rec in rows(page, "history", "historyId")? {
            for a in of_kind(rec, "messagesAdded")? {
                let (m, id) = named(a)?;
                self.deleted.remove(id);
                if excluded(&label_ids(&m["labelIds"])) {
                    self.added.remove(id);
                } else {
                    self.added.insert(id.to_string());
                }
            }
            for d in of_kind(rec, "messagesDeleted")? {
                let (_, id) = named(d)?;
                self.added.remove(id);
                self.labels.remove(id);
                self.deleted.insert(id.to_string());
            }
            for key in ["labelsAdded", "labelsRemoved"] {
                for c in of_kind(rec, key)? {
                    // The record carries the message's whole label set after the change.
                    let (m, id) = named(c)?;
                    self.labels
                        .insert(id.to_string(), label_ids(&m["labelIds"]));
                }
            }
        }
        Ok(())
    }
}

/// None when the cursor has expired (history.list answered 404).
fn incremental(
    store: &mut Store,
    account: &str,
    api: &dyn Gmail,
    opt: &Options,
    start: u64,
) -> Result<Option<Report>> {
    let mut ch = Changes {
        latest: start,
        ..Default::default()
    };
    let (mut page, mut seen) = (None::<String>, HashSet::new());
    loop {
        let Some(v) = api.history(start, page.as_deref())? else {
            return Ok(None);
        };
        ch.read(&v)?;
        page = next_page(&v, &mut seen)?;
        if page.is_none() {
            break;
        }
    }
    put_labels(store, account, api)?;
    let mut r = Report {
        mode: "incremental",
        ..Default::default()
    };
    let tx = store
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    for id in &ch.deleted {
        unqueue(&tx, account, id)?;
        r.deleted += store::delete(&tx, account, id)? as usize;
    }
    for (id, labels) in &ch.labels {
        if ch.added.contains(id) || ch.deleted.contains(id) {
            continue;
        }
        if excluded(labels) {
            r.deleted += store::delete(&tx, account, id)? as usize;
        } else if store::set_labels(&tx, account, id, labels)? {
            r.relabeled += 1;
        } else {
            // Out of spam or trash: the index never had it.
            queue(&tx, account, id, false)?;
        }
    }
    for id in &ch.added {
        queue(&tx, account, id, false)?;
    }
    tx.commit()?;
    drain(store, account, api, opt, &mut r)?;
    r.pending = store.pending_count(account)?;
    let mut st = store.state(account)?;
    // Everything this history named is applied or in the queue, which outlives the run, so a
    // letter Gmail keeps failing to return cannot hold the cursor. A run cut short before
    // this line replays the same history, and every step of it is idempotent.
    st.history_id = Some(ch.latest);
    store.set_state(account, &st)?;
    r.history_id = st.history_id;
    Ok(Some(r))
}

type Fetched = (String, bool, Result<Option<Value>>);

/// Fetch the queue `opt.workers` at a time, writing each batch in one transaction. Each id is
/// tried once a run; one that fails stays queued for the next.
///
/// A run cut short by an outage leaves the names of the letters it failed on (`Stuck`). The
/// next runs try those last, so that they cannot stand before the others for ever, and do not
/// take their failing again for an outage while Gmail returns other letters (`returns_letters`).
fn drain(
    store: &mut Store,
    account: &str,
    api: &dyn Gmail,
    opt: &Options,
    r: &mut Report,
) -> Result<()> {
    let total = store.pending_count(account)?;
    let mut done = 0usize;
    let mut failed_in_a_row = 0usize;
    let mut failed: HashSet<String> = HashSet::new();
    let stuck = Stuck::load(store, account)?;
    loop {
        let room = opt
            .limit
            .map_or(BATCH, |l| l.saturating_sub(done).min(BATCH));
        if room == 0 {
            return Ok(());
        }
        // What failed earlier in this run is still queued: read past it, and past the stuck.
        let mut batch = store.pending_batch(account, room + failed.len() + stuck.0.len())?;
        batch.retain(|(id, _)| !failed.contains(id));
        batch.sort_by_key(|(id, _)| stuck.0.contains(id));
        batch.truncate(room);
        if batch.is_empty() {
            return Ok(());
        }
        let got = fetch(api, &batch, opt.workers.max(1), opt.rate);
        // Failed until it is written: a get whose worker died is not in `got`.
        failed.extend(batch.iter().map(|(id, _)| id.clone()));
        let tx = store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut first_err = None;
        let mut ok = 0;
        for (id, labels_only, res) in got {
            match res {
                // An empty answer is no letter, and would be taken for the one that was asked for.
                Ok(Some(v)) if v["id"] != *id => {
                    first_err.get_or_insert(anyhow!("Gmail answered for {id} without the letter"));
                    continue;
                }
                Ok(Some(v)) => {
                    let labels = label_ids(&v["labelIds"]);
                    if excluded(&labels) {
                        r.deleted += store::delete(&tx, account, &id)? as usize;
                    } else if labels_only {
                        store::set_labels(&tx, account, &id, &labels)?;
                        r.relabeled += 1;
                    } else {
                        store::upsert(&tx, account, &message(&v))?;
                        r.fetched += 1;
                    }
                }
                Ok(None) => r.deleted += store::delete(&tx, account, &id)? as usize,
                Err(e) => {
                    first_err.get_or_insert(e);
                    continue;
                }
            }
            unqueue(&tx, account, &id)?;
            failed.remove(&id);
            ok += 1;
        }
        tx.commit()?;
        done += ok;
        failed_in_a_row = if ok == 0 {
            failed_in_a_row + batch.len()
        } else {
            0
        };
        r.failed = failed.len();
        if ok < batch.len() {
            let e = first_err.unwrap_or_else(|| anyhow!("a fetch worker stopped"));
            if failed_in_a_row >= OUTAGE {
                if !failed.is_subset(&stuck.0) || !returns_letters(store, account, api)? {
                    stuck.save(store, account, failed)?;
                    return Err(e.context(format!("{account}: every fetch in a batch failed")));
                }
                failed_in_a_row = 0;
            }
            eprintln!(
                "{account}: {} not fetched, still queued: {e:#}",
                batch.len() - ok
            );
        }
        if opt.progress {
            let tried = done + failed.len();
            eprint!("\r  {account}: {tried}/{total} fetched");
            if tried as i64 >= total {
                eprintln!();
            }
        }
    }
}

/// Whether Gmail returns a letter it returned before: one of the newest three in the index that
/// are not queued. The profile would not do: it can answer while no letter does. With no such letter
/// nothing tells bad letters from an outage, and it counts as one.
fn returns_letters(store: &Store, account: &str, api: &dyn Gmail) -> Result<bool> {
    let mut known = store.db.prepare(
        "SELECT id FROM messages WHERE account = ?1
         AND id NOT IN (SELECT id FROM pending WHERE account = ?1) ORDER BY date_ms DESC LIMIT 3",
    )?;
    let ids = known
        .query_map([account], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut back = ids.iter().map(|id| (id, api.get(id, false)));
    Ok(back.any(|(id, got)| matches!(got, Ok(Some(v)) if v["id"] == **id)))
}

/// The letters that failed in runs an outage ended, kept in `meta` for the next run.
struct Stuck(HashSet<String>);

impl Stuck {
    fn key(account: &str) -> String {
        format!("sync-stuck:{account}")
    }

    fn load(store: &Store, account: &str) -> Result<Self> {
        let mut st = store.db.prepare("SELECT v FROM meta WHERE k = ?")?;
        let mut rows = st.query_map([Self::key(account)], |r| r.get::<_, String>(0))?;
        let ids = rows.next().transpose()?.unwrap_or_default();
        Ok(Self(ids.split_whitespace().map(str::to_string).collect()))
    }

    /// Add `failed`, and drop what is no longer queued.
    fn save(mut self, store: &Store, account: &str, failed: HashSet<String>) -> Result<()> {
        self.0.extend(failed);
        let queued = store.pending_batch(account, i64::MAX as usize)?;
        let ids: Vec<&str> = queued
            .iter()
            .map(|(id, _)| id.as_str())
            .filter(|id| self.0.contains(*id))
            .collect();
        store.db.execute(
            "INSERT OR REPLACE INTO meta(k, v) VALUES (?, ?)",
            [Self::key(account), ids.join(" ")],
        )?;
        Ok(())
    }
}

fn fetch(
    api: &dyn Gmail,
    batch: &[(String, bool)],
    workers: usize,
    rate: Option<f64>,
) -> Vec<Fetched> {
    let next = AtomicUsize::new(0);
    // Each get takes the next free slot `gap` apart, shared by all workers.
    let gap = rate
        .filter(|r| *r > 0.0)
        .map(|r| std::time::Duration::from_secs_f64(1.0 / r));
    let slot = std::sync::Mutex::new(std::time::Instant::now());
    let pace = || {
        if let Some(gap) = gap {
            let at = {
                let mut s = slot.lock().unwrap_or_else(|e| e.into_inner());
                let at = (*s).max(std::time::Instant::now());
                *s = at + gap;
                at
            };
            std::thread::sleep(at.saturating_duration_since(std::time::Instant::now()));
        }
    };
    let mut out: Vec<Fetched> = Vec::with_capacity(batch.len());
    std::thread::scope(|s| {
        let handles: Vec<_> = (0..workers.min(batch.len()))
            .map(|_| {
                s.spawn(|| {
                    let mut mine = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some((id, labels_only)) = batch.get(i) else {
                            return mine;
                        };
                        pace();
                        mine.push((id.clone(), *labels_only, api.get(id, *labels_only)));
                    }
                })
            })
            .collect();
        for h in handles {
            out.extend(h.join().unwrap_or_default());
        }
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::anyhow;
    use serde_json::json;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    /// A mailbox of `ids`; a get of one in `bad` fails, as Gmail does for some letters.
    #[derive(Default)]
    struct Fake {
        ids: Mutex<Vec<String>>,
        bad: Vec<String>,
        /// Letters answered with 200 and nothing in it.
        empty: Vec<String>,
        /// No letter comes back; everything else answers.
        down: Mutex<bool>,
        names: Mutex<Vec<(String, String)>>,
        gets: Mutex<usize>,
        /// Pages to answer a listing with, messages or history, before the true ones.
        canned: Mutex<VecDeque<Value>>,
    }

    impl Fake {
        fn new(ids: &[&str], bad: &[&str]) -> Self {
            let own = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
            Self {
                ids: Mutex::new(own(ids)),
                bad: own(bad),
                ..Default::default()
            }
        }
        fn answer_first(&self, pages: &[Value]) {
            *self.canned.lock().unwrap() = pages.to_vec().into();
        }
        fn at(&self) -> String {
            (100 + self.ids.lock().unwrap().len()).to_string()
        }
    }

    impl Gmail for Fake {
        fn profile(&self) -> Result<Value> {
            Ok(json!({"emailAddress": "me@example.com", "historyId": self.at()}))
        }
        fn labels(&self) -> Result<Value> {
            let names = self.names.lock().unwrap();
            let l: Vec<Value> = names
                .iter()
                .map(|(id, name)| json!({"id": id, "name": name}))
                .collect();
            Ok(json!({"labels": l}))
        }
        fn list(&self, _: Option<&str>) -> Result<Value> {
            if let Some(page) = self.canned.lock().unwrap().pop_front() {
                return Ok(page);
            }
            let ids = self.ids.lock().unwrap();
            let m: Vec<Value> = ids.iter().map(|id| json!({"id": id})).collect();
            Ok(json!({"messages": m}))
        }
        fn get(&self, id: &str, _: bool) -> Result<Option<Value>> {
            *self.gets.lock().unwrap() += 1;
            if *self.down.lock().unwrap() || self.bad.iter().any(|b| b == id) {
                return Err(anyhow!("HTTP 500"));
            }
            if self.empty.iter().any(|e| e == id) {
                return Ok(Some(Value::Null));
            }
            Ok(Some(
                json!({"id": id, "threadId": id, "internalDate": "1000",
                "labelIds": ["INBOX", "Label_9"], "payload": {"headers": []}}),
            ))
        }
        /// Every letter past the first `start - 100`, as added since.
        fn history(&self, start: u64, _: Option<&str>) -> Result<Option<Value>> {
            if let Some(page) = self.canned.lock().unwrap().pop_front() {
                return Ok(Some(page));
            }
            let ids = self.ids.lock().unwrap();
            let added: Vec<Value> = ids
                .iter()
                .skip(start as usize - 100)
                .map(
                    |id| json!({"messagesAdded": [{"message": {"id": id, "labelIds": ["INBOX"]}}]}),
                )
                .collect();
            Ok(Some(
                json!({"history": added, "historyId": (100 + ids.len()).to_string()}),
            ))
        }
    }

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(&dir.path().join("mail.db")).unwrap();
        (dir, s)
    }

    #[test]
    fn a_letter_gmail_never_returns_does_not_hold_the_cursor() {
        let (_d, mut s) = store();
        let api = Fake::new(&["a", "b", "stuck"], &["stuck"]);
        let opt = Options::default();
        let r = sync(&mut s, "rs", &api, &opt).unwrap();
        assert_eq!((r.fetched, r.failed, r.pending), (2, 1, 1));
        assert!(s.state("rs").unwrap().full_done, "the import is over");
        // New mail comes in, and the next run has only the bad letter to fetch.
        api.ids.lock().unwrap().push("new".into());
        let r = sync(&mut s, "rs", &api, &opt).unwrap();
        assert_eq!((r.mode, r.fetched, r.failed), ("incremental", 1, 1));
        assert_eq!(r.history_id, Some(104));
        let r = sync(&mut s, "rs", &api, &opt).unwrap();
        assert_eq!((r.fetched, r.failed, r.pending), (0, 1, 1), "still queued");
    }

    #[test]
    fn an_answer_that_is_no_listing_deletes_nothing() {
        let (_d, mut s) = store();
        let api = Fake::new(&["a", "b"], &[]);
        let opt = Options::default();
        sync(&mut s, "rs", &api, &opt).unwrap();
        for page in [
            Value::Null,
            json!({}),
            json!([]),
            json!({"error": {"code": 500}}),
            json!({"messages": "a", "resultSizeEstimate": 2}),
            json!({"messages": [{"id": "a"}, {}]}),
            json!({"messages": [{"id": "a"}], "nextPageToken": 7}),
            // No rows, and yet there is mail, or another page.
            json!({"resultSizeEstimate": 2}),
            json!({"messages": [], "resultSizeEstimate": 2}),
            json!({"resultSizeEstimate": 0, "nextPageToken": 7}),
        ] {
            // The history expired: everything is listed again.
            s.set_state("rs", &store::State::default()).unwrap();
            api.answer_first(std::slice::from_ref(&page));
            assert!(sync(&mut s, "rs", &api, &opt).is_err(), "{page}");
            assert_eq!(s.count().unwrap(), 2, "{page}");
        }
        // An empty mailbox, as Gmail says it.
        api.answer_first(&[json!({"resultSizeEstimate": 0})]);
        assert_eq!(sync(&mut s, "rs", &api, &opt).unwrap().deleted, 2);
    }

    #[test]
    fn a_history_page_cut_to_nothing_does_not_move_the_cursor() {
        let (_d, mut s) = store();
        let api = Fake::new(&["a"], &[]);
        let opt = Options::default();
        sync(&mut s, "rs", &api, &opt).unwrap();
        api.ids.lock().unwrap().push("new".into());
        let first = json!({"history": [], "historyId": "102", "nextPageToken": "2"});
        api.answer_first(&[first, Value::Null]);
        assert!(sync(&mut s, "rs", &api, &opt).is_err());
        // More pages, said in a way that names none.
        api.answer_first(&[json!({"historyId": "102", "nextPageToken": 7})]);
        assert!(sync(&mut s, "rs", &api, &opt).is_err());
        assert_eq!(sync(&mut s, "rs", &api, &opt).unwrap().fetched, 1, "new");
    }

    #[test]
    fn a_change_without_its_letter_does_not_move_the_cursor() {
        let (_d, mut s) = store();
        let api = Fake::new(&["a"], &[]);
        let opt = Options::default();
        sync(&mut s, "rs", &api, &opt).unwrap();
        api.ids.lock().unwrap().push("new".into());
        for key in ["messagesAdded", "messagesDeleted", "labelsAdded"] {
            for lost in [json!([{"message": {}}]), json!({"message": {"id": "new"}})] {
                let page = json!({"historyId": "102", "history": [{key: lost}]});
                api.answer_first(&[page]);
                assert!(sync(&mut s, "rs", &api, &opt).is_err(), "{key}");
            }
        }
        assert_eq!(sync(&mut s, "rs", &api, &opt).unwrap().fetched, 1, "new");
    }

    #[test]
    fn an_empty_answer_for_a_letter_is_no_letter() {
        let (_d, mut s) = store();
        let mut api = Fake::new(&["a", "b"], &[]);
        api.empty = vec!["b".into()];
        let r = sync(&mut s, "rs", &api, &Options::default()).unwrap();
        assert_eq!((r.fetched, r.failed, r.pending), (1, 1, 1));
        assert_eq!(s.count().unwrap(), 1);
        // Nor does one show that letters come back again.
        let (_e, one) = store();
        one.db
            .execute(
                "INSERT INTO messages(account, id, thread_id, date_ms) VALUES ('rs', 'b', 'b', 1)",
                [],
            )
            .unwrap();
        assert!(!returns_letters(&one, "rs", &api).unwrap());
        api.empty.clear();
        assert!(returns_letters(&one, "rs", &api).unwrap());
        assert_eq!(
            sync(&mut s, "rs", &api, &Options::default())
                .unwrap()
                .fetched,
            1
        );
    }

    #[test]
    fn a_page_token_that_repeats_ends_the_run() {
        let (_d, mut s) = store();
        let api = Fake::new(&["a", "b"], &[]);
        let opt = Options::default();
        let page = |next: &str| {
            json!({"messages": [{"id": "a"}], "history": [], "historyId": "102",
                "nextPageToken": next})
        };
        // Round two pages; after them the fake would answer with the true, last one.
        let round = [page("2"), page("3"), page("2")];
        for mode in ["full", "incremental"] {
            api.answer_first(&round);
            let e = sync(&mut s, "rs", &api, &opt).unwrap_err();
            assert!(e.to_string().contains("repeats"), "{mode}: {e:#}");
            assert_eq!(sync(&mut s, "rs", &api, &opt).unwrap().mode, mode);
            assert_eq!(s.count().unwrap(), 2);
        }
    }

    #[test]
    fn a_label_named_after_the_import_is_known_by_its_name() {
        let (_d, mut s) = store();
        let api = Fake::new(&["a"], &[]);
        let name = |n: &str| *api.names.lock().unwrap() = vec![("Label_9".into(), n.into())];
        let known = |s: &Store| -> String {
            let sql = "SELECT name FROM labels WHERE account = 'rs' AND id = 'Label_9'";
            s.db.query_row(sql, [], |r| r.get(0)).unwrap()
        };
        name("Clients");
        sync(&mut s, "rs", &api, &Options::default()).unwrap();
        assert_eq!(known(&s), "Clients");
        name("Clients/Acme");
        sync(&mut s, "rs", &api, &Options::default()).unwrap();
        assert_eq!(known(&s), "Clients/Acme");
    }

    #[test]
    fn a_letter_gmail_never_returns_does_not_use_up_the_limit() {
        let (_d, mut s) = store();
        let api = Fake::new(&["a_stuck", "b", "c"], &["a_stuck"]);
        let opt = Options {
            limit: Some(1),
            ..Default::default()
        };
        let r = sync(&mut s, "rs", &api, &opt).unwrap();
        assert_eq!((r.fetched, r.failed, r.pending), (1, 1, 2), "one a run");
        let r = sync(&mut s, "rs", &api, &opt).unwrap();
        assert_eq!((r.fetched, r.failed, r.pending), (1, 1, 1));
        assert!(s.state("rs").unwrap().full_done);
    }

    #[test]
    fn an_outage_stops_a_run_with_a_small_limit_too() {
        let (_d, mut s) = store();
        let ids: Vec<String> = (0..OUTAGE * 3).map(|i| format!("m{i:02}")).collect();
        let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
        let api = Fake::new(&ids, &ids);
        let opt = Options {
            limit: Some(1),
            ..Default::default()
        };
        assert!(sync(&mut s, "rs", &api, &opt).is_err());
        assert_eq!(*api.gets.lock().unwrap(), OUTAGE);
    }

    #[test]
    fn letters_that_always_fail_do_not_stand_before_the_others_for_ever() {
        let (_d, mut s) = store();
        // More than one outage's worth of them, and they sort first.
        let bad: Vec<String> = (0..OUTAGE + 5).map(|i| format!("a{i:02}")).collect();
        let bad: Vec<&str> = bad.iter().map(String::as_str).collect();
        let api = Fake::new(&[&bad[..], &["good"]].concat(), &bad);
        let opt = Options {
            limit: Some(1),
            ..Default::default()
        };
        assert!(sync(&mut s, "rs", &api, &opt).is_err(), "said once");
        let r = sync(&mut s, "rs", &api, &opt).unwrap();
        assert_eq!((r.fetched, r.failed), (1, 5), "the good one was reached");
        // Five are new to the list of the stuck: said once more, and then known.
        assert!(sync(&mut s, "rs", &api, &opt).is_err());
        *api.down.lock().unwrap() = true;
        assert!(sync(&mut s, "rs", &api, &opt).is_err(), "a real outage");
        *api.down.lock().unwrap() = false;
        let r = sync(&mut s, "rs", &api, &opt).unwrap();
        assert_eq!((r.failed, r.pending), (bad.len(), bad.len() as i64));
        assert!(s.state("rs").unwrap().full_done, "the import is over");
        // New mail is seen again, and comes before them.
        api.ids.lock().unwrap().push("new".into());
        let r = sync(&mut s, "rs", &api, &opt).unwrap();
        assert_eq!((r.mode, r.fetched, r.failed), ("incremental", 1, 0));
    }

    #[test]
    fn an_outage_is_an_error_in_every_run_until_it_ends() {
        for limit in [None, Some(1)] {
            let opt = Options {
                limit,
                ..Default::default()
            };
            let ids: Vec<String> = (0..OUTAGE * 3).map(|i| format!("m{i:02}")).collect();
            let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
            // In the first import, and with letters fetched before it.
            for before in [0, 1] {
                let (_d, mut s) = store();
                let api = Fake::new(&ids[..before], &[]);
                if before > 0 {
                    sync(&mut s, "rs", &api, &opt).unwrap();
                }
                *api.ids.lock().unwrap() = ids.iter().map(|i| i.to_string()).collect();
                *api.down.lock().unwrap() = true;
                for run in 1..=6 {
                    let r = sync(&mut s, "rs", &api, &opt);
                    assert!(r.is_err(), "{limit:?}, {before} before, run {run}: {r:?}");
                }
                assert_eq!(s.state("rs").unwrap().full_done, before > 0);
                *api.down.lock().unwrap() = false;
                let r = sync(&mut s, "rs", &api, &opt).unwrap();
                assert_eq!(r.fetched, limit.unwrap_or(ids.len() - before));
            }
        }
    }

    #[test]
    fn indexed_letters_that_always_fail_are_no_outage_while_another_comes_back() {
        let (_d, mut s) = store();
        let bad: Vec<String> = (0..OUTAGE + 5).map(|i| format!("m{i:02}")).collect();
        let bad: Vec<&str> = bad.iter().map(String::as_str).collect();
        let mut api = Fake::new(&[&["good"], &bad[..]].concat(), &[]);
        let opt = Options::default();
        sync(&mut s, "rs", &api, &opt).unwrap();
        // The one that still comes back is the oldest: a queued one must not be asked for it.
        let older = "UPDATE messages SET date_ms = 1 WHERE id = 'good'";
        s.db.execute(older, []).unwrap();
        // The history expired, and the labels of all of them are asked for again.
        api.bad = bad.iter().map(|b| b.to_string()).collect();
        s.set_state("rs", &store::State::default()).unwrap();
        let r = sync(&mut s, "rs", &api, &opt).unwrap();
        assert_eq!((r.relabeled, r.failed), (1, bad.len()));
        assert!(sync(&mut s, "rs", &api, &opt).is_err(), "said once");
        let r = sync(&mut s, "rs", &api, &opt).unwrap();
        assert_eq!((r.mode, r.failed), ("incremental", bad.len()));
    }

    #[test]
    fn an_outage_stops_the_run_and_keeps_the_queue() {
        let (_d, mut s) = store();
        let ids: Vec<String> = (0..OUTAGE).map(|i| format!("m{i}")).collect();
        let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
        let api = Fake::new(&ids, &ids);
        let e = sync(&mut s, "rs", &api, &Options::default()).unwrap_err();
        assert!(format!("{e:#}").contains("every fetch in a batch failed: HTTP 500"));
        assert_eq!(s.pending_count("rs").unwrap(), OUTAGE as i64);
        assert!(!s.state("rs").unwrap().full_done);
    }
}
