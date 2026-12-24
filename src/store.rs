//! The mail index: one SQLite file for every account. `messages` holds the
//! headers, `addrs` one row per address a message carries (the contact graph),
//! `fts` the searchable text — the body lives only there, redacted and folded, so
//! it is not stored twice.

use std::path::Path;

use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params, params_from_iter, types::Value as Sql};
use serde_json::{Value, json};

use super::parse::{Addr, Message};
use crate::secrets::{SHORT_LIVED, redact, redact_except};
use crate::text::fold;

/// Bump when the layout changes: an older file is dropped and synced again.
const VERSION: i64 = 1;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS messages(
    rowid INTEGER PRIMARY KEY,
    account TEXT NOT NULL,
    id TEXT NOT NULL,
    thread_id TEXT NOT NULL,
    history_id INTEGER,
    date_ms INTEGER,
    from_addr TEXT,
    to_addr TEXT,
    cc_addr TEXT,
    subject TEXT,
    snippet TEXT,
    labels TEXT,
    attachments TEXT,
    UNIQUE(account, id)
);
CREATE INDEX IF NOT EXISTS messages_thread ON messages(account, thread_id);
CREATE INDEX IF NOT EXISTS messages_date ON messages(date_ms);
CREATE TABLE IF NOT EXISTS addrs(
    msg INTEGER NOT NULL,
    role TEXT NOT NULL,
    email TEXT NOT NULL,
    name TEXT
);
CREATE INDEX IF NOT EXISTS addrs_msg ON addrs(msg);
CREATE INDEX IF NOT EXISTS addrs_email ON addrs(email);
CREATE TABLE IF NOT EXISTS accounts(
    account TEXT PRIMARY KEY,
    email TEXT,
    history_id INTEGER,
    full_hid INTEGER,
    full_done INTEGER NOT NULL DEFAULT 0,
    synced_at INTEGER
);
CREATE TABLE IF NOT EXISTS pending(
    account TEXT NOT NULL,
    id TEXT NOT NULL,
    labels_only INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(account, id)
);
CREATE TABLE IF NOT EXISTS labels(
    account TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    PRIMARY KEY(account, id)
);
CREATE VIRTUAL TABLE IF NOT EXISTS fts USING fts5(subject, people, body,
    tokenize='unicode61 remove_diacritics 2');
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS auth(account TEXT NOT NULL, id TEXT NOT NULL, result TEXT NOT NULL,
    PRIMARY KEY(account, id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS dkim_keys(domain TEXT NOT NULL, selector TEXT NOT NULL, key TEXT NOT NULL,
    at INTEGER NOT NULL, PRIMARY KEY(domain, selector)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS lists(account TEXT NOT NULL, id TEXT NOT NULL,
    unsubscribe TEXT, post TEXT, list_id TEXT, is_list INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY(account, id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS imap_uids(
    account TEXT NOT NULL,
    id TEXT NOT NULL,
    folder TEXT NOT NULL,
    validity INTEGER NOT NULL,
    uid INTEGER NOT NULL,
    PRIMARY KEY(account, id)
);
CREATE INDEX IF NOT EXISTS imap_uids_at ON imap_uids(account, folder, validity, uid);
CREATE TABLE IF NOT EXISTS edges(
    src TEXT NOT NULL,
    dst TEXT NOT NULL,
    n INTEGER NOT NULL,
    first_ms INTEGER,
    last_ms INTEGER,
    last_msg INTEGER,
    PRIMARY KEY(src, dst)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS edges_dst ON edges(dst);
CREATE TABLE IF NOT EXISTS nodes(email TEXT PRIMARY KEY, name TEXT, weight INTEGER) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS own(email TEXT PRIMARY KEY) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS verdicts(
    account TEXT NOT NULL,
    id TEXT NOT NULL,
    action TEXT NOT NULL,
    p REAL,
    importance REAL,
    model TEXT,
    at INTEGER,
    PRIMARY KEY(account, id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS kinds(email TEXT PRIMARY KEY, kind TEXT NOT NULL, p REAL, model TEXT, at INTEGER) WITHOUT ROWID;
";

/// Subject, then names and addresses, then the body.
const BM25: &str = "bm25(fts, 4.0, 2.0, 1.0)";

pub struct Store {
    pub db: Connection,
}

/// Where an account's sync stands.
#[derive(Debug, Default, Clone)]
pub struct State {
    pub email: String,
    /// The cursor for history.list; None before the first full import ends.
    pub history_id: Option<u64>,
    /// The history id taken before a full import began listing.
    pub full_hid: Option<u64>,
    pub full_done: bool,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        crate::secrets::owner_only(path);
        let db = Connection::open(path)?;
        db.busy_timeout(std::time::Duration::from_secs(30))?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        let have: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if have != VERSION {
            db.execute_batch(
                "DROP TABLE IF EXISTS messages; DROP TABLE IF EXISTS addrs; \
                 DROP TABLE IF EXISTS accounts; DROP TABLE IF EXISTS pending; \
                 DROP TABLE IF EXISTS labels; DROP TABLE IF EXISTS fts;",
            )?;
            db.pragma_update(None, "user_version", VERSION)?;
        }
        db.execute_batch(SCHEMA)?;
        // `lists` began as a flag for list mail (2026-12-18), so a row from then is list mail;
        // its header columns and `is_list` are added in place
        let cols: Vec<String> = db
            .prepare("SELECT name FROM pragma_table_info('lists')")?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        for (c, ty) in [
            ("unsubscribe", "TEXT"),
            ("post", "TEXT"),
            ("list_id", "TEXT"),
            ("is_list", "INTEGER NOT NULL DEFAULT 1"),
        ] {
            if !cols.iter().any(|x| x == c) {
                db.execute_batch(&format!("ALTER TABLE lists ADD COLUMN {c} {ty}"))?;
            }
        }
        Ok(Self { db })
    }

    pub fn state(&self, account: &str) -> Result<State> {
        Ok(self
            .db
            .query_row(
                "SELECT email, history_id, full_hid, full_done FROM accounts WHERE account = ?",
                [account],
                |r| {
                    Ok(State {
                        email: r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                        history_id: r.get::<_, Option<i64>>(1)?.map(|h| h as u64),
                        full_hid: r.get::<_, Option<i64>>(2)?.map(|h| h as u64),
                        full_done: r.get::<_, i64>(3)? != 0,
                    })
                },
            )
            .optional()?
            .unwrap_or_default())
    }

    pub fn set_state(&self, account: &str, s: &State) -> Result<()> {
        self.db.execute(
            "INSERT INTO accounts(account, email, history_id, full_hid, full_done, synced_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(account) DO UPDATE SET \
             email = ?2, history_id = ?3, full_hid = ?4, full_done = ?5, synced_at = ?6",
            params![
                account,
                s.email,
                s.history_id.map(|h| h as i64),
                s.full_hid.map(|h| h as i64),
                s.full_done as i64,
                chrono::Utc::now().timestamp()
            ],
        )?;
        Ok(())
    }

    pub fn pending_count(&self, account: &str) -> Result<i64> {
        Ok(self.db.query_row(
            "SELECT count(*) FROM pending WHERE account = ?",
            [account],
            |r| r.get(0),
        )?)
    }

    /// Up to `n` queued ids: (id, labels_only).
    pub fn pending_batch(&self, account: &str, n: usize) -> Result<Vec<(String, bool)>> {
        let mut st = self
            .db
            .prepare("SELECT id, labels_only FROM pending WHERE account = ? LIMIT ?")?;
        let out = st
            .query_map(params![account, n as i64], |r| {
                Ok((r.get(0)?, r.get::<_, i64>(1)? != 0))
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(out)
    }

    pub fn put_labels(&self, account: &str, labels: &[(String, String)]) -> Result<()> {
        for (id, name) in labels {
            self.db.execute(
                "INSERT OR REPLACE INTO labels(account, id, name) VALUES (?, ?, ?)",
                params![account, id, name],
            )?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn count(&self) -> Result<i64> {
        Ok(self
            .db
            .query_row("SELECT count(*) FROM messages", [], |r| r.get(0))?)
    }
}

pub fn queue(db: &Connection, account: &str, id: &str, labels_only: bool) -> Result<()> {
    db.execute(
        "INSERT OR REPLACE INTO pending(account, id, labels_only) VALUES (?, ?, ?)",
        params![account, id, labels_only as i64],
    )?;
    Ok(())
}

pub fn unqueue(db: &Connection, account: &str, id: &str) -> Result<()> {
    db.execute(
        "DELETE FROM pending WHERE account = ? AND id = ?",
        params![account, id],
    )?;
    Ok(())
}

fn joined(addrs: &[Addr]) -> String {
    let parts: Vec<String> = addrs
        .iter()
        .map(|a| {
            if a.name.is_empty() {
                a.email.clone()
            } else {
                format!("{} <{}>", a.name, a.email)
            }
        })
        .collect();
    parts.join(", ")
}

/// " INBOX UNREAD " — padded, so `LIKE '% X %'` matches one whole label.
pub(crate) fn label_field(labels: &[String]) -> String {
    format!(" {} ", labels.join(" "))
}

/// Record that a message's headers were read: one row in `lists`, with the list headers and
/// whether they make it list mail. Headers not read (None) leave no row, so the backfill asks.
fn save_list(
    db: &Connection,
    account: &str,
    id: &str,
    headers: Option<&[(String, String)]>,
) -> Result<()> {
    let Some(headers) = headers else {
        return Ok(());
    };
    let get = |n: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(n))
            .map(|(_, v)| v.trim().to_string())
    };
    db.execute(
        "INSERT OR REPLACE INTO lists(account, id, unsubscribe, post, list_id, is_list) \
         VALUES (?, ?, ?, ?, ?, ?)",
        params![
            account,
            id,
            get("List-Unsubscribe"),
            get("List-Unsubscribe-Post"),
            get("List-Id"),
            crate::rank::list_headers(headers)
        ],
    )?;
    Ok(())
}

/// A hit's list headers as an agent uses them: the list id, every unsubscribe link, and the
/// https one-click URL when the sender supports RFC 8058. None for mail that is not list mail;
/// an empty object for list mail indexed before its headers were kept.
fn list_json(db: &Connection, account: &str, id: &str) -> Result<Option<Value>> {
    let row: Option<(Option<String>, Option<String>, Option<String>)> = db
        .prepare_cached(
            "SELECT unsubscribe, post, list_id FROM lists \
             WHERE account = ?1 AND id = ?2 AND is_list",
        )?
        .query_row([account, id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?;
    Ok(row.map(|(unsub, post, list_id)| {
        let headers: Vec<(String, String)> =
            [("List-Unsubscribe", unsub), ("List-Unsubscribe-Post", post)]
                .into_iter()
                .filter_map(|(k, v)| v.map(|v| (k.to_string(), v)))
                .collect();
        let u = crate::act::parse_unsubscribe(&headers);
        let mut o = serde_json::Map::new();
        if let Some(l) = list_id {
            o.insert("id".into(), json!(l));
        }
        if !u.links.is_empty() {
            o.insert("unsubscribe".into(), json!(u.links));
        }
        if let Some(c) = u.one_click {
            o.insert("one_click".into(), json!(c));
        }
        Value::Object(o)
    }))
}

/// Insert or replace one message, its addresses and its text.
pub fn upsert(db: &Connection, account: &str, m: &Message) -> Result<()> {
    delete(db, account, &m.id)?;
    db.execute(
        "INSERT INTO messages(account, id, thread_id, history_id, date_ms, from_addr, to_addr, \
         cc_addr, subject, snippet, labels, attachments) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        params![
            account,
            m.id,
            m.thread_id,
            m.history_id as i64,
            m.date_ms,
            joined(&m.from),
            joined(&m.to),
            joined(&m.cc),
            redact_except(&m.subject, SHORT_LIVED),
            redact_except(&m.snippet, SHORT_LIVED),
            label_field(&m.labels),
            m.attachments.join(", "),
        ],
    )?;
    let rowid = db.last_insert_rowid();
    save_list(db, account, &m.id, m.list.as_deref())?;
    if !m.auth.is_empty() {
        db.execute(
            "INSERT OR REPLACE INTO auth(account, id, result) VALUES (?, ?, ?)",
            params![account, m.id, m.auth],
        )?;
    }
    let roles = [("from", &m.from), ("to", &m.to), ("cc", &m.cc)];
    for (role, list) in roles {
        for a in list.iter() {
            db.execute(
                "INSERT INTO addrs(msg, role, email, name) VALUES (?, ?, ?, ?)",
                params![rowid, role, a.email, a.name],
            )?;
        }
    }
    let people: Vec<String> = m
        .from
        .iter()
        .chain(&m.to)
        .chain(&m.cc)
        .map(|a| format!("{} {}", a.name, a.email))
        .collect();
    let text = format!("{}\n{}", m.body, m.attachments.join("\n"));
    db.execute(
        "INSERT INTO fts(rowid, subject, people, body) VALUES (?, ?, ?, ?)",
        params![
            rowid,
            fold(&redact_except(&m.subject, SHORT_LIVED)),
            fold(&people.join(" ")),
            fold(&redact_except(&text, SHORT_LIVED)),
        ],
    )?;
    Ok(())
}

/// Remove a message; true if it was there.
pub fn delete(db: &Connection, account: &str, id: &str) -> Result<bool> {
    let row: Option<i64> = db
        .query_row(
            "SELECT rowid FROM messages WHERE account = ? AND id = ?",
            params![account, id],
            |r| r.get(0),
        )
        .optional()?;
    db.execute(
        "DELETE FROM auth WHERE account = ? AND id = ?",
        params![account, id],
    )?;
    db.execute(
        "DELETE FROM lists WHERE account = ? AND id = ?",
        params![account, id],
    )?;
    let Some(rowid) = row else {
        return Ok(false);
    };
    db.execute("DELETE FROM fts WHERE rowid = ?", [rowid])?;
    db.execute("DELETE FROM addrs WHERE msg = ?", [rowid])?;
    db.execute("DELETE FROM messages WHERE rowid = ?", [rowid])?;
    Ok(true)
}

/// Replace a message's labels; false when the index does not hold it.
pub fn set_labels(db: &Connection, account: &str, id: &str, labels: &[String]) -> Result<bool> {
    let n = db.execute(
        "UPDATE messages SET labels = ? WHERE account = ? AND id = ?",
        params![label_field(labels), account, id],
    )?;
    Ok(n > 0)
}

/// Spam and trash stay out of the index, as they stay out of messages.list.
pub fn excluded(labels: &[String]) -> bool {
    labels.iter().any(|l| l == "SPAM" || l == "TRASH")
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// One result row as JSON, without the body. `_ms` (the date in milliseconds) is for
/// `decorate`, which removes it; text fields are masked there too.
fn row_json(r: &rusqlite::Row) -> rusqlite::Result<serde_json::Map<String, Value>> {
    let date_ms: i64 = r.get("date_ms")?;
    let labels: String = r.get("labels")?;
    let mut o = serde_json::Map::new();
    o.insert("account".into(), json!(r.get::<_, String>("account")?));
    o.insert("id".into(), json!(r.get::<_, String>("id")?));
    o.insert("thread_id".into(), json!(r.get::<_, String>("thread_id")?));
    o.insert("date".into(), json!(iso(date_ms)));
    o.insert("date_iso".into(), json!(rfc3339(date_ms)));
    o.insert("date_ms".into(), json!(date_ms));
    o.insert("from".into(), json!(r.get::<_, String>("from_addr")?));
    o.insert("to".into(), json!(r.get::<_, String>("to_addr")?));
    let cc: String = r.get("cc_addr")?;
    if !cc.is_empty() {
        o.insert("cc".into(), json!(cc));
    }
    o.insert("subject".into(), json!(r.get::<_, String>("subject")?));
    o.insert(
        "labels".into(),
        json!(labels.split_whitespace().collect::<Vec<_>>()),
    );
    let att: String = r.get("attachments")?;
    if !att.is_empty() {
        o.insert("attachments".into(), json!(att));
    }
    o.insert("snippet".into(), json!(r.get::<_, String>("snippet")?));
    Ok(o)
}

/// The same moment as RFC 3339 with the local offset ("2026-12-18T07:22:30+03:00"): what a
/// program reads; `iso` is what a person reads (local time, no zone).
pub fn rfc3339(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .map(|d| {
            d.with_timezone(&chrono::Local)
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, false)
        })
        .unwrap_or_default()
}

/// A moment as a person reads it: local time to the minute, no zone.
pub fn iso(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .map(|d| {
            d.with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M")
                .to_string()
        })
        .unwrap_or_default()
}

const COLS: &str = "m.rowid, m.account, m.id, m.thread_id, m.date_ms, m.from_addr, m.to_addr, \
                    m.cc_addr, m.subject, m.snippet, m.labels, m.attachments";

impl Store {
    /// Every message of a thread, oldest first, bodies included. `id` is a thread
    /// id or the id of any message in it.
    pub fn thread(&self, id: &str, account: Option<&str>) -> Result<Value> {
        // per account, a thread id then a message id: each lookup is one index probe, where
        // `thread_id = ? OR id = ?` over every account reads the whole table
        let accounts: Vec<String> = match account {
            Some(a) => vec![a.to_string()],
            None => self
                .db
                .prepare("SELECT account FROM accounts")?
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?,
        };
        let mut key = None;
        'find: for a in &accounts {
            for col in ["thread_id", "id"] {
                key = self
                    .db
                    .query_row(
                        &format!(
                            "SELECT account, thread_id FROM messages \
                             WHERE account = ?1 AND {col} = ?2 LIMIT 1"
                        ),
                        [a, id],
                        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                    )
                    .optional()?;
                if key.is_some() {
                    break 'find;
                }
            }
        }
        let Some((account, thread)) = key else {
            anyhow::bail!("no thread or message {id} in the mail index");
        };
        let mut st = self.db.prepare(&format!(
            "SELECT {COLS}, fts.body FROM messages m JOIN fts ON fts.rowid = m.rowid \
             WHERE m.account = ? AND m.thread_id = ? ORDER BY m.date_ms"
        ))?;
        let mut messages: Vec<Value> = st
            .query_map(params![account, thread], |r| {
                let mut o = row_json(r)?;
                o.remove("snippet");
                let (body, subject): (String, String) = (r.get("body")?, r.get("subject")?);
                let body = crate::parse::thread_text(&body, &subject);
                o.insert("body".into(), json!(body));
                Ok(Value::Object(o))
            })?
            .collect::<rusqlite::Result<_>>()?;
        decorate(&self.db, &mut messages)?;
        // the optional model layer, off unless SOLOMAIL_GUARD_MODEL=on: only for senders the owner
        // never wrote to; any failure leaves the base flags alone. Built on first need: it may
        // read the keychain.
        let mut judge: Option<Option<crate::judge::Judge>> = None;
        let mut seen = std::collections::HashSet::new();
        for m in &mut messages {
            let body = m["body"].as_str().unwrap_or("").to_string();
            m["body"] = json!(crate::parse::drop_seen(&body, &mut seen));
            let subject = m["subject"].as_str().unwrap_or("").to_string();
            let text = format!("{subject}\n{body}");
            let mut flags = crate::guard::flags(&text);
            let stranger = m["sender"]["you_wrote"].as_i64() == Some(0);
            if stranger
                && crate::guard::only_low(&flags)
                && let Some(j) = judge
                    .get_or_insert_with(crate::judge::Judge::for_threads)
                    .as_ref()
            {
                // masked before the cut: half a login link no longer looks like one
                let cut: String = redact(&text).chars().take(4000).collect();
                if let Ok(p) = j.injection(&cut)
                    && p > 0.5
                {
                    flags.push(format!(
                        "{} reads it as instructions to an agent ({p:.2})",
                        j.model()
                    ));
                }
            }
            if !flags.is_empty() {
                // the content's flags first, then the sender's (from decorate)
                let mut all: Vec<Value> = flags.into_iter().map(Value::from).collect();
                all.extend(m["suspicious"].as_array().cloned().unwrap_or_default());
                m["suspicious"] = json!(all);
            }
        }
        Ok(json!({"account": account, "thread_id": thread, "messages": messages}))
    }

    /// Everyone the index has an address for: messages from them, messages from
    /// the account to them, threads where both wrote. Own addresses are left out.
    pub fn people(
        &self,
        account: Option<&str>,
        filter: Option<&str>,
        n: usize,
    ) -> Result<Vec<Value>> {
        let like = filter.map(|f| format!("%{}%", f.to_lowercase()));
        let mut st = self.db.prepare(
            "WITH mine AS (SELECT DISTINCT account, thread_id FROM messages \
                           WHERE labels LIKE '% SENT %' AND (?1 IS NULL OR account = ?1)), \
                  own AS (SELECT email FROM accounts WHERE email IS NOT NULL \
                          UNION SELECT a.email FROM addrs a JOIN messages m ON m.rowid = a.msg \
                          WHERE a.role = 'from' AND m.labels LIKE '% SENT %') \
             SELECT a.email, max(a.name), \
               sum(a.role = 'from' AND m.labels NOT LIKE '% SENT %') AS wrote, \
               sum(a.role IN ('to', 'cc') AND m.labels LIKE '% SENT %') AS got, \
               count(DISTINCT CASE WHEN a.role = 'from' AND m.labels NOT LIKE '% SENT %' \
                     AND (m.account, m.thread_id) IN mine THEN m.account || m.thread_id END) AS two_way, \
               max(m.date_ms) AS last, group_concat(DISTINCT m.account) \
             FROM addrs a JOIN messages m ON m.rowid = a.msg \
             WHERE (?1 IS NULL OR m.account = ?1) AND a.email NOT IN own \
               AND (?2 IS NULL OR lower(a.email) LIKE ?2 OR lower(a.name) LIKE ?2) \
             GROUP BY a.email \
             ORDER BY two_way DESC, got DESC, wrote DESC, last DESC LIMIT ?3",
        )?;
        let out = st
            .query_map(params![account, like, n as i64], |r| {
                Ok(json!({
                    "email": r.get::<_, String>(0)?,
                    "name": r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                    "wrote": r.get::<_, i64>(2)?,
                    "got": r.get::<_, i64>(3)?,
                    "two_way_threads": r.get::<_, i64>(4)?,
                    "last": iso(r.get(5)?),
                    "accounts": r.get::<_, String>(6)?,
                }))
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(out)
    }

    pub fn stats(&self) -> Result<Vec<Value>> {
        let mut st = self.db.prepare(
            "SELECT a.account, a.email, a.history_id, a.full_done, a.synced_at, \
             (SELECT count(*) FROM messages m WHERE m.account = a.account), \
             (SELECT count(*) FROM pending p WHERE p.account = a.account) \
             FROM accounts a ORDER BY a.account",
        )?;
        let out = st
            .query_map([], |r| {
                Ok(json!({
                    "account": r.get::<_, String>(0)?,
                    "email": r.get::<_, Option<String>>(1)?,
                    "history_id": r.get::<_, Option<i64>>(2)?,
                    "full_import_done": r.get::<_, i64>(3)? != 0,
                    "synced_at": r.get::<_, Option<i64>>(4)?
                        .and_then(|t| chrono::DateTime::from_timestamp(t, 0))
                        .map(|d| d.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string()),
                    "messages": r.get::<_, i64>(5)?,
                    "pending": r.get::<_, i64>(6)?,
                }))
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(out)
    }
}

pub(super) fn search_rows(
    db: &Connection,
    expr: Option<&str>,
    filters: &str,
    args: &[Sql],
    n: usize,
) -> Result<Vec<Value>> {
    // Filters bind with anonymous `?`, in the order of `args`, after the MATCH.
    // Two passes, as fts.rs does: rank from the index alone, then read the rows
    // that made the cut (a snippet() in the ranking query reads every body).
    let Some(expr) = expr else {
        let sql = format!(
            "SELECT {COLS} FROM messages m WHERE 1 {filters} ORDER BY m.date_ms DESC LIMIT {n}"
        );
        let mut st = db.prepare(&sql)?;
        let mut out: Vec<Value> = st
            .query_map(params_from_iter(args), |r| row_json(r).map(Value::Object))?
            .collect::<rusqlite::Result<_>>()?;
        decorate(db, &mut out)?;
        return Ok(out);
    };
    let sql = format!(
        "SELECT m.rowid, {BM25} AS rank FROM fts JOIN messages m ON m.rowid = fts.rowid \
         WHERE fts MATCH ? {filters} ORDER BY rank LIMIT {n}"
    );
    let mut all: Vec<Sql> = vec![Sql::Text(expr.to_string())];
    all.extend(args.iter().cloned());
    let ranked: Vec<(i64, f64)> = {
        let mut st = db.prepare(&sql)?;
        st.query_map(params_from_iter(&all), |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?
    };
    // a match is marked with control characters: a bracket in the text is not a match
    let mut st = db.prepare(&format!(
        "SELECT {COLS}, fts.body, snippet(fts, 2, char(2), char(3), '…', 16) AS hit FROM messages m \
         JOIN fts ON fts.rowid = m.rowid WHERE fts MATCH ?1 AND m.rowid = ?2"
    ))?;
    let mut out = Vec::new();
    for (rowid, rank) in ranked {
        let row = st
            .query_row(params![expr, rowid], |r| {
                let mut o = row_json(r)?;
                let (hit, body): (String, String) = (r.get("hit")?, r.get("body")?);
                // a fragment can hide a code or a link from the mask (it starts past the word
                // "code", its brackets split the link): such a letter keeps its stored snippet
                let secret = crate::secrets::masked(&body, r.get("date_ms")?) != body;
                if hit.contains('\u{2}') && !secret {
                    let hit = hit.replace(crate::parse::CUT, "");
                    let hit = hit.replace('\u{2}', "[").replace('\u{3}', "]");
                    o.insert("snippet".into(), json!(hit.trim()));
                }
                Ok(o)
            })
            .optional()?;
        if let Some(mut o) = row {
            o.insert("score".into(), json!((-rank * 1000.0).round() / 1000.0));
            out.push(Value::Object(o));
        }
    }
    decorate(db, &mut out)?;
    Ok(out)
}

/// Everything a row carries besides its columns, in one pass, for search hits and thread
/// messages alike: label names; `sender` (who it is to the owner); text masked by mail age
/// (secrets::mask); `awaiting_reply` (inbox::waits); `suspicious` from the sender's
/// authentication and signing key.
fn decorate(db: &Connection, rows: &mut [Value]) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    name_labels(db, rows)?;
    let own = crate::graph::own(db)?;
    let cfg = crate::inbox_config();
    let rules = crate::rules::load()?;
    let (now, reveal, min, shared) = (
        now_ms(),
        crate::secrets::reveal_once(),
        crate::auth::min_bits(),
        crate::auth::shared_keys(),
    );
    let mut cards: std::collections::HashMap<String, Value> = Default::default();
    let mut sent = db.prepare_cached(
        "SELECT max(date_ms) FROM messages WHERE account = ?1 AND thread_id = ?2 \
         AND labels LIKE '% SENT %'",
    )?;
    let mut verdict =
        db.prepare_cached("SELECT action FROM verdicts WHERE account = ?1 AND id = ?2")?;
    let mut auth = db.prepare_cached("SELECT result FROM auth WHERE account = ?1 AND id = ?2")?;
    let mut keys =
        db.prepare_cached("SELECT key FROM dkim_keys WHERE domain = ?1 AND selector = ?2")?;
    let who = crate::rank::Who::load(db)?;
    for row in rows.iter_mut() {
        let date = row["date_ms"].as_i64().unwrap_or(0);
        if let Some(o) = row.as_object_mut() {
            for k in ["subject", "snippet", "body"] {
                if let Some(t) = o.get(k).and_then(Value::as_str) {
                    let masked = crate::secrets::mask(t, date, now, reveal).into_owned();
                    o.insert(k.into(), json!(masked));
                }
            }
        }
        let (account, id, thread) = (
            row["account"].as_str().unwrap_or("").to_string(),
            row["id"].as_str().unwrap_or("").to_string(),
            row["thread_id"].as_str().unwrap_or("").to_string(),
        );
        // whether the sender is who it says
        let result: Option<String> = auth.query_row([&account, &id], |r| r.get(0)).optional()?;
        let mut why: Vec<String> = result
            .as_deref()
            .and_then(crate::parse::auth_failure)
            .into_iter()
            .collect();
        if let Some((d, sel)) = result.as_deref().and_then(crate::parse::auth_signer) {
            let key: Option<String> = keys.query_row([&d, &sel], |r| r.get(0)).optional()?;
            if let Some(w) = key
                .and_then(|k| serde_json::from_str::<Value>(&k).ok())
                .and_then(|k| {
                    crate::auth::weak_key(&k, &format!("{sel}._domainkey.{d}"), min, &shared)
                })
            {
                why.push(w);
            }
        }
        if !why.is_empty() {
            row["suspicious"] = json!(why);
        }
        // who sent it
        let from = row["from"].as_str().unwrap_or("").to_string();
        let Some(addr) = crate::parse::addresses(&from).into_iter().next() else {
            continue;
        };
        let email = addr.email.to_lowercase();
        if !cards.contains_key(&email) {
            let card = sender_card(db, &own, &email, &addr.name)?;
            cards.insert(email.clone(), card);
        }
        let mut card = cards[&email].clone();
        // whether it waits for the owner: only mail still in the inbox can
        let labels: Vec<String> = row["labels"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|l| l.as_str().map(String::from))
            .collect();
        let subject = row["subject"].as_str().unwrap_or("").to_string();
        let mine: Vec<&crate::rules::Rule> = rules.matching(&account, &email, &subject).collect();
        if !mine.is_empty() {
            row["rules"] = json!(mine.iter().map(|r| &r.why).collect::<Vec<_>>());
        }
        if card["you"] != true && labels.iter().any(|l| l == "INBOX") {
            let bulk = (card["from_them"].as_i64() >= Some(5) && card["you_wrote"] == 0)
                || card["model_kind"] == "robot";
            let replied: Option<i64> = sent.query_row([&account, &thread], |r| r.get(0))?;
            let action: Option<String> = verdict
                .query_row([&account, &id], |r| r.get(0))
                .optional()?;
            let base = crate::inbox::waits(
                crate::inbox::machine(&email, &labels, bulk),
                cfg.ignored(&email),
                action.as_deref(),
                replied,
                date,
            );
            if crate::rules::waits(&mine, base, replied, date) {
                row["awaiting_reply"] = json!({"hours": (now - date) / 3_600_000});
            }
        }
        // who it is to the owner and how it came: kind, addressed, tier (rank.rs)
        if card["you"] != true {
            let (to, cc, list) = crate::rank::recipients(db, &account, &id)?;
            let r = who.rank(&crate::rank::Msg {
                account: &account,
                email: &email,
                name: &addr.name,
                subject: row["subject"].as_str().unwrap_or(""),
                labels: &labels,
                to,
                cc,
                list,
            });
            card["kind"] = json!(r.kind);
            if crate::inbox::is_alert(&email, &subject) {
                row["alert"] = json!(true);
            }
            if let Some(l) = list_json(db, &account, &id)? {
                row["list"] = l;
            }
            card["addressed"] = json!(r.addressed);
            if let Some((service, person)) = r.via {
                card["via"] = json!(format!("{person} via {service}"));
            }
            row["tier"] = json!(mine.iter().rev().find_map(|m| m.tier).unwrap_or(r.tier));
        }
        row["sender"] = card;
    }
    Ok(())
}

/// Fill Gmail's authentication verdict for up to `n` inbox messages indexed before it was
/// kept (2026-12-18): one metadata call each. An empty verdict is stored too, so a message
/// is asked about once. Returns how many were filled.
pub fn backfill_auth(
    db: &Connection,
    account: &str,
    api: &dyn crate::act::GmailWrite,
    n: usize,
    until: std::time::Instant,
) -> Result<usize> {
    let ids: Vec<String> = db
        .prepare(&format!(
            "SELECT m.id FROM messages m WHERE m.account = ?1 AND m.labels LIKE '% INBOX %' \
             AND m.labels NOT LIKE '% SENT %' \
             AND NOT EXISTS (SELECT 1 FROM auth a WHERE a.account = m.account AND a.id = m.id) \
             ORDER BY m.date_ms DESC LIMIT {n}"
        ))?
        .query_map([account], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut done = 0;
    for id in ids {
        if std::time::Instant::now() >= until {
            break;
        }
        let Ok(headers) = api.headers(
            &id,
            &[
                "Authentication-Results",
                "List-Unsubscribe",
                "List-Unsubscribe-Post",
                "List-Id",
                "Precedence",
            ],
        ) else {
            continue;
        };
        save_list(db, account, &id, Some(&headers))?;
        let v = json!({"payload": {"headers": headers.iter()
            .map(|(k, v)| json!({"name": k, "value": v})).collect::<Vec<_>>()}});
        db.execute(
            "INSERT OR REPLACE INTO auth(account, id, result) VALUES (?, ?, ?)",
            params![account, id, crate::parse::auth_results(&v)],
        )?;
        done += 1;
    }
    Ok(done)
}

/// Read the list headers of up to `n` messages of the last year whose headers were never read
/// (indexed before they were kept, 2026-12-18), newest first, until `until`: one metadata call
/// each (about 0.3 s). Returns how many were read; the next call goes on from there.
pub fn backfill_lists(
    db: &Connection,
    account: &str,
    api: &dyn crate::act::GmailWrite,
    n: usize,
    until: std::time::Instant,
) -> Result<usize> {
    let since = chrono::Utc::now().timestamp_millis() - 365 * 86_400_000;
    let ids: Vec<String> = db
        .prepare(&format!(
            "SELECT m.id FROM messages m WHERE m.account = ?1 AND m.date_ms >= ?2 \
             AND m.labels NOT LIKE '% SENT %' AND m.labels NOT LIKE '% DRAFT %' \
             AND NOT EXISTS (SELECT 1 FROM lists l WHERE l.account = m.account AND l.id = m.id) \
             ORDER BY m.date_ms DESC LIMIT {n}"
        ))?
        .query_map(params![account, since], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut done = 0;
    for id in ids {
        if std::time::Instant::now() >= until {
            break;
        }
        let Ok(headers) = api.headers(&id, crate::rank::LIST_HEADERS) else {
            continue;
        };
        save_list(db, account, &id, Some(&headers))?;
        done += 1;
    }
    Ok(done)
}

/// Look up the size of every signing key seen in verdicts and not checked in 30 days, over
/// public DNS, up to `n` lookups and 10 s a call. Returns how many keys were read.
pub fn check_keys(db: &Connection, n: usize) -> Result<usize> {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    check_keys_with(db, n, until, &crate::auth::key_at)
}

/// `check_keys` until a deadline, over a given lookup (None: DNS did not answer). Three
/// unanswered lookups in a row end the call. An unanswered key is asked about again in an hour,
/// after the keys that wait longer, so domains whose DNS is broken cannot hold up the others;
/// what was known of it stays.
pub fn check_keys_with(
    db: &Connection,
    n: usize,
    until: std::time::Instant,
    lookup: &dyn Fn(&str, &str) -> Option<Value>,
) -> Result<usize> {
    let now = chrono::Utc::now().timestamp();
    let cut = now - 30 * 86_400;
    let results: Vec<String> = db
        .prepare("SELECT DISTINCT result FROM auth WHERE result LIKE '%dkim.s=%'")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    // when each was last read, never first: a set, so each key once and the longest wait first
    let mut read_at = db.prepare("SELECT at FROM dkim_keys WHERE domain = ? AND selector = ?")?;
    let mut stale = std::collections::BTreeSet::new();
    for (d, s) in results.iter().filter_map(|r| crate::parse::auth_signer(r)) {
        let at: Option<i64> = read_at.query_row([&d, &s], |r| r.get(0)).optional()?;
        if at.is_none_or(|at| at <= cut) {
            stale.insert((at, d, s));
        }
    }
    let (mut tried, mut done, mut unanswered) = (0, 0, 0);
    for (_, d, s) in stale {
        if tried >= n || unanswered >= 3 || std::time::Instant::now() >= until {
            break;
        }
        tried += 1;
        let key = lookup(&d, &s);
        let at = if key.is_some() { now } else { cut + 3600 };
        db.execute(
            "INSERT INTO dkim_keys(domain, selector, key, at) VALUES (?1, ?2, ifnull(?3, '{}'), ?4) \
             ON CONFLICT(domain, selector) DO UPDATE SET key = ifnull(?3, key), at = ?4",
            params![d, s, key.as_ref().map(Value::to_string), at],
        )?;
        unanswered = if key.is_some() { 0 } else { unanswered + 1 };
        done += key.is_some() as usize;
    }
    Ok(done)
}

fn sender_card(
    db: &Connection,
    own: &std::collections::HashSet<String>,
    email: &str,
    name: &str,
) -> Result<Value> {
    if own.contains(email) {
        return Ok(json!({"email": email, "you": true}));
    }
    let (from_them, first): (i64, Option<i64>) = db
        .prepare_cached(
            "SELECT count(*), min(m.date_ms) FROM addrs a JOIN messages m ON m.rowid = a.msg \
             WHERE a.email = ?1 AND a.role = 'from'",
        )?
        .query_row([email], |r| Ok((r.get(0)?, r.get(1)?)))?;
    // the graph's edges count what the owner sent them (graph::refresh keeps them current)
    let you_wrote: i64 = db
        .prepare_cached(
            "SELECT ifnull(sum(n), 0) FROM edges WHERE dst = ?1 AND src IN (SELECT email FROM own)",
        )?
        .query_row([email], |r| r.get(0))?;
    let kind: Option<String> = db
        .prepare_cached("SELECT kind FROM kinds WHERE email = ?1")?
        .query_row([email], |r| r.get(0))
        .optional()?;
    let mut card = json!({"email": email, "from_them": from_them, "you_wrote": you_wrote});
    if let Some(t) = first {
        card["since"] = json!(iso(t).get(..10).unwrap_or(""));
    }
    if let Some(k) = kind {
        card["model_kind"] = json!(k);
    }
    let mut flags = Vec::new();
    if from_them <= 1 && you_wrote == 0 {
        flags.push("first message from this address".to_string());
    }
    flags.extend(crate::guard::shown_address(name, email));
    if !flags.is_empty() {
        card["flags"] = json!(flags);
    }
    Ok(card)
}

#[cfg(test)]
pub fn decorate_for_test(db: &Connection, rows: &mut [Value]) -> Result<()> {
    decorate(db, rows)
}

/// User labels by name (`Label_14` → `Clients/Acme`); system ids stay as they are.
fn name_labels(db: &Connection, rows: &mut [Value]) -> Result<()> {
    let mut st = db.prepare("SELECT account, id, name FROM labels")?;
    let names: std::collections::HashMap<(String, String), String> = st
        .query_map([], |r| Ok(((r.get(0)?, r.get(1)?), r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for row in rows {
        let account = row["account"].as_str().unwrap_or("").to_string();
        if let Some(labels) = row.get_mut("labels").and_then(Value::as_array_mut) {
            for l in labels.iter_mut() {
                if let Some(name) = l
                    .as_str()
                    .and_then(|id| names.get(&(account.clone(), id.to_string())))
                {
                    *l = json!(name);
                }
            }
        }
    }
    Ok(())
}
