//! The commands that change a mailbox: archive, trash, unsubscribe, undo.
//!
//! Every one of them shows what it would do and stops; `--yes` does it. Trash is
//! Gmail's trash (30 days to take it back), never a permanent delete. Every change
//! is appended to `actions.jsonl` next to the index, and `undo` reverses the last
//! one. The local index is updated at once, so the next search already agrees.
//! Unsubscribing uses the RFC 8058 one-click POST only. A `mailto:` link is printed.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

use crate::store::{self, Store, iso};

/// The write side of the Gmail API, as narrow as the commands need.
pub trait GmailWrite: Sync {
    /// `messages.batchModify`, any number of ids.
    fn modify(&self, ids: &[String], add: &[&str], remove: &[&str]) -> Result<()>;
    /// `messages.trash`; false on 404.
    fn trash(&self, id: &str) -> Result<bool>;
    /// `messages.untrash`; false on 404.
    fn untrash(&self, id: &str) -> Result<bool>;
    /// `messages.get` format=metadata with only these headers.
    fn headers(&self, id: &str, names: &[&str]) -> Result<Vec<(String, String)>>;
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
}

pub fn log_path() -> PathBuf {
    crate::db_path().with_file_name("actions.jsonl")
}

pub(crate) fn log(entry: &Value) -> Result<()> {
    let path = log_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    writeln!(f, "{entry}")?;
    Ok(())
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

/// Apply `action` to `picks` through `api(account)`. Returns how many changed.
pub fn apply(
    store: &mut Store,
    picks: &[Pick],
    action: Action,
    api: &dyn Fn(&str) -> Result<Box<dyn GmailWrite>>,
) -> Result<usize> {
    let mut done = 0;
    for (account, ids) in by_account(picks) {
        let g = api(&account)?;
        let changed: Vec<String> = match action {
            Action::Archive => {
                g.modify(&ids, &[], &["INBOX"])?;
                for id in &ids {
                    relabel_local(&store.db, &account, id, &[], &["INBOX"])?;
                }
                ids
            }
            Action::Trash => {
                let mut ok = Vec::new();
                for id in &ids {
                    if g.trash(id)? {
                        store::delete(&store.db, &account, id)?;
                        ok.push(id.clone());
                    }
                }
                ok
            }
        };
        done += changed.len();
        log(
            &json!({"at": chrono::Utc::now().to_rfc3339(), "action": action.name(),
                    "account": account, "ids": changed}),
        )?;
    }
    Ok(done)
}

/// The last change not yet undone, as written to the log.
pub fn last_action() -> Result<Option<Value>> {
    let Ok(text) = std::fs::read_to_string(log_path()) else {
        return Ok(None);
    };
    let entries: Vec<Value> = text
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let undone: Vec<&str> = entries
        .iter()
        .filter_map(|e| e["undoes"].as_str())
        .collect();
    Ok(entries
        .iter()
        .rev()
        .find(|e| {
            e["undoes"].is_null()
                && ["archive", "trash"].contains(&e["action"].as_str().unwrap_or(""))
                && !undone.contains(&e["at"].as_str().unwrap_or(""))
        })
        .cloned())
}

/// Reverse a logged change: back into the inbox, or out of the trash (and
/// queued, so the next sync puts it back in the index).
pub fn undo(store: &mut Store, entry: &Value, api: &dyn GmailWrite) -> Result<usize> {
    let account = entry["account"]
        .as_str()
        .context("log entry without account")?;
    let ids: Vec<String> = entry["ids"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();
    let n = match entry["action"].as_str() {
        Some("archive") => {
            api.modify(&ids, &["INBOX"], &[])?;
            for id in &ids {
                relabel_local(&store.db, account, id, &["INBOX"], &[])?;
            }
            ids.len()
        }
        Some("trash") => {
            let mut n = 0;
            for id in &ids {
                if api.untrash(id)? {
                    store::queue(&store.db, account, id, false)?;
                    n += 1;
                }
            }
            n
        }
        other => bail!("cannot undo {other:?}"),
    };
    log(
        &json!({"at": chrono::Utc::now().to_rfc3339(), "action": "undo",
                "undoes": entry["at"], "account": account, "ids": ids}),
    )?;
    Ok(n)
}

// ---- Unsubscribe -------------------------------------------------------------------

/// Senders worth unsubscribing from: bulk senders you never wrote to, ranked by
/// how much of their mail stays unread. Production alerts (`inbox::is_alert` on the sender or
/// any of its subjects) are never candidates. Needs the graph current (for `own`, `edges`).
pub fn unsubscribe_candidates(db: &Connection, days: i64, n: usize) -> Result<Vec<Value>> {
    let since = chrono::Utc::now().timestamp_millis() - days * 86_400_000;
    let mut st = db.prepare(
        "SELECT a.email, max(a.name), count(*) AS total,
                sum(m.labels LIKE '% UNREAD %') AS unread,
                sum(m.labels LIKE '% INBOX %') AS in_inbox,
                max(m.date_ms), group_concat(DISTINCT m.account),
                group_concat(m.subject, char(10))
         FROM addrs a JOIN messages m ON m.rowid = a.msg
         WHERE a.role = 'from' AND m.date_ms >= ?1 AND m.labels NOT LIKE '% SENT %'
           AND a.email NOT IN (SELECT email FROM own)
           AND a.email NOT IN (SELECT e.dst FROM edges e JOIN own o ON o.email = e.src)
         GROUP BY a.email
         HAVING total >= 4
         ORDER BY unread * 1.0 / total DESC, total DESC",
    )?;
    let out: Vec<Value> = st
        .query_map(params![since], |r| {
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
        .filter_map(|r| r.transpose())
        .take(n)
        .collect::<rusqlite::Result<_>>()?;
    Ok(out)
}

/// The newest message from `sender`: where to read its List-Unsubscribe header.
pub fn latest_from(db: &Connection, sender: &str) -> Result<Option<(String, String)>> {
    Ok(db
        .query_row(
            "SELECT m.account, m.id FROM addrs a JOIN messages m ON m.rowid = a.msg
             WHERE a.role = 'from' AND a.email = ? ORDER BY m.date_ms DESC LIMIT 1",
            [sender],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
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

/// The one-click POST (RFC 8058). Returns the HTTP status.
pub fn one_click(url: &str) -> Result<u16> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(30)))
        .http_status_as_error(false)
        .build()
        .into();
    let resp = agent
        .post(url)
        .send_form([("List-Unsubscribe", "One-Click")])?;
    Ok(resp.status().as_u16())
}

pub fn log_unsubscribe(sender: &str, url: &str, status: u16) -> Result<()> {
    log(
        &json!({"at": chrono::Utc::now().to_rfc3339(), "action": "unsubscribe",
                "sender": sender, "url_host": url.split('/').nth(2).unwrap_or(""), "status": status}),
    )
}
